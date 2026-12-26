package atrust

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"uneasyconnect/internal/atrustref/internal/ping"
)

type NodeGroup struct {
	WAN, LAN      []string
	RouteStrategy RouteStrategy
}

type RouteStrategy struct {
	RouteMode       string
	ChangeCondition struct {
		Delay, DetectionInterval, DetectionTimes int
		DisableTCPTunnel                         bool
	}
	AlgoConfig struct {
		DelayThreshold int
		EnableDNSLB    bool
	}
}

func (s RouteStrategy) defaults() RouteStrategy {
	p := &s.ChangeCondition
	if p.DetectionInterval <= 0 {
		p.DetectionInterval = 30
	}
	if p.DetectionTimes <= 0 {
		p.DetectionTimes = 3
	}
	if p.Delay <= 0 {
		p.Delay = 200
	}
	if s.AlgoConfig.DelayThreshold <= 0 {
		s.AlgoConfig.DelayThreshold = 100
	}
	// Bound work and duration conversions even for malformed gateway policies.
	p.DetectionTimes = min(p.DetectionTimes, 10)
	p.DetectionInterval = min(p.DetectionInterval, 86400)
	p.Delay = min(p.Delay, 60000)
	s.AlgoConfig.DelayThreshold = min(s.AlgoConfig.DelayThreshold, 60000)
	return s
}

// SPAProxyAddress shares the tunnel port default. Controller placeholders
// are specific to application lines, not independent proxy addresses.
func SPAProxyAddress(raw string) string {
	if strings.ContainsAny(raw, "{}") {
		return ""
	}
	return nodeAddress(raw, "")
}

func nodeAddress(raw, server string) string {
	a := strings.TrimSpace(raw)
	host, port, err := net.SplitHostPort(a)
	if err != nil {
		host, port = a, "441"
		if strings.HasPrefix(a, "[") && strings.HasSuffix(a, "]") {
			host = a[1 : len(a)-1]
		}
	}
	host = strings.ReplaceAll(host, "{{sdpcHost}}", server)
	if host == "" || strings.ContainsAny(host, " /?#{}@[]\t\r\n") {
		return ""
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
	} else if strings.Contains(host, ":") {
		return ""
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return ""
	}
	return net.JoinHostPort(strings.ToLower(host), strconv.Itoa(int(n)))
}

// address identifies the advertised endpoint for SNI and certificate pins.
// target is the exact IP:port tested, or the original name for proxy-side DNS.
type nodeLine struct{ address, target string }
type measuredLine struct {
	nodeLine
	delay time.Duration
	err   error
}

func (c *Client) expandNode(ctx context.Context, address string) []nodeLine {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil
	}
	if net.ParseIP(host) != nil || c.lookupNodeIPs == nil {
		return []nodeLine{{address, address}}
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := c.lookupNodeIPs(ctx, host)
	if err != nil {
		return nil
	}
	var result []nodeLine
	for _, ip := range ips {
		if !ip.IsValid() {
			continue
		}
		result = append(result, nodeLine{address, net.JoinHostPort(ip.Unmap().String(), port)})
	}
	return result
}

// Keep concurrency bounded even when several regions contain many hostnames.
func parallel(ctx context.Context, count, limit int, work func(int)) {
	var wg sync.WaitGroup
	workers := min(count, limit)
	for start := range workers {
		wg.Go(func() {
			for i := start; i < count && ctx.Err() == nil; i += workers {
				work(i)
			}
		})
	}
	wg.Wait()
}

func (c *Client) rankLines(ctx context.Context, g NodeGroup, samples int) ([]measuredLine, []string) {
	addresses := slices.Concat(g.WAN, g.LAN)
	expanded := make([][]nodeLine, len(addresses))
	parallel(ctx, len(addresses), 8, func(i int) {
		expanded[i] = c.expandNode(ctx, addresses[i])
	})
	seen := map[nodeLine]bool{}
	var lines []measuredLine
	var targets []string
	for _, group := range expanded {
		for i, l := range group {
			// DNS load balancing chooses only the first answer. Reserve the
			// others too, so a reordered answer can still bypass the TUN.
			targets = append(targets, l.target)
			if i > 0 && g.RouteStrategy.AlgoConfig.EnableDNSLB {
				continue
			}
			if !seen[l] {
				seen[l] = true
				lines = append(lines, measuredLine{nodeLine: l})
			}
		}
	}
	parallel(ctx, len(lines), 16, func(i int) {
		lines[i].delay, lines[i].err = c.measureLine(ctx, lines[i].nodeLine, samples)
	})
	rankMeasurements(lines, g.RouteStrategy, rand.Shuffle)
	return lines, targets
}

func rankMeasurements(lines []measuredLine, policy RouteStrategy, shuffle func(int, func(int, int))) {
	slices.SortStableFunc(lines, func(a, b measuredLine) int {
		if a.err != nil && b.err != nil {
			return 0
		}
		if a.err != nil {
			return 1
		}
		if b.err != nil {
			return -1
		}
		return cmp.Compare(a.delay, b.delay)
	})
	if len(lines) < 2 || lines[0].err != nil || policy.RouteMode != "delayWithLoad" {
		return
	}
	// Only distribute load within the relative latency window of the best line.
	ceiling := lines[0].delay + time.Duration(policy.AlgoConfig.DelayThreshold)*time.Millisecond
	n := 1
	for n < len(lines) && lines[n].err == nil && lines[n].delay <= ceiling {
		n++
	}
	shuffle(n, func(i, j int) { lines[i], lines[j] = lines[j], lines[i] })
}

func (c *Client) measureLine(ctx context.Context, l nodeLine, samples int) (time.Duration, error) {
	host, port, _ := net.SplitHostPort(l.target)
	n, _ := strconv.Atoi(port)
	probe := ping.NewTCPing()
	probe.SetDialContext(c.nodeDialer(l))
	probe.SetKeyLogWriter(c.tlsKeyLogWriter)
	probe.TLSConfig = c.lineTLSConfig(l)
	probe.SetTarget(&ping.Target{Protocol: ping.TCP, Host: host, Port: n, Counter: samples, Interval: 250 * time.Millisecond, Timeout: 2 * time.Second})
	<-probe.StartWithContext(ctx)
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if probe.VerificationError != nil {
		return 0, &NodeTLSError{Address: l.address, Err: probe.VerificationError}
	}
	score, ok := nodeProbeScore(probe.Result())
	if !ok {
		return 0, errNoLine
	}
	return score, nil
}

func nodeProbeScore(result *ping.Result) (time.Duration, bool) {
	if result == nil || result.SuccessCounter == 0 {
		return 0, false
	}
	penalty := time.Second
	if result.Target != nil && result.Target.Timeout > 0 {
		penalty = result.Target.Timeout
	}
	return result.Avg() + time.Duration(result.Failed())*penalty, true
}

var errNoLine = errors.New("no available aTrust tunnel line")

// aTrust 2.5.16 NewSocksClientProtoPing. Method 0x85 has no SID, destination,
// or CONNECT request. A successful TLS handshake alone can be a web portal.
const pingReply = "This is the packet return data used by TCP test \n"

func tunnelPing(rw io.ReadWriter) error {
	if _, err := rw.Write([]byte{5, 1, 0x85}); err != nil {
		return err
	}
	var method [2]byte
	if _, err := io.ReadFull(rw, method[:]); err != nil {
		return err
	}
	// Some nodes may send the test payload without the method prefix.
	// In either format require the entire known payload before accepting the node.
	var reply [len(pingReply)]byte
	offset := 0
	switch method {
	case [2]byte{5, 0x85}:
	case [2]byte{pingReply[0], pingReply[1]}:
		offset = copy(reply[:], method[:])
	default:
		return fmt.Errorf("unexpected aTrust ping method %x", method)
	}
	if _, err := io.ReadFull(rw, reply[offset:]); err != nil {
		return err
	}
	if string(reply[:]) != pingReply {
		return errors.New("invalid aTrust ping reply")
	}
	return nil
}

func (c *Client) pingLine(parent context.Context, l nodeLine) error {
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	conn, err := c.dialNode(ctx, l)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.NetConn().Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	return tunnelPing(conn)
}
