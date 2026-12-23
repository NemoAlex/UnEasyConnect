package atrust

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/atrustref/internal/ping"
	"uneasyconnect/internal/atrustref/log"
)

const pingNum = 3

type NodeGroup struct {
	WAN []string
	LAN []string
}

type nodeGroupsProbeFunc func(map[string][]string) map[string]string

func getBestNodes(ctx context.Context, nodeGroups map[string]NodeGroup, dialContext client.DialContextFunc, keyLogWriter io.Writer) map[string]string {
	return selectBestNodes(nodeGroups, func(nodeGroups map[string][]string) map[string]string {
		return getBestReachableNodes(ctx, nodeGroups, dialContext, keyLogWriter)
	})
}

func selectBestNodes(nodeGroups map[string]NodeGroup, probe nodeGroupsProbeFunc) map[string]string {
	wanNodeGroups := make(map[string][]string, len(nodeGroups))
	for group, nodes := range nodeGroups {
		wanNodeGroups[group] = nodes.WAN
	}
	bestNodes := probe(wanNodeGroups)

	fallbackNodeGroups := make(map[string][]string)
	for group, nodes := range nodeGroups {
		if bestNodes[group] == "" && len(nodes.LAN) > 0 {
			fallbackNodeGroups[group] = nodes.LAN
		}
	}

	if len(fallbackNodeGroups) == 0 {
		return bestNodes
	}
	for group, node := range probe(fallbackNodeGroups) {
		bestNodes[group] = node
	}
	return bestNodes
}

func getBestReachableNodes(ctx context.Context, nodeGroups map[string][]string, dialContext client.DialContextFunc, keyLogWriter io.Writer) map[string]string {
	bestNodes := make(map[string]string)
	for group, nodes := range nodeGroups {
		if len(nodes) > 0 {
			var pingList []*ping.TCPing
			var chList []<-chan struct{}

			for _, node := range nodes {
				parts := strings.Split(node, ":")
				host := parts[0]
				port, err := strconv.Atoi(parts[1])
				if err != nil {
					continue
				}

				tcping := ping.NewTCPing()
				tcping.SetDialContext(dialContext)
				tcping.SetKeyLogWriter(keyLogWriter)
				target := ping.Target{
					Protocol: ping.TCP,
					Host:     host,
					Port:     port,
					Counter:  pingNum,
					Interval: time.Duration(0.5 * float64(time.Second)),
					Timeout:  time.Duration(1 * float64(time.Second)),
				}
				tcping.SetTarget(&target)

				pingList = append(pingList, tcping)
				ch := tcping.StartWithContext(ctx)
				chList = append(chList, ch)
			}

			for _, ch := range chList {
				<-ch
			}

			type candidate struct {
				address string
				score   time.Duration
			}
			var candidates []candidate
			for i, tcping := range pingList {
				result := tcping.Result()
				score, reachable := nodeProbeScore(result)
				if reachable {
					candidates = append(candidates, candidate{nodes[i], score})
				}
			}
			sort.SliceStable(candidates, func(i, j int) bool { return candidates[i].score < candidates[j].score })

			// A node group can contain both the HTTPS portal port and the tunnel
			// port of the gateway. Both accept TLS, so latency probing alone can
			// pick the portal. Keep the fastest node that answers the tunnel
			// protocol.
			for _, c := range candidates {
				if !isTunnelEndpoint(ctx, dialContext, c.address, keyLogWriter) {
					log.Printf("Skip node in group %s: %s does not speak the tunnel protocol", group, c.address)
					continue
				}
				bestNodes[group] = c.address
				log.Printf("Best node in group %s: %s with quality score %d ms", group, c.address, c.score.Milliseconds())
				break
			}
		}
	}

	return bestNodes
}

// isTunnelEndpoint reports whether addr answers the tunnel authentication
// method request (0x05 0xD0). The HTTPS portal responds with an HTTP error
// instead.
func isTunnelEndpoint(ctx context.Context, dialContext client.DialContextFunc, addr string, keyLogWriter io.Writer) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	rawConn, err := dialContext(probeCtx, "tcp", addr)
	if err != nil {
		return false
	}
	defer rawConn.Close()
	config := tunnelTLSConfig(keyLogWriter)
	config.ServerName = host
	conn := tls.Client(rawConn, config)
	defer conn.Close()
	if err := conn.HandshakeContext(probeCtx); err != nil {
		return false
	}
	deadline, ok := probeCtx.Deadline()
	if !ok {
		deadline = time.Now().Add(3 * time.Second)
	}
	_ = conn.SetDeadline(deadline)
	packet := wrapAuthReqData([]byte(`{"sid":"00000000000000000000000000000000"}`), 1)
	if _, err := conn.Write(packet); err != nil {
		return false
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(conn, method); err != nil {
		return false
	}
	return method[0] == l3Version && method[1] == 0xD0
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

func (c *Client) updateBestNodes(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		bestNodes := getBestNodes(ctx, c.NodeGroups, c.underlayDialer.DialContext, c.tlsKeyLogWriter)
		c.BestNodesRWMutex.Lock()
		c.BestNodes = bestNodes
		c.BestNodesRWMutex.Unlock()

		c.l3TunnelMu.Lock()
		tunnel := c.l3Tunnel
		c.l3TunnelMu.Unlock()
		if tunnel != nil {
			tunnel.evictStaleConns(bestNodes, c.MajorNodeGroup)
		}
	}
}
