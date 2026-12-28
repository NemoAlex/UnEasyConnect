// Package mappingdns serves exact VPN host mappings on a private loopback port.
package mappingdns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/vpn"
)

type Server struct {
	udp       *net.UDPConn
	tcp       net.Listener
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	once      sync.Once
	errors    chan error
	slots     chan struct{}
	mu        sync.RWMutex
	router    Router
	resolvers map[string]resolver
	upstream  []netip.Addr
}

type resolver interface {
	Lookup(context.Context, string) (netip.Addr, error)
}

// Dynamic names use a leading dot for suffixes. Their resolver belongs to
// the VPN session, including when several sessions share a Windows listener.
type Dynamic interface {
	resolver
	MappingNames() []string
}

func mappingResolvers(hosts map[string][]netip.Addr, policy protocol.DomainLearner, dynamic []Dynamic) (map[string]resolver, error) {
	static, err := vpn.NewHostResolver(nil, policy, hosts)
	if err != nil {
		return nil, err
	}
	resolvers := make(map[string]resolver, len(hosts))
	for name := range hosts {
		host, _ := protocol.NormalizeHost(name)
		resolvers[host] = static
	}
	for _, d := range dynamic {
		for _, name := range d.MappingNames() {
			bare := strings.TrimPrefix(name, ".")
			if normalized, err := protocol.NormalizeHost(bare); err != nil || normalized != bare {
				return nil, errors.New("invalid dynamic mapping name")
			}
			resolvers[name] = d
		}
	}
	return resolvers, nil
}

func Start(ctx context.Context, hosts map[string][]netip.Addr, upstream []netip.Addr, policy protocol.DomainLearner, dynamic ...Dynamic) (*Server, error) {
	resolvers, err := mappingResolvers(hosts, policy, dynamic)
	if err != nil {
		return nil, err
	}
	return listen(ctx, netip.MustParseAddrPort("127.0.0.1:0"), resolvers, upstream)
}

func listen(ctx context.Context, address netip.AddrPort, resolvers map[string]resolver, upstream []netip.Addr) (*Server, error) {
	return listenWithRouter(ctx, address, resolvers, upstream, nil)
}

type Router func(ctx context.Context, host, network string, query []byte, ipv4 bool) (netip.Addr, []byte, error)

func StartRouter(ctx context.Context, router Router) (*Server, error) {
	addr := netip.MustParseAddrPort("127.0.0.1:0")
	if runtime.GOOS == "windows" {
		addr = netip.MustParseAddrPort("127.0.0.53:53")
	}
	return listenWithRouter(ctx, addr, nil, nil, router)
}

func listenWithRouter(ctx context.Context, address netip.AddrPort, resolvers map[string]resolver, upstream []netip.Addr, router Router) (*Server, error) {
	tcp, err := net.Listen("tcp4", address.String())
	if err != nil {
		return nil, err
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: address.Addr().AsSlice(), Port: tcp.Addr().(*net.TCPAddr).Port})
	if err != nil {
		tcp.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	s := &Server{router: router, udp: udp, tcp: tcp, ctx: ctx, cancel: cancel, errors: make(chan error, 2), slots: make(chan struct{}, 64), resolvers: resolvers, upstream: append([]netip.Addr(nil), upstream...)}
	s.wg.Add(2)
	go s.serveUDP()
	go s.serveTCP()
	return s, nil
}
func (s *Server) Address() netip.AddrPort { return s.udp.LocalAddr().(*net.UDPAddr).AddrPort() }
func (s *Server) Errors() <-chan error    { return s.errors }
func (s *Server) Close() error {
	s.once.Do(func() { s.cancel(); s.udp.Close(); s.tcp.Close(); s.wg.Wait() })
	return nil
}
func (s *Server) fail(err error) {
	if s.ctx.Err() == nil {
		select {
		case s.errors <- err:
		default:
		}
	}
}
func (s *Server) serveUDP() {
	defer s.wg.Done()
	for {
		buf := make([]byte, 4096)
		n, peer, err := s.udp.ReadFromUDP(buf)
		if err != nil {
			s.fail(err)
			return
		}
		select {
		case s.slots <- struct{}{}:
		default:
			continue
		}
		s.wg.Add(1)
		go func(query []byte) {
			defer s.wg.Done()
			defer func() { <-s.slots }()
			reply := s.reply(query, "udp")
			if reply != nil {
				s.udp.WriteToUDP(reply, peer)
			}
		}(buf[:n])
	}
}
func (s *Server) serveTCP() {
	defer s.wg.Done()
	for {
		conn, err := s.tcp.Accept()
		if err != nil {
			s.fail(err)
			return
		}
		select {
		case s.slots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-s.slots }()
			defer conn.Close()
			stop := context.AfterFunc(s.ctx, func() { conn.Close() })
			defer stop()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			var size [2]byte
			if _, err := io.ReadFull(conn, size[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(size[:]))
			if n > 4096 {
				return
			}
			query := make([]byte, n)
			if _, err := io.ReadFull(conn, query); err != nil {
				return
			}
			reply := s.reply(query, "tcp")
			if reply == nil {
				return
			}
			binary.BigEndian.PutUint16(size[:], uint16(len(reply)))
			conn.Write(append(size[:], reply...))
		}()
	}
}
func (s *Server) resolverFor(host string) resolver {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if r := s.resolvers[host]; r != nil {
		return r
	}
	for i, c := range host {
		if c == '.' && s.resolvers[host[i:]] != nil {
			return s.resolvers[host[i:]]
		}
	}
	return nil
}
func (s *Server) reply(query []byte, network string) []byte {
	var request dnsmessage.Message
	if request.Unpack(query) != nil || request.Header.Response || request.Header.OpCode != 0 || len(request.Questions) != 1 {
		return nil
	}
	q := request.Questions[0]
	host, err := protocol.NormalizeHost(q.Name.String())
	response := dnsmessage.Message{Header: dnsmessage.Header{ID: request.Header.ID, Response: true, RecursionDesired: request.Header.RecursionDesired, RecursionAvailable: true}, Questions: request.Questions}
	if err != nil || q.Class != dnsmessage.ClassINET {
		response.Header.RCode = dnsmessage.RCodeRefused
	} else if s.router != nil {
		ip, wire, e := s.router(s.ctx, host, network, query, q.Type == dnsmessage.TypeA)
		if e != nil {
			response.Header.RCode = dnsmessage.RCodeServerFailure
		} else if wire != nil {
			return wire
		} else if ip.Is4() && q.Type == dnsmessage.TypeA {
			response.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 1}, Body: &dnsmessage.AResource{A: ip.As4()}}}
		}
	} else if resolver := s.resolverFor(host); resolver != nil {
		// IPv4-only mappings answer AAAA and other types with NODATA, never a
		// public lookup that might send applications to a different destination.
		if q.Type == dnsmessage.TypeA {
			ip, err := resolver.Lookup(s.ctx, host)
			if err != nil {
				response.Header.RCode = dnsmessage.RCodeServerFailure
			} else {
				response.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 1}, Body: &dnsmessage.AResource{A: ip.As4()}}}
			}
		}
	} else {
		// SupplementalMatchDomains matches subdomains too. Forward non-exact
		// matches only to explicit VPN DNS IPs, never back to the system resolver.
		for _, ip := range s.upstream {
			if reply, err := s.forward(query, network, netip.AddrPortFrom(ip, 53)); err == nil {
				return reply
			}
		}
		response.Header.RCode = dnsmessage.RCodeServerFailure
	}
	reply, _ := response.Pack()
	return reply
}
func (s *Server) forward(query []byte, network string, address netip.AddrPort) ([]byte, error) {
	return exchangeDNS(s.ctx, query, network, address)
}
func exchangeDNS(parent context.Context, query []byte, network string, address netip.AddrPort) ([]byte, error) {
	return Exchange(parent, query, network, address, (&net.Dialer{}).DialContext)
}

// Exchange validates the response before returning it to the system resolver.
// The shared TUN supplies a dialer pinned to one VPN stack.
func Exchange(parent context.Context, query []byte, network string, address netip.AddrPort, dial func(context.Context, string, string) (net.Conn, error)) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, time.Second)
	defer cancel()
	conn, err := dial(ctx, network, address.String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetDeadline(time.Now().Add(time.Second))
	if network == "tcp" {
		var size [2]byte
		binary.BigEndian.PutUint16(size[:], uint16(len(query)))
		if _, err = conn.Write(append(size[:], query...)); err != nil {
			return nil, err
		}
		if _, err = io.ReadFull(conn, size[:]); err != nil {
			return nil, err
		}
		reply := make([]byte, int(binary.BigEndian.Uint16(size[:])))
		_, err = io.ReadFull(conn, reply)
		return validReply(query, reply, err)
	}
	if _, err = conn.Write(query); err != nil {
		return nil, err
	}
	reply := make([]byte, 4096)
	n, err := conn.Read(reply)
	return validReply(query, reply[:n], err)
}
func validReply(query, reply []byte, err error) ([]byte, error) {
	if err != nil {
		return nil, err
	}
	var q, r dnsmessage.Message
	if q.Unpack(query) != nil || len(q.Questions) != 1 {
		return nil, errors.New("invalid DNS query")
	}
	// A truncated UDP response can end in the middle of a record. Keep
	// the verified question and TC bit so the resolver can retry over TCP.
	if r.Unpack(reply) != nil {
		var parser dnsmessage.Parser
		h, e := parser.Start(reply)
		if e != nil || !h.Truncated {
			return nil, errors.New("invalid upstream DNS reply")
		}
		questions, e := parser.AllQuestions()
		if e != nil {
			return nil, e
		}
		r = dnsmessage.Message{Header: h, Questions: questions}
		reply, e = r.Pack()
		if e != nil {
			return nil, e
		}
	}
	if !r.Header.Response || r.Header.ID != q.Header.ID || len(r.Questions) != 1 || r.Questions[0] != q.Questions[0] {
		return nil, errors.New("invalid upstream DNS reply")
	}
	return reply, nil
}
