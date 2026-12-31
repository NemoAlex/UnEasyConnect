package atrust

import (
	"context"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"inet.af/netaddr"

	"uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/atrustref/client/atrust/auth"
	"uneasyconnect/internal/atrustref/internal/ipresource"
	"uneasyconnect/internal/protocol"
)

type SessionOptions struct {
	Username string
	SID      string
	DeviceID string
	SignKey  string
}

type ClientOptions struct {
	LookupNodeIPs  func(context.Context, string) ([]netip.Addr, error)
	TLSConfig      *tls.Config
	Session        SessionOptions
	UnderlayDialer client.UnderlayDialer
}

type SetupOptions struct {
	ConfirmNodeCertificates  func(context.Context, error) error
	OnL3ResourceMiss         func()
	ServerAddress            string
	ServerPort               int
	GatewayPins              protocol.Fingerprints
	ResourceData             []byte
	BestNodesRefreshInterval time.Duration
}

type Client struct {
	Username     string
	SID          string
	DeviceID     string
	ConnectionID string
	SignKey      string

	TLSConfig  *tls.Config
	sessionMu  sync.RWMutex
	sessionErr error

	serverAddress   string
	ipResources     []client.IPResource
	resourceIndex   *ipresource.Index
	domainResources client.DomainResources
	exclusions      map[string][]resourceAddress
	ipSet           *netaddr.IPSet
	dnsResource     map[string][]net.IP
	dnsServers      []string

	MajorNodeGroup string
	NodeGroups     map[string]NodeGroup
	routes         map[string]*nodeRoute
	nodeTargets    []string
	monitorMu      sync.Mutex
	monitors       sync.WaitGroup
	lookupNodeIPs  func(context.Context, string) ([]netip.Addr, error)

	ipMu sync.RWMutex
	ip   net.IP // Client IP

	ipUpdateMu      sync.RWMutex
	ipUpdateHandler func(net.IP) error

	l3Tunnel   *L3Tunnel
	l3TunnelMu sync.Mutex

	lifecycleCtx     context.Context
	lifecycleCancel  context.CancelFunc
	closeOnce        sync.Once
	underlayDialer   client.UnderlayDialer
	tcpTunnelZeroRTT bool
}

func NewClient(options ClientOptions) *Client {
	lifecycleCtx, lifecycleCancel := context.WithCancel(context.Background())
	return &Client{
		TLSConfig:       options.TLSConfig,
		lookupNodeIPs:   options.LookupNodeIPs,
		Username:        options.Session.Username,
		SID:             options.Session.SID,
		DeviceID:        options.Session.DeviceID,
		SignKey:         options.Session.SignKey,
		underlayDialer:  options.UnderlayDialer,
		lifecycleCtx:    lifecycleCtx,
		lifecycleCancel: lifecycleCancel,
	}
}

func (c *Client) SessionError() error { _, err := c.sessionSID(); return err }

func (c *Client) Close() {
	c.closeOnce.Do(func() {
		c.lifecycleCancel()
		c.monitorMu.Lock()
		defer c.monitorMu.Unlock()
		c.monitors.Wait()
		c.l3TunnelMu.Lock()
		tunnel := c.l3Tunnel
		c.l3TunnelMu.Unlock()
		if tunnel != nil {
			tunnel.Close()
		}
	})
}

func (c *Client) IP() (net.IP, error) {
	c.ipMu.RLock()
	defer c.ipMu.RUnlock()
	if c.ip == nil {
		return nil, errors.New("IP not available")
	}

	return append(net.IP(nil), c.ip.To4()...), nil
}

func (c *Client) setIP(ip net.IP) {
	c.ipMu.Lock()
	c.ip = append(net.IP(nil), ip...)
	c.ipMu.Unlock()
}

func (c *Client) SetIPUpdateHandler(handler func(net.IP) error) {
	c.ipUpdateMu.Lock()
	c.ipUpdateHandler = handler
	c.ipUpdateMu.Unlock()
}

// applyIPUpdate reports whether the caller rebound its local stack. If the
// interface has a fixed address, the L3 tunnel translates the VIP instead.
func (c *Client) applyIPUpdate(ip net.IP) (bool, error) {
	c.ipUpdateMu.RLock()
	handler := c.ipUpdateHandler
	c.ipUpdateMu.RUnlock()
	if handler == nil {
		return false, nil
	}
	return true, handler(append(net.IP(nil), ip...))
}

func (c *Client) IPSet() (*netaddr.IPSet, error) {
	if c.ipSet == nil {
		return nil, errors.New("IP set not available")
	}

	return c.ipSet, nil
}

func (c *Client) IPResources() ([]client.IPResource, error) {
	if c.ipResources == nil {
		return nil, errors.New("IP resources not available")
	}

	return c.ipResources, nil
}

func (c *Client) DomainResources() (client.DomainResources, error) {
	if c.domainResources == nil {
		return nil, errors.New("domain resources not available")
	}

	return c.domainResources, nil
}

func (c *Client) DNSResource() (map[string][]net.IP, error) {
	if c.dnsResource == nil {
		return nil, errors.New("DNS resource not available")
	}

	return c.dnsResource, nil
}

func (c *Client) DNSServers() ([]string, error) {
	if len(c.dnsServers) == 0 {
		return nil, errors.New("DNS servers not available")
	}
	return append([]string(nil), c.dnsServers...), nil
}

func randHex(n int) string {
	numBytes := (n + 1) / 2
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return strings.ToUpper(hex.EncodeToString(b)[:n])
}

func (c *Client) NewL3Conn() (io.ReadWriteCloser, error) {
	c.l3TunnelMu.Lock()
	tunnel := c.l3Tunnel
	c.l3TunnelMu.Unlock()
	if tunnel == nil {
		return nil, errors.New("L3 tunnel not initialized")
	}
	return tunnel.NewL3Conn()
}

func (c *Client) SetupContext(ctx context.Context, options SetupOptions) error {
	setupCtx, cancelSetup := context.WithCancel(ctx)
	defer cancelSetup()
	stopLifecycleCancellation := context.AfterFunc(c.lifecycleCtx, cancelSetup)
	defer stopLifecycleCancellation()
	if err := setupCtx.Err(); err != nil {
		return err
	}
	if c.underlayDialer == nil {
		return errors.New("underlay dialer is required")
	}
	c.serverAddress = options.ServerAddress

	if len(options.ResourceData) == 0 {
		return errors.New("aTrust tunnel requires resource data")
	}
	if err := c.prepareTunnelSession(); err != nil {
		return err
	}

	var authServerHost string
	if options.ServerPort == 443 && !strings.Contains(options.ServerAddress, ":") {
		authServerHost = options.ServerAddress
	} else {
		authServerHost = net.JoinHostPort(options.ServerAddress, fmt.Sprint(options.ServerPort))
	}
	sess := auth.NewSessionContext(setupCtx, authServerHost, c.underlayDialer.DialContext)
	defer sess.Close()
	sess.ConfigureTLS(c.TLSConfig, options.GatewayPins)
	if d, ok := c.underlayDialer.(interface{ SPAEnabled() bool }); ok && d.SPAEnabled() {
		sess.EnableSPA(options.ServerAddress)
	}
	serverVersionInfo, err := sess.ServerVersionInfo()
	if err != nil {
		return fmt.Errorf("failed to acquire aTrust server manifest: %w", err)
	}
	parsedServerVersion, err := auth.ParseServerVersionInfo(serverVersionInfo)
	if err != nil {
		return err
	}
	c.tcpTunnelZeroRTT = parsedServerVersion.TCPTunnelZeroRTT()
	log.Printf("aTrust TCP tunnel zero-RTT: %t", c.tcpTunnelZeroRTT)

	c.ConnectionID = buildConnectionID(c.DeviceID)
	if err := c.parseResource(options.ResourceData); err != nil {
		return err
	}

	// A backup can first be needed during the IP request. Both steps finish
	// before monitors start, so a single retry can reuse the same login.
	connectNodes := func() error {
		if err := c.initRoutes(setupCtx); err != nil {
			return err
		}
		return c.getIP(setupCtx)
	}
	err = connectNodes()
	var nodeErr *NodeTLSError
	if options.ConfirmNodeCertificates != nil && errors.As(err, &nodeErr) {
		if err = options.ConfirmNodeCertificates(setupCtx, err); err != nil {
			return err
		}
		err = connectNodes()
	}
	if err != nil {
		return err
	}
	c.underlayDialer.ExcludeIP(c.ip)

	if err := setupCtx.Err(); err != nil {
		return err
	}
	l3Tunnel, err := NewL3Tunnel(c)
	if err != nil {
		return fmt.Errorf("failed to create L3 tunnel: %v", err)
	}
	c.l3TunnelMu.Lock()
	if options.OnL3ResourceMiss != nil {
		l3Tunnel.reportMiss = sync.OnceFunc(options.OnL3ResourceMiss)
	}
	c.l3Tunnel = l3Tunnel
	c.l3TunnelMu.Unlock()
	c.monitorMu.Lock()
	defer c.monitorMu.Unlock()
	if err := c.lifecycleCtx.Err(); err != nil {
		l3Tunnel.Close()
		return err
	}
	c.monitorRoutes(options.BestNodesRefreshInterval)

	return nil
}

func buildConnectionID(deviceID string) string {
	sum := md5.Sum([]byte(deviceID))
	return fmt.Sprintf("%X-%d", sum, time.Now().UnixMicro())
}
