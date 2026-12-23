// Package atrust adapts the pinned zju-connect aTrust protocol to UnEasyConnect.
package atrust

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"

	ref "uneasyconnect/internal/atrustref/client/atrust"
	"uneasyconnect/internal/atrustref/client/atrust/auth"
	"uneasyconnect/internal/atrustref/client/authchallenge"
	"uneasyconnect/internal/easyconnect"
)

type transport struct {
	easyconnect.Dialer
	config *tls.Config
}

func (d *transport) ExcludeIP(net.IP)       {}
func (d *transport) TLSConfig() *tls.Config { return d.config }

type Client struct {
	opts      easyconnect.Options
	domain    string
	host      string
	port      int
	d         *transport
	session   *auth.Session
	core      *ref.Client
	device    string
	login     auth.LoginResult
	challenge authchallenge.Handler
}

func New(o easyconnect.Options, domain string) (*Client, error) {
	validator, err := easyconnect.New(o)
	if err != nil {
		return nil, err
	}
	validator.Close()
	u, _ := url.Parse(o.Server)
	port := 443
	if u.Port() != "" {
		port, _ = strconv.Atoi(u.Port())
	}
	handler := authchallenge.Handler(authchallenge.NewCLIHandler(authchallenge.CLIOptions{}))
	if o.NonInteractive {
		handler = authchallenge.UnsupportedHandler{}
	}
	return &Client{opts: o, domain: domain, host: u.Hostname(), port: port, d: &transport{Dialer: o.Dialer, config: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: o.RootCAs, InsecureSkipVerify: o.Insecure}}, challenge: handler}, nil
}

// SetChallengeHandler overrides how interactive authentication challenges
// (graphical click captcha, SMS/TOTP codes) are answered. A nil handler
// restores the non-interactive behavior.
func (c *Client) SetChallengeHandler(h authchallenge.Handler) {
	if h == nil {
		c.challenge = authchallenge.UnsupportedHandler{}
		return
	}
	c.challenge = h
}
func (c *Client) newSession(ctx context.Context) *auth.Session {
	s := auth.NewSessionContext(ctx, net.JoinHostPort(c.host, strconv.Itoa(c.port)), nil, c.d.DialContext)
	s.ConfigureTLS(c.d.config)
	return s
}
func (c *Client) Probe(ctx context.Context) ([]auth.AuthInfo, error) {
	s := c.newSession(ctx)
	defer s.Close()
	return s.GetAuthInfoList()
}
func (c *Client) Login(ctx context.Context, user, password string) error {
	if c.session != nil {
		return errors.New("aTrust client already used")
	}
	c.session = c.newSession(ctx)
	domain := c.domain
	if domain == "" {
		infos, err := c.session.GetAuthInfoList()
		if err != nil {
			return err
		}
		count := 0
		for _, i := range infos {
			if i.AuthType == "auth/psw" {
				domain = i.LoginDomain
				count++
			}
		}
		if count != 1 {
			return errors.New("set atrust_domain to select one of the gateway password authentication domains")
		}
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	c.device = hex.EncodeToString(b)
	handler := c.challenge
	if handler == nil {
		handler = authchallenge.UnsupportedHandler{}
	}
	result, err := c.session.Login(auth.PasswordLogin{Username: user, Password: password, Domain: domain}, auth.LoginOptions{DeviceID: c.device, MACAddresses: []string{"02:" + hex.EncodeToString(b[:1]) + ":" + hex.EncodeToString(b[1:2]) + ":" + hex.EncodeToString(b[2:3]) + ":" + hex.EncodeToString(b[3:4]) + ":" + hex.EncodeToString(b[4:5])}, ChallengeHandler: handler})
	if err != nil {
		return err
	}
	c.login = result
	return nil
}
func (c *Client) OpenTunnel(ctx context.Context) (*easyconnect.Tunnel, error) {
	if c.session == nil || c.login.SID == "" {
		return nil, errors.New("not authenticated")
	}
	resource, err := c.session.ClientResource()
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(auth.ClientAuthData{DeviceID: c.device, Cookies: c.login.Cookies})
	if err != nil {
		return nil, err
	}
	c.core = ref.NewClient(ref.ClientOptions{TLSConfig: c.d.config, UnderlayDialer: c.d, Session: ref.SessionOptions{SID: c.login.SID, DeviceID: c.device, Username: c.login.Username}})
	_, err = c.core.SetupContext(ctx, ref.SetupOptions{ServerAddress: c.host, ServerPort: c.port, ClientData: data, ResourceData: resource})
	if err != nil {
		return nil, err
	}
	ip, err := c.core.IP()
	if err != nil {
		return nil, err
	}
	addr, ok := netip.AddrFromSlice(ip.To4())
	if !ok {
		return nil, errors.New("invalid aTrust virtual IPv4")
	}
	conn, err := c.core.NewL3Conn()
	if err != nil {
		return nil, err
	}
	return &easyconnect.Tunnel{IP: addr, PacketConn: conn}, nil
}
func (c *Client) Resources() (easyconnect.Resources, error) {
	var r easyconnect.Resources
	if c.core == nil {
		return r, errors.New("aTrust tunnel not initialized")
	}
	set, err := c.core.IPSet()
	if err != nil {
		return r, err
	}
	for _, p := range set.Prefixes() {
		v, err := netip.ParsePrefix(p.String())
		if err != nil {
			return r, err
		}
		if v.Addr().Is4() {
			r.Routes = append(r.Routes, v)
		}
	}
	servers, _ := c.core.DNSServers()
	for _, s := range servers {
		a, err := netip.ParseAddr(s)
		if err == nil && a.Is4() {
			r.DNS = append(r.DNS, a)
		}
	}
	return r, nil
}

func (c *Client) KeepAlive(ctx context.Context) error {
	if c.session == nil {
		return errors.New("not authenticated")
	}
	ctx, cancel := context.WithTimeout(ctx, c.opts.Timeout)
	defer cancel()
	r, err := c.session.Refresh(ctx)
	if err != nil {
		return err
	}
	if c.core != nil {
		c.core.UpdateSID(r.SID)
	}
	return nil
}
func (c *Client) Close() {
	if c.core != nil {
		c.core.Close()
	}
	if c.session != nil {
		c.session.Close()
	}
}

// UnderlayEndpoints includes all advertised nodes because connections may be opened lazily.
func (c *Client) UnderlayEndpoints() []string {
	if c.core == nil {
		return nil
	}
	var result []string
	for _, g := range c.core.NodeGroups {
		for _, node := range append(append([]string{}, g.WAN...), g.LAN...) {
			result = append(result, "https://"+node)
		}
	}
	return result
}
