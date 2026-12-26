package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"
	"uneasyconnect/internal/easyconnect"
)

//go:embed captcha_web.html
var captchaPageTemplate string

const (
	captchaStatusReady   = "ready"
	captchaStatusWaiting = "waiting"
	captchaStatusDone    = "done"
	captchaStatusFailed  = "failed"

	maxCaptchaBodyBytes = 4 << 10
	maxCaptchaPages     = 64
	maxCaptchaPageIDLen = 32
	captchaPollTimeout  = 20 * time.Second
	captchaDoneGrace    = 1500 * time.Millisecond
)

var (
	hasGraphicalSession   = detectGraphicalSession
	openBrowserFunc       = openDefaultBrowser
	isInteractiveTerminal = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }
	listPrivateIPv4s      = detectPrivateIPv4s
)

type captchaModeKey struct{}

func withCaptchaTerminal(ctx context.Context) context.Context {
	return context.WithValue(ctx, captchaModeKey{}, true)
}

func useTerminalCaptcha(ctx context.Context) bool {
	v, _ := ctx.Value(captchaModeKey{}).(bool)
	return v
}

type captchaStateResponse struct {
	Seq       uint64 `json:"seq"`
	Status    string `json:"status"`
	Kind      string `json:"kind,omitempty"`
	Width     int    `json:"width,omitempty"`
	Height    int    `json:"height,omitempty"`
	CanSwitch bool   `json:"canSwitch,omitempty"`
	Message   string `json:"message,omitempty"`
}

// captchaPoints strictly requires each element to be a JSON array of exactly two JSON integers.
type captchaPoints [][2]int

func (p *captchaPoints) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		*p = nil
		return nil
	}
	var rawPairs []json.RawMessage
	if err := json.Unmarshal(trimmed, &rawPairs); err != nil {
		return errors.New("points must be an array of coordinate pairs")
	}
	pts := make(captchaPoints, len(rawPairs))
	for i, rawPair := range rawPairs {
		pairBytes := bytes.TrimSpace(rawPair)
		if len(pairBytes) == 0 || pairBytes[0] != '[' {
			return fmt.Errorf("point %d must be an array of two integers", i)
		}
		var rawCoords []json.RawMessage
		if err := json.Unmarshal(pairBytes, &rawCoords); err != nil || len(rawCoords) != 2 {
			return fmt.Errorf("point %d must contain exactly two integers", i)
		}
		x, err := parseStrictJSONInt(rawCoords[0])
		if err != nil {
			return fmt.Errorf("point %d x coordinate must be an integer", i)
		}
		y, err := parseStrictJSONInt(rawCoords[1])
		if err != nil {
			return fmt.Errorf("point %d y coordinate must be an integer", i)
		}
		pts[i] = [2]int{x, y}
	}
	*p = pts
	return nil
}

func parseStrictJSONInt(raw []byte) (int, error) {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 {
		return 0, errors.New("empty integer")
	}
	start := 0
	if b[0] == '-' {
		if len(b) == 1 {
			return 0, errors.New("invalid integer")
		}
		start = 1
	}
	for _, c := range b[start:] {
		if c < '0' || c > '9' {
			return 0, errors.New("non-integer token")
		}
	}
	return strconv.Atoi(string(b))
}

type captchaActionRequest struct {
	Seq    uint64        `json:"seq"`
	Action string        `json:"action"`
	Code   string        `json:"code,omitempty"`
	Points captchaPoints `json:"points,omitempty"`
}

type captchaOutcome struct {
	answer string
	err    error
}

type captchaServer struct {
	deadline     time.Time // Shared by all non-TTY refreshes and retries.
	srv          *http.Server
	listeners    []net.Listener
	allowedHosts map[string]struct{}
	prefix       string
	url          string
	urls         []string
	origin       string
	token        []byte

	mu             sync.Mutex
	seq            uint64
	status         string
	message        string
	kind           string
	width          int
	height         int
	canSw          bool
	image          []byte
	mimeType       string
	resultCh       chan captchaOutcome
	changed        chan struct{}
	pendingPages   map[string]struct{}
	closed         bool
	finalDelivered chan struct{}
}

func startCaptchaServer() (*captchaServer, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	token := hex.EncodeToString(raw[:])
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	host := ln.Addr().String()
	prefix := "/c/" + token + "/"
	allowedHosts := map[string]struct{}{
		host:                                {},
		net.JoinHostPort("localhost", port): {},
	}
	listeners := []net.Listener{ln}
	urls := []string{"http://" + host + prefix}
	for _, ip := range listPrivateIPv4s() {
		addr := net.JoinHostPort(ip.String(), port)
		lanLn, err := net.Listen("tcp4", addr)
		if err != nil {
			continue
		}
		listeners = append(listeners, lanLn)
		allowedHosts[addr] = struct{}{}
		urls = append(urls, "http://"+addr+prefix)
	}
	cs := &captchaServer{
		listeners:      listeners,
		allowedHosts:   allowedHosts,
		prefix:         prefix,
		url:            urls[0],
		urls:           urls,
		origin:         "http://" + host,
		token:          []byte(token),
		status:         captchaStatusWaiting,
		changed:        make(chan struct{}),
		pendingPages:   make(map[string]struct{}),
		finalDelivered: make(chan struct{}),
	}
	mux := http.NewServeMux()
	mux.HandleFunc(prefix, cs.handleRequest)
	cs.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	for _, l := range listeners {
		go func(ln net.Listener) {
			_ = cs.srv.Serve(ln)
		}(l)
	}
	return cs, nil
}

func (cs *captchaServer) URL() string {
	return cs.url
}

func (cs *captchaServer) URLs() []string {
	return slices.Clone(cs.urls)
}

func detectPrivateIPv4s() []netip.Addr {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := make(map[netip.Addr]struct{})
	var ips []netip.Addr
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, raw := range addrs {
			ipNet, ok := raw.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if !addr.Is4() || !addr.IsPrivate() {
				continue
			}
			// Skip IPv4 network addresses (e.g. .0 on a /24 virtual bridge on macOS).
			if ones, bits := ipNet.Mask.Size(); bits == 32 && ones <= 30 {
				if addr == netip.PrefixFrom(addr, ones).Masked().Addr() {
					continue
				}
			}
			if _, dup := seen[addr]; dup {
				continue
			}
			seen[addr] = struct{}{}
			ips = append(ips, addr)
		}
	}
	slices.SortFunc(ips, netip.Addr.Compare)
	return ips
}

func (cs *captchaServer) prompt(ctx context.Context, ch easyconnect.Challenge) (string, error) {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(ch.Image))
	if err != nil || cfg.Width < 1 || cfg.Height < 1 || cfg.Width > 2048 || cfg.Height > 2048 {
		return "", errors.New("验证码图片无效或尺寸过大")
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	resultCh := make(chan captchaOutcome, 1)
	cs.mu.Lock()
	if cs.closed {
		cs.mu.Unlock()
		return "", context.Canceled
	}
	cs.seq++
	cs.status = captchaStatusReady
	cs.message = ch.Message
	cs.kind = ch.Kind
	cs.width = cfg.Width
	cs.height = cfg.Height
	cs.canSw = ch.CanSwitchCaptcha
	cs.image = bytes.Clone(ch.Image)
	cs.mimeType = http.DetectContentType(ch.Image)
	cs.resultCh = resultCh
	cs.notifyLocked()
	cs.mu.Unlock()

	select {
	case outcome := <-resultCh:
		return outcome.answer, outcome.err
	case <-ctx.Done():
		cs.setFinalStatus(captchaStatusFailed, "验证已取消，请返回终端查看。")
		return "", ctx.Err()
	}
}

func (cs *captchaServer) notifyTerminalStep(kind string) {
	msg := terminalStepMessage(kind)
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.closed || cs.status == captchaStatusDone || cs.status == captchaStatusFailed {
		return
	}
	cs.seq++
	cs.status = captchaStatusWaiting
	cs.message = msg
	cs.image = nil
	cs.resultCh = nil
	cs.notifyLocked()
}

func terminalStepMessage(kind string) string {
	switch kind {
	case "sms", "sms-phone", "bind-phone":
		return "请返回终端继续完成短信验证码验证。"
	case "radius":
		return "请返回终端输入 RADIUS 口令。"
	case "topsec-kick":
		return "请返回终端确认是否结束旧会话并登录。"
	case "totp", "bind-totp", "custom-token":
		return "请返回终端继续完成动态口令验证。"
	case "secondary":
		return "请返回终端选择二次认证方式。"
	case "device", "device-apply", "test-device":
		return "请返回终端继续完成设备验证。"
	case "alert":
		return "请返回终端确认网关策略告警。"
	case "password":
		return "请返回终端继续完成密码修改。"
	default:
		return "请返回终端继续完成后续验证。"
	}
}

func (cs *captchaServer) finish(ok bool) {
	if ok {
		cs.setFinalStatus(captchaStatusDone, "验证通过，可以关闭此页面。")
	} else {
		cs.setFinalStatus(captchaStatusFailed, "验证未通过或已取消，请返回终端查看。")
	}
	cs.mu.Lock()
	if cs.closed {
		cs.mu.Unlock()
		return
	}
	cs.closed = true
	waitForPages := len(cs.pendingPages) > 0
	cs.mu.Unlock()

	if waitForPages {
		// All pages share a single deadline, including tabs closed between polls.
		timer := time.NewTimer(captchaDoneGrace)
		defer timer.Stop()
		select {
		case <-cs.finalDelivered:
		case <-timer.C:
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = cs.srv.Shutdown(ctx)
}

func (cs *captchaServer) setFinalStatus(status, message string) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.status == captchaStatusDone || cs.status == captchaStatusFailed {
		return
	}
	cs.seq++
	cs.status = status
	cs.message = message
	cs.image = nil
	cs.resultCh = nil
	cs.notifyLocked()
}

func (cs *captchaServer) notifyLocked() {
	close(cs.changed)
	cs.changed = make(chan struct{})
}

func (cs *captchaServer) validRequest(r *http.Request) bool {
	if _, ok := cs.allowedHosts[r.Host]; !ok {
		return false
	}
	if !strings.HasPrefix(r.URL.Path, "/c/") {
		return false
	}
	rest := strings.TrimPrefix(r.URL.Path, "/c/")
	token, _, ok := strings.Cut(rest, "/")
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(token), cs.token) == 1
}

func setCommonSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
}

func (cs *captchaServer) handleRequest(w http.ResponseWriter, r *http.Request) {
	setCommonSecurityHeaders(w)
	if !cs.validRequest(r) {
		http.NotFound(w, r)
		return
	}
	sub := strings.TrimPrefix(r.URL.Path, cs.prefix)
	switch sub {
	case "":
		cs.handlePage(w, r)
	case "state":
		cs.handleState(w, r)
	case "image":
		cs.handleImage(w, r)
	case "action":
		cs.handleAction(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (cs *captchaServer) handlePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var nonceBytes [16]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	nonce := hex.EncodeToString(nonceBytes[:])
	csp := fmt.Sprintf(
		"default-src 'none'; img-src 'self'; style-src 'nonce-%s'; script-src 'nonce-%s'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
		nonce, nonce,
	)
	w.Header().Set("Content-Security-Policy", csp)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	page := strings.ReplaceAll(captchaPageTemplate, "{{NONCE}}", nonce)
	_, _ = io.WriteString(w, page)
}

func (cs *captchaServer) snapshotLocked() captchaStateResponse {
	resp := captchaStateResponse{
		Seq:     cs.seq,
		Status:  cs.status,
		Message: cs.message,
	}
	if cs.status == captchaStatusReady {
		resp.Kind = cs.kind
		resp.Width = cs.width
		resp.Height = cs.height
		resp.CanSwitch = cs.canSw
	}
	return resp
}

func (cs *captchaServer) handleState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var seen uint64
	if raw := r.URL.Query().Get("v"); raw != "" {
		seen, _ = strconv.ParseUint(raw, 10, 64)
	}
	hasSeen := r.URL.Query().Has("v")

	page := r.Header.Get("X-Captcha-Page")
	cs.mu.Lock()
	// Freeze the set of waiting pages at the final state. Bound it even if
	// a client supplies a different ID on every request.
	active := !cs.closed && (cs.status == captchaStatusReady || cs.status == captchaStatusWaiting)
	if active && len(page) <= maxCaptchaPageIDLen && len(cs.pendingPages) < maxCaptchaPages {
		cs.pendingPages[page] = struct{}{}
	}
	if active && hasSeen && cs.seq == seen {
		ch := cs.changed
		cs.mu.Unlock()
		timer := time.NewTimer(captchaPollTimeout)
		defer timer.Stop()
		select {
		case <-ch:
		case <-timer.C:
		case <-r.Context().Done():
			return
		}
		cs.mu.Lock()
	}
	resp := cs.snapshotLocked()
	cs.mu.Unlock()

	cs.writeState(w, r, resp)
}

// A page may receive its final result through a poll or its own cancel action.
func (cs *captchaServer) writeState(w http.ResponseWriter, r *http.Request, resp captchaStateResponse) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		return
	}
	if resp.Status != captchaStatusDone && resp.Status != captchaStatusFailed {
		return
	}
	if err := http.NewResponseController(w).Flush(); err != nil {
		return
	}
	page := r.Header.Get("X-Captcha-Page")
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if _, pending := cs.pendingPages[page]; pending {
		delete(cs.pendingPages, page)
		if cs.closed && len(cs.pendingPages) == 0 {
			close(cs.finalDelivered)
		}
	}
}

func (cs *captchaServer) handleImage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	cs.mu.Lock()
	data := cs.image
	mime := cs.mimeType
	ready := cs.status == captchaStatusReady && len(data) > 0
	cs.mu.Unlock()
	if !ready {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", mime)
	_, _ = w.Write(data)
}

func (cs *captchaServer) handleAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
		http.Error(w, "forbidden origin", http.StatusForbidden)
		return
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site == "cross-site" {
		http.Error(w, "forbidden fetch site", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxCaptchaBodyBytes)
	var req captchaActionRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		http.Error(w, "unexpected trailing json", http.StatusBadRequest)
		return
	}

	cs.mu.Lock()
	if cs.closed || cs.status != captchaStatusReady || cs.resultCh == nil || req.Seq != cs.seq {
		cs.mu.Unlock()
		http.Error(w, "challenge expired", http.StatusConflict)
		return
	}
	var outcome captchaOutcome
	nextStatus := captchaStatusWaiting
	nextMsg := "已提交，正在等待结果…"
	switch req.Action {
	case "submit":
		if cs.kind == "click-captcha" {
			if len(req.Points) == 0 {
				cs.mu.Unlock()
				http.Error(w, "empty points", http.StatusBadRequest)
				return
			}
			for _, pt := range req.Points {
				if pt[0] < 0 || pt[0] >= cs.width || pt[1] < 0 || pt[1] >= cs.height {
					cs.mu.Unlock()
					http.Error(w, "coordinate out of bounds", http.StatusBadRequest)
					return
				}
			}
			encoded, err := json.Marshal(req.Points)
			if err != nil {
				cs.mu.Unlock()
				http.Error(w, "encode error", http.StatusInternalServerError)
				return
			}
			outcome = captchaOutcome{answer: string(encoded)}
		} else {
			code := strings.TrimSpace(req.Code)
			if code == "" {
				cs.mu.Unlock()
				http.Error(w, "empty code", http.StatusBadRequest)
				return
			}
			outcome = captchaOutcome{answer: code}
		}
	case "refresh":
		outcome = captchaOutcome{err: easyconnect.ErrRefreshCaptcha}
		nextMsg = "正在获取新验证码…"
	case "switch":
		if !cs.canSw {
			cs.mu.Unlock()
			http.Error(w, "switch not supported", http.StatusBadRequest)
			return
		}
		outcome = captchaOutcome{err: easyconnect.ErrSwitchCaptcha}
		nextMsg = "正在切换验证码类型…"
	case "cancel":
		outcome = captchaOutcome{err: context.Canceled}
		nextStatus = captchaStatusFailed
		nextMsg = "已取消，请返回终端查看。"
	default:
		cs.mu.Unlock()
		http.Error(w, "invalid action", http.StatusBadRequest)
		return
	}
	resultCh := cs.resultCh
	cs.seq++
	cs.status = nextStatus
	cs.message = nextMsg
	cs.image = nil
	cs.resultCh = nil
	cs.notifyLocked()
	resp := cs.snapshotLocked()
	cs.mu.Unlock()

	resultCh <- outcome
	cs.writeState(w, r, resp)
}

func hasSSHEnv() bool {
	return os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != "" || os.Getenv("SSH_CLIENT") != ""
}

func detectGraphicalSession() bool {
	if hasSSHEnv() {
		return false
	}
	switch runtime.GOOS {
	case "darwin":
		_, err := exec.LookPath("open")
		return err == nil
	case "windows":
		return !strings.EqualFold(os.Getenv("SESSIONNAME"), "services")
	default:
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return false
		}
		_, err := exec.LookPath("xdg-open")
		return err == nil
	}
}

func openDefaultBrowser(targetURL string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", targetURL)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL)
	default:
		cmd = exec.Command("xdg-open", targetURL)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
