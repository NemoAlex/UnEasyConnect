package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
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

const (
	captchaStatusReady   = "ready"
	captchaStatusWaiting = "waiting"
	captchaStatusDone    = "done"
	captchaStatusFailed  = "failed"

	maxCaptchaBodyBytes = 4 << 10
	captchaPollTimeout  = 20 * time.Second
)

var (
	hasGraphicalSession   = detectGraphicalSession
	openBrowserFunc       = openDefaultBrowser
	isInteractiveTerminal = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }
	listPrivateIPv4s      = detectPrivateIPv4s
)

type captchaStateResponse struct {
	Seq       uint64 `json:"seq"`
	Status    string `json:"status"`
	Kind      string `json:"kind,omitempty"`
	Width     int    `json:"width,omitempty"`
	Height    int    `json:"height,omitempty"`
	CanSwitch bool   `json:"canSwitch,omitempty"`
	Message   string `json:"message,omitempty"`
}

type captchaActionRequest struct {
	Seq    uint64   `json:"seq"`
	Action string   `json:"action"`
	Code   string   `json:"code,omitempty"`
	Points [][2]int `json:"points,omitempty"`
}

type captchaOutcome struct {
	answer string
	err    error
}

type captchaServer struct {
	srv          *http.Server
	listeners    []net.Listener
	allowedHosts map[string]struct{}
	prefix       string
	url          string
	urls         []string
	origin       string
	token        []byte

	mu       sync.Mutex
	seq      uint64
	status   string
	message  string
	kind     string
	width    int
	height   int
	canSw    bool
	image    []byte
	mimeType string
	resultCh chan captchaOutcome
	changed  chan struct{}
	pollers  sync.WaitGroup
	closed   bool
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
		listeners:    listeners,
		allowedHosts: allowedHosts,
		prefix:       prefix,
		url:          urls[0],
		urls:         urls,
		origin:       "http://" + host,
		token:        []byte(token),
		status:       captchaStatusWaiting,
		changed:      make(chan struct{}),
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
	cs.message = ""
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
	cs.notifyLocked()
	cs.mu.Unlock()

	if ok {
		done := make(chan struct{})
		go func() {
			cs.pollers.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(1200 * time.Millisecond):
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
	cs.pollers.Add(1)
	defer cs.pollers.Done()

	var seen uint64
	if raw := r.URL.Query().Get("v"); raw != "" {
		_, _ = fmt.Sscanf(raw, "%d", &seen)
	}
	hasSeen := r.URL.Query().Has("v")

	cs.mu.Lock()
	if hasSeen && cs.seq == seen && cs.status != captchaStatusDone && cs.status != captchaStatusFailed && !cs.closed {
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

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(resp)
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
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(resp)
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
	return cmd.Start()
}

const captchaPageTemplate = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="color-scheme" content="light dark">
<title>UnEasyConnect 验证码</title>
<style nonce="{{NONCE}}">
  :root {
    --bg-light: #f3f4f6;
    --bg-dark: #111827;
    --card-light: #ffffff;
    --card-dark: #1f2937;
    --text-light: #111827;
    --text-dark: #f9fafb;
    --muted-light: #6b7280;
    --muted-dark: #9ca3af;
    --border-light: #d1d5db;
    --border-dark: #374151;
    --brand-light: #2563eb;
    --brand-dark: #3b82f6;
    --brand-hover-light: #1d4ed8;
    --brand-hover-dark: #60a5fa;
    --ok-light: #15803d;
    --ok-dark: #4ade80;
    --err-light: #b91c1c;
    --err-dark: #f87171;
    --shadow-light: 0 4px 20px rgba(0, 0, 0, 0.08);
    --shadow-dark: 0 4px 24px rgba(0, 0, 0, 0.45);

    --bg: var(--bg-light);
    --card: var(--card-light);
    --text: var(--text-light);
    --muted: var(--muted-light);
    --border: var(--border-light);
    --brand: var(--brand-light);
    --brand-hover: var(--brand-hover-light);
    --ok: var(--ok-light);
    --err: var(--err-light);
    --shadow: var(--shadow-light);

    color-scheme: light dark;
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: var(--bg-dark);
      --card: var(--card-dark);
      --text: var(--text-dark);
      --muted: var(--muted-dark);
      --border: var(--border-dark);
      --brand: var(--brand-dark);
      --brand-hover: var(--brand-hover-dark);
      --ok: var(--ok-dark);
      --err: var(--err-dark);
      --shadow: var(--shadow-dark);
    }
  }
  @supports (color: light-dark(white, black)) {
    :root {
      --bg: light-dark(var(--bg-light), var(--bg-dark));
      --card: light-dark(var(--card-light), var(--card-dark));
      --text: light-dark(var(--text-light), var(--text-dark));
      --muted: light-dark(var(--muted-light), var(--muted-dark));
      --border: light-dark(var(--border-light), var(--border-dark));
      --brand: light-dark(var(--brand-light), var(--brand-dark));
      --brand-hover: light-dark(var(--brand-hover-light), var(--brand-hover-dark));
      --ok: light-dark(var(--ok-light), var(--ok-dark));
      --err: light-dark(var(--err-light), var(--err-dark));
      --shadow: light-dark(var(--shadow-light), var(--shadow-dark));
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    min-height: 100vh;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
  }
  .card {
    width: 100%;
    max-width: 520px;
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 14px;
    box-shadow: var(--shadow);
    padding: 24px;
  }
  .header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 12px;
  }
  h1 {
    margin: 0;
    font-size: 18px;
    font-weight: 600;
  }
  .badge {
    font-size: 12px;
    color: var(--muted);
    border: 1px solid var(--border);
    border-radius: 999px;
    padding: 2px 10px;
    white-space: nowrap;
  }
  .hint {
    margin: 0 0 16px;
    font-size: 14px;
    color: var(--muted);
  }
  .stage {
    display: flex;
    justify-content: center;
    margin-bottom: 14px;
  }
  .img-wrap {
    position: relative;
    display: inline-block;
    max-width: 100%;
    line-height: 0;
    background: #fff;
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
    user-select: none;
  }
  .img-wrap.clickable { cursor: crosshair; }
  .img-wrap img {
    display: block;
    max-width: 100%;
    height: auto;
  }
  .marker {
    position: absolute;
    width: 24px;
    height: 24px;
    border-radius: 50%;
    background: var(--brand);
    color: #fff;
    border: 2px solid #fff;
    font-size: 12px;
    font-weight: 700;
    line-height: 20px;
    text-align: center;
    transform: translate(-50%, -50%);
    pointer-events: none;
    box-shadow: 0 2px 6px rgba(0, 0, 0, 0.35);
  }
  .click-meta {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 13px;
    color: var(--muted);
    margin-bottom: 14px;
  }
  .click-meta-actions { display: flex; gap: 8px; }
  .field {
    display: flex;
    flex-direction: column;
    gap: 6px;
    margin-bottom: 14px;
  }
  .field label {
    font-size: 13px;
    color: var(--muted);
  }
  .field input {
    width: 100%;
    padding: 10px 12px;
    font-size: 16px;
    color: var(--text);
    background: transparent;
    border: 1px solid var(--border);
    border-radius: 8px;
    outline: none;
  }
  .field input:focus {
    border-color: var(--brand);
    box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.18);
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    justify-content: flex-end;
    gap: 8px;
    margin-top: 8px;
  }
  button {
    padding: 8px 14px;
    font-size: 14px;
    font-weight: 500;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: transparent;
    color: var(--text);
    cursor: pointer;
  }
  button:hover:not(:disabled) { border-color: var(--brand); color: var(--brand); }
  button:disabled { opacity: 0.45; cursor: not-allowed; }
  button.primary {
    background: var(--brand);
    border-color: var(--brand);
    color: #fff;
  }
  button.primary:hover:not(:disabled) {
    background: var(--brand-hover);
    border-color: var(--brand-hover);
    color: #fff;
  }
  button.small { padding: 4px 10px; font-size: 12px; }
  .notice {
    padding: 14px;
    border-radius: 8px;
    border: 1px solid var(--border);
    font-size: 14px;
    line-height: 1.5;
    text-align: center;
  }
  .notice.ok { color: var(--ok); border-color: var(--ok); }
  .notice.err { color: var(--err); border-color: var(--err); }
  .hidden { display: none !important; }
  .error-line {
    margin: 10px 0 0;
    font-size: 13px;
    color: var(--err);
    min-height: 18px;
  }
</style>
</head>
<body>
<main class="card">
  <div class="header">
    <h1>UnEasyConnect 验证码</h1>
    <span id="modeBadge" class="badge hidden"></span>
  </div>
  <p id="hint" class="hint">正在加载验证码…</p>

  <section id="captchaArea" class="hidden">
    <div class="stage">
      <div id="imgWrap" class="img-wrap">
        <img id="captchaImg" alt="验证码" draggable="false">
      </div>
    </div>

    <div id="clickControls" class="click-meta hidden">
      <span id="clickCount">已选择 0 个点</span>
      <div class="click-meta-actions">
        <button id="undoBtn" type="button" class="small">撤销</button>
        <button id="clearBtn" type="button" class="small">清空</button>
      </div>
    </div>

    <form id="textForm" class="hidden">
      <div class="field">
        <label for="codeInput">验证码字符</label>
        <input id="codeInput" type="text" autocomplete="off" autocapitalize="off" spellcheck="false" required placeholder="请输入图中字符">
      </div>
    </form>

    <div class="actions">
      <button id="switchBtn" type="button" class="hidden"></button>
      <button id="refreshBtn" type="button">换一张</button>
      <button id="cancelBtn" type="button">取消</button>
      <button id="submitBtn" type="button" class="primary" disabled>提交</button>
    </div>
  </section>

  <div id="statusBox" class="notice hidden"></div>
  <p id="errorLine" class="error-line" role="alert"></p>
</main>
<script nonce="{{NONCE}}">
(() => {
  const els = {
    modeBadge: document.getElementById('modeBadge'),
    hint: document.getElementById('hint'),
    captchaArea: document.getElementById('captchaArea'),
    imgWrap: document.getElementById('imgWrap'),
    captchaImg: document.getElementById('captchaImg'),
    clickControls: document.getElementById('clickControls'),
    clickCount: document.getElementById('clickCount'),
    undoBtn: document.getElementById('undoBtn'),
    clearBtn: document.getElementById('clearBtn'),
    textForm: document.getElementById('textForm'),
    codeInput: document.getElementById('codeInput'),
    switchBtn: document.getElementById('switchBtn'),
    refreshBtn: document.getElementById('refreshBtn'),
    cancelBtn: document.getElementById('cancelBtn'),
    submitBtn: document.getElementById('submitBtn'),
    statusBox: document.getElementById('statusBox'),
    errorLine: document.getElementById('errorLine'),
  };

  let state = { seq: 0, status: '', kind: '', width: 0, height: 0, canSwitch: false };
  let points = [];
  let busy = false;
  let stopped = false;

  function setError(msg) {
    els.errorLine.textContent = msg || '';
  }

  function renderMarkers() {
    for (const node of els.imgWrap.querySelectorAll('.marker')) {
      node.remove();
    }
    const nw = state.width || els.captchaImg.naturalWidth || 1;
    const nh = state.height || els.captchaImg.naturalHeight || 1;
    points.forEach((pt, idx) => {
      const m = document.createElement('div');
      m.className = 'marker';
      m.textContent = String(idx + 1);
      m.style.left = (((pt[0] + 0.5) / nw) * 100) + '%';
      m.style.top = (((pt[1] + 0.5) / nh) * 100) + '%';
      els.imgWrap.appendChild(m);
    });
    els.clickCount.textContent = '已选择 ' + points.length + ' 个点';
    els.undoBtn.disabled = busy || points.length === 0;
    els.clearBtn.disabled = busy || points.length === 0;
    syncSubmitDisabled();
  }

  function syncSubmitDisabled() {
    if (busy || state.status !== 'ready') {
      els.submitBtn.disabled = true;
      return;
    }
    if (state.kind === 'click-captcha') {
      els.submitBtn.disabled = points.length === 0;
    } else {
      els.submitBtn.disabled = els.codeInput.value.trim() === '';
    }
  }

  function setBusy(v) {
    busy = v;
    els.switchBtn.disabled = v;
    els.refreshBtn.disabled = v;
    els.cancelBtn.disabled = v;
    els.codeInput.disabled = v;
    els.undoBtn.disabled = v || points.length === 0;
    els.clearBtn.disabled = v || points.length === 0;
    syncSubmitDisabled();
  }

  function applyState(next) {
    if (next.seq < state.seq) return;
    const seqChanged = next.seq !== state.seq;
    state = next;

    if (next.status === 'done' || next.status === 'failed') {
      stopped = true;
      els.captchaArea.classList.add('hidden');
      els.modeBadge.classList.add('hidden');
      els.hint.classList.add('hidden');
      els.statusBox.classList.remove('hidden', 'ok', 'err');
      els.statusBox.classList.add(next.status === 'done' ? 'ok' : 'err');
      els.statusBox.textContent = next.message || (next.status === 'done' ? '验证通过，可以关闭此页面。' : '验证未通过或已取消，请返回终端查看。');
      setError('');
      return;
    }

    if (next.status !== 'ready') {
      els.captchaArea.classList.add('hidden');
      els.modeBadge.classList.add('hidden');
      els.hint.classList.add('hidden');
      els.statusBox.classList.remove('hidden', 'ok', 'err');
      els.statusBox.textContent = next.message || '正在等待验证码…';
      return;
    }

    els.statusBox.classList.add('hidden');
    els.hint.classList.remove('hidden');
    els.modeBadge.classList.remove('hidden');
    els.captchaArea.classList.remove('hidden');
    setBusy(false);

    const isClick = next.kind === 'click-captcha';
    els.modeBadge.textContent = isClick ? '点选验证码' : '字符验证码';
    els.hint.textContent = isClick
      ? '请按图片提示依次点选，完成后点击「提交」。'
      : '请输入图中的字符，完成后点击「提交」。';
    els.imgWrap.classList.toggle('clickable', isClick);
    els.clickControls.classList.toggle('hidden', !isClick);
    els.textForm.classList.toggle('hidden', isClick);

    if (next.canSwitch) {
      els.switchBtn.classList.remove('hidden');
      els.switchBtn.textContent = isClick ? '改为字符' : '改为点选';
    } else {
      els.switchBtn.classList.add('hidden');
    }

    if (seqChanged) {
      points = [];
      els.codeInput.value = '';
      setError('');
      els.captchaImg.src = 'image?v=' + encodeURIComponent(String(next.seq));
      renderMarkers();
      if (!isClick) {
        els.codeInput.focus();
      }
    }
  }

  async function sendAction(payload) {
    if (busy || state.status !== 'ready') return;
    setError('');
    setBusy(true);
    try {
      const res = await fetch('action', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(Object.assign({ seq: state.seq }, payload)),
      });
      if (!res.ok) {
        if (res.status === 409) {
          setBusy(false);
          return;
        }
        const msg = (await res.text()).trim();
        setError('操作失败：' + (msg || res.statusText));
        setBusy(false);
        return;
      }
      const next = await res.json();
      applyState(next);
    } catch (_) {
      setError('无法连接到本地验证服务，请返回终端查看。');
      setBusy(false);
    }
  }

  els.captchaImg.addEventListener('click', (e) => {
    if (busy || state.status !== 'ready' || state.kind !== 'click-captcha') return;
    const rect = els.captchaImg.getBoundingClientRect();
    const nw = state.width || els.captchaImg.naturalWidth;
    const nh = state.height || els.captchaImg.naturalHeight;
    if (!rect.width || !rect.height || !nw || !nh) return;
    const x = Math.max(0, Math.min(nw - 1, Math.floor(((e.clientX - rect.left) * nw) / rect.width)));
    const y = Math.max(0, Math.min(nh - 1, Math.floor(((e.clientY - rect.top) * nh) / rect.height)));
    points.push([x, y]);
    renderMarkers();
  });

  els.undoBtn.addEventListener('click', () => {
    if (busy || points.length === 0) return;
    points.pop();
    renderMarkers();
  });

  els.clearBtn.addEventListener('click', () => {
    if (busy || points.length === 0) return;
    points = [];
    renderMarkers();
  });

  els.codeInput.addEventListener('input', syncSubmitDisabled);

  els.textForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const code = els.codeInput.value.trim();
    if (!code) return;
    sendAction({ action: 'submit', code });
  });

  els.submitBtn.addEventListener('click', () => {
    if (state.kind === 'click-captcha') {
      if (points.length === 0) return;
      sendAction({ action: 'submit', points });
    } else {
      const code = els.codeInput.value.trim();
      if (!code) return;
      sendAction({ action: 'submit', code });
    }
  });

  els.refreshBtn.addEventListener('click', () => sendAction({ action: 'refresh' }));
  els.switchBtn.addEventListener('click', () => sendAction({ action: 'switch' }));
  els.cancelBtn.addEventListener('click', () => sendAction({ action: 'cancel' }));

  async function poll() {
    let first = true;
    let failures = 0;
    while (!stopped) {
      try {
        const url = first ? 'state' : 'state?v=' + encodeURIComponent(String(state.seq));
        first = false;
        const res = await fetch(url, { cache: 'no-store' });
        if (!res.ok) {
          throw new Error('http ' + res.status);
        }
        failures = 0;
        const next = await res.json();
        applyState(next);
      } catch (_) {
        if (stopped) return;
        failures += 1;
        if (failures >= 5) {
          applyState({ seq: state.seq + 1, status: 'failed', message: '本地验证服务已关闭，请返回终端查看。' });
          return;
        }
        await new Promise((r) => setTimeout(r, 800));
      }
    }
  }

  poll();
})();
</script>
</body>
</html>
`
