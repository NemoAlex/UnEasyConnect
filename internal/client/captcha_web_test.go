package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"image"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"uneasyconnect/internal/easyconnect"
)

func makeTestCaptchaPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewGray(image.Rect(0, 0, w, h))); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func getState(t *testing.T, url string) captchaStateResponse {
	t.Helper()
	return getPageState(t, url, "")
}

func getPageState(t *testing.T, url, page string) captchaStateResponse {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Captcha-Page", page)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected state status: %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var st captchaStateResponse
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func postAction(t *testing.T, url string, req captchaActionRequest, headers map[string]string) *http.Response {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	httpReq, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		httpReq.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(httpReq)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestCaptchaServerClickAndSecurity(t *testing.T) {
	cs, err := startCaptchaServer()
	if err != nil {
		t.Fatal(err)
	}
	defer cs.finish(false)

	img := makeTestCaptchaPNG(t, 120, 80)
	type promptRes struct {
		answer string
		err    error
	}
	done := make(chan promptRes, 1)
	go func() {
		a, e := cs.prompt(t.Context(), easyconnect.Challenge{
			Kind:             "click-captcha",
			Image:            img,
			CanSwitchCaptcha: true,
		})
		done <- promptRes{a, e}
	}()

	var st captchaStateResponse
	for range 50 {
		st = getState(t, cs.URL()+"state")
		if st.Status == captchaStatusReady {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st.Status != captchaStatusReady || st.Kind != "click-captcha" || st.Width != 120 || st.Height != 80 || !st.CanSwitch {
		t.Fatalf("unexpected state: %+v", st)
	}

	// Page serves strict CSP nonce and dark-mode metadata.
	pageResp, err := http.Get(cs.URL())
	if err != nil {
		t.Fatal(err)
	}
	pageBytes, _ := io.ReadAll(pageResp.Body)
	pageResp.Body.Close()
	page := string(pageBytes)
	csp := pageResp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'nonce-") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("missing CSP protections: %q", csp)
	}
	if strings.Contains(page, "{{NONCE}}") || !strings.Contains(page, `name="color-scheme" content="light dark"`) {
		t.Fatal("page template not rendered properly")
	}

	// Wrong token rejected.
	badTokenResp, err := http.Get(cs.origin + "/c/00000000000000000000000000000000/state")
	if err != nil {
		t.Fatal(err)
	}
	badTokenResp.Body.Close()
	if badTokenResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for wrong token, got %d", badTokenResp.StatusCode)
	}

	// DNS rebinding Host header rejected.
	hostReq, _ := http.NewRequest(http.MethodGet, cs.URL()+"state", nil)
	hostReq.Host = "evil.example"
	hostResp, err := http.DefaultClient.Do(hostReq)
	if err != nil {
		t.Fatal(err)
	}
	hostResp.Body.Close()
	if hostResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for wrong host, got %d", hostResp.StatusCode)
	}

	// Cross-origin Origin and Sec-Fetch-Site rejected on POST.
	originResp := postAction(t, cs.URL()+"action", captchaActionRequest{Seq: st.Seq, Action: "refresh"}, map[string]string{"Origin": "https://evil.example"})
	originResp.Body.Close()
	if originResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got %d", originResp.StatusCode)
	}
	siteResp := postAction(t, cs.URL()+"action", captchaActionRequest{Seq: st.Seq, Action: "refresh"}, map[string]string{"Sec-Fetch-Site": "cross-site"})
	siteResp.Body.Close()
	if siteResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site POST, got %d", siteResp.StatusCode)
	}

	// Invalid click submissions rejected (including strict JSON pair/integer checks).
	for _, pts := range []captchaPoints{nil, {{120, 10}}, {{-1, 5}}} {
		r := postAction(t, cs.URL()+"action", captchaActionRequest{Seq: st.Seq, Action: "submit", Points: pts}, nil)
		r.Body.Close()
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid points %v, got %d", pts, r.StatusCode)
		}
	}
	for _, rawPts := range []string{
		`[[12]]`,
		`[[12,34,56]]`,
		`[[12.5,34]]`,
		`[["12",34]]`,
		`[[null,34]]`,
		`[[12,34],null]`,
		`[[1e2,3]]`,
		`[{}]`,
		`null`,
	} {
		payload := `{"seq":` + jsonNumber(st.Seq) + `,"action":"submit","points":` + rawPts + `}`
		req, _ := http.NewRequest(http.MethodPost, cs.URL()+"action", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for malformed points %s, got %d", rawPts, resp.StatusCode)
		}
	}

	// Unknown JSON field rejected.
	rawReq, _ := http.NewRequest(http.MethodPost, cs.URL()+"action", strings.NewReader(`{"seq":1,"action":"refresh","extra":true}`))
	rawReq.Header.Set("Content-Type", "application/json")
	rawResp, err := http.DefaultClient.Do(rawReq)
	if err != nil {
		t.Fatal(err)
	}
	rawResp.Body.Close()
	if rawResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown field, got %d", rawResp.StatusCode)
	}

	// Image matches exact bytes.
	imgResp, err := http.Get(cs.URL() + "image")
	if err != nil {
		t.Fatal(err)
	}
	gotImg, _ := io.ReadAll(imgResp.Body)
	imgResp.Body.Close()
	if imgResp.StatusCode != http.StatusOK || !bytes.Equal(gotImg, img) {
		t.Fatalf("image mismatch: status=%d len=%d", imgResp.StatusCode, len(gotImg))
	}

	// Valid submission succeeds; duplicate submit gets 409.
	okResp := postAction(t, cs.URL()+"action", captchaActionRequest{
		Seq:    st.Seq,
		Action: "submit",
		Points: [][2]int{{12, 34}, {56, 78}},
	}, map[string]string{"Origin": cs.origin})
	okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for valid submit, got %d", okResp.StatusCode)
	}
	dupResp := postAction(t, cs.URL()+"action", captchaActionRequest{
		Seq:    st.Seq,
		Action: "submit",
		Points: [][2]int{{1, 2}},
	}, nil)
	dupResp.Body.Close()
	if dupResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate submit, got %d", dupResp.StatusCode)
	}

	res := <-done
	if res.err != nil || res.answer != "[[12,34],[56,78]]" {
		t.Fatalf("unexpected prompt result: answer=%q err=%v", res.answer, res.err)
	}
}

func TestCaptchaServerReuseRefreshSwitchAndFinish(t *testing.T) {
	origGUI, origOpen, origTerm := hasGraphicalSession, openBrowserFunc, isInteractiveTerminal
	defer func() {
		hasGraphicalSession, openBrowserFunc, isInteractiveTerminal = origGUI, origOpen, origTerm
	}()

	var opened atomic.Int32
	openedURLCh := make(chan string, 4)
	hasGraphicalSession = func() bool { return true }
	isInteractiveTerminal = func() bool { return true }
	openBrowserFunc = func(u string) error {
		opened.Add(1)
		openedURLCh <- u
		return nil
	}

	var cfg Config
	defer cfg.closeCaptchaWeb(false)
	img := makeTestCaptchaPNG(t, 100, 60)

	// Step 1: click-captcha -> refresh
	resCh := make(chan captchaOutcome, 1)
	go func() {
		a, e, handled := cfg.promptCaptchaInBrowser(t.Context(), easyconnect.Challenge{
			Kind:             "click-captcha",
			Image:            img,
			CanSwitchCaptcha: true,
		})
		if !handled {
			e = errors.New("expected handled")
		}
		resCh <- captchaOutcome{a, e}
	}()
	openedURL := <-openedURLCh
	st := waitReady(t, openedURL)
	r := postAction(t, openedURL+"action", captchaActionRequest{Seq: st.Seq, Action: "refresh"}, nil)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("refresh status=%d", r.StatusCode)
	}
	if out := <-resCh; !errors.Is(out.err, easyconnect.ErrRefreshCaptcha) {
		t.Fatalf("expected ErrRefreshCaptcha, got %v", out.err)
	}

	// Step 2: click-captcha -> switch to text (same browser tab!)
	go func() {
		a, e, handled := cfg.promptCaptchaInBrowser(t.Context(), easyconnect.Challenge{
			Kind:             "click-captcha",
			Image:            img,
			CanSwitchCaptcha: true,
		})
		if !handled {
			e = errors.New("expected handled")
		}
		resCh <- captchaOutcome{a, e}
	}()
	st = waitReadyAfter(t, openedURL, st.Seq)
	r = postAction(t, openedURL+"action", captchaActionRequest{Seq: st.Seq, Action: "switch"}, nil)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("switch status=%d", r.StatusCode)
	}
	if out := <-resCh; !errors.Is(out.err, easyconnect.ErrSwitchCaptcha) {
		t.Fatalf("expected ErrSwitchCaptcha, got %v", out.err)
	}

	// Step 3: text captcha (CanSwitchCaptcha=false) -> submit code
	go func() {
		a, e, handled := cfg.promptCaptchaInBrowser(t.Context(), easyconnect.Challenge{
			Kind:             "captcha",
			Image:            img,
			CanSwitchCaptcha: false,
		})
		if !handled {
			e = errors.New("expected handled")
		}
		resCh <- captchaOutcome{a, e}
	}()
	st = waitReadyAfter(t, openedURL, st.Seq)
	badSw := postAction(t, openedURL+"action", captchaActionRequest{Seq: st.Seq, Action: "switch"}, nil)
	badSw.Body.Close()
	if badSw.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when switch disallowed, got %d", badSw.StatusCode)
	}
	blank := postAction(t, openedURL+"action", captchaActionRequest{Seq: st.Seq, Action: "submit", Code: "   "}, nil)
	blank.Body.Close()
	if blank.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for blank code, got %d", blank.StatusCode)
	}
	ok := postAction(t, openedURL+"action", captchaActionRequest{Seq: st.Seq, Action: "submit", Code: " Ab12 "}, nil)
	ok.Body.Close()
	if ok.StatusCode != http.StatusOK {
		t.Fatalf("submit status=%d", ok.StatusCode)
	}
	if out := <-resCh; out.err != nil || out.answer != "Ab12" {
		t.Fatalf("unexpected text answer: %q %v", out.answer, out.err)
	}
	if opened.Load() != 1 {
		t.Fatalf("expected browser to open once, opened %d times", opened.Load())
	}

	// Long-poll receives done status immediately on finish(true).
	pollDone := make(chan captchaStateResponse, 1)
	go func() {
		pollDone <- getState(t, openedURL+"state?v="+jsonNumber(st.Seq+1))
	}()
	time.Sleep(30 * time.Millisecond)
	cfg.closeCaptchaWeb(true)
	final := <-pollDone
	if final.Status != captchaStatusDone {
		t.Fatalf("expected done status, got %+v", final)
	}
}

func TestCaptchaServerCancelAndContextCancel(t *testing.T) {
	cs, err := startCaptchaServer()
	if err != nil {
		t.Fatal(err)
	}
	defer cs.finish(false)
	img := makeTestCaptchaPNG(t, 80, 40)

	// Cancel from browser.
	outCh := make(chan error, 1)
	go func() {
		_, e := cs.prompt(t.Context(), easyconnect.Challenge{Kind: "captcha", Image: img})
		outCh <- e
	}()
	st := waitReady(t, cs.URL())
	r := postAction(t, cs.URL()+"action", captchaActionRequest{Seq: st.Seq, Action: "cancel"}, nil)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("cancel status=%d", r.StatusCode)
	}
	if err := <-outCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Cancel via ctx.
	ctx, cancel := context.WithCancel(t.Context())
	go func() {
		_, e := cs.prompt(ctx, easyconnect.Challenge{Kind: "captcha", Image: img})
		outCh <- e
	}()
	waitReadyAfter(t, cs.URL(), st.Seq)
	cancel()
	if err := <-outCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on ctx cancel, got %v", err)
	}
}

func TestCaptchaWebHeadlessAndBrowserOpenFailure(t *testing.T) {
	origGUI, origOpen, origTerm, origIPs := hasGraphicalSession, openBrowserFunc, isInteractiveTerminal, listPrivateIPv4s
	origStderr := os.Stderr
	defer func() {
		hasGraphicalSession, openBrowserFunc, isInteractiveTerminal, listPrivateIPv4s = origGUI, origOpen, origTerm, origIPs
		os.Stderr = origStderr
	}()

	img := makeTestCaptchaPNG(t, 80, 40)
	listPrivateIPv4s = func() []netip.Addr { return nil }

	// Non-TTY must print a usable link without launching a browser, even with a GUI.
	isInteractiveTerminal = func() bool { return false }
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stderr = wPipe

	var cfg Config
	defer cfg.closeCaptchaWeb(false)
	var browserCalled atomic.Bool
	hasGraphicalSession = func() bool { return true }
	openBrowserFunc = func(string) error {
		browserCalled.Store(true)
		return nil
	}
	resCh := make(chan captchaOutcome, 1)
	go func() {
		a, e, handled := cfg.promptCaptchaInBrowser(t.Context(), easyconnect.Challenge{Kind: "captcha", Image: img})
		if !handled {
			e = errors.New("expected handled")
		}
		resCh <- captchaOutcome{a, e}
	}()
	urlCh := make(chan string, 1)
	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		scanner := bufio.NewScanner(rPipe)
		sent := false
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if !sent && strings.HasPrefix(line, "http://") {
				urlCh <- line
				sent = true
			}
		}
	}()
	printedURL := <-urlCh
	if browserCalled.Load() {
		t.Fatal("expected no browser open attempt without a TTY")
	}
	if !strings.HasPrefix(printedURL, "http://127.0.0.1:") {
		t.Fatalf("unexpected printed URL: %q", printedURL)
	}
	st := waitReady(t, printedURL)
	r := postAction(t, printedURL+"action", captchaActionRequest{Seq: st.Seq, Action: "submit", Code: "ok"}, nil)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("submit status=%d", r.StatusCode)
	}
	if out := <-resCh; out.err != nil || out.answer != "ok" {
		t.Fatalf("unexpected headless result: %+v", out)
	}
	os.Stderr = origStderr
	wPipe.Close()
	<-drainDone
	rPipe.Close()
	if d := time.Until(cfg.captchaWeb.deadline); d <= 0 || d > 3*time.Minute {
		t.Fatal("invalid timeout", d)
	}
	cfg.captchaWeb.deadline = time.Now().Add(-time.Second)
	if _, err, handled := cfg.promptCaptchaInBrowser(t.Context(), easyconnect.Challenge{Kind: "click-captcha", Image: img}); !handled || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("deadline reset", err)
	}

	if cfg.captchaWeb != nil {
		t.Fatal("server not closed")
	}
	isInteractiveTerminal = func() bool { return true }
	// Browser launch failure -> keeps web server running so printed URLs remain usable.
	openedURLCh := make(chan string, 1)
	hasGraphicalSession = func() bool { return true }
	openBrowserFunc = func(u string) error {
		openedURLCh <- u
		return errors.New("no browser")
	}
	go func() {
		a, e, handled := cfg.promptCaptchaInBrowser(t.Context(), easyconnect.Challenge{Kind: "captcha", Image: img})
		if !handled {
			e = errors.New("expected handled")
		}
		resCh <- captchaOutcome{a, e}
	}()
	manualURL := <-openedURLCh
	st = waitReady(t, manualURL)
	r = postAction(t, manualURL+"action", captchaActionRequest{Seq: st.Seq, Action: "submit", Code: "manual"}, nil)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("submit status=%d", r.StatusCode)
	}
	if out := <-resCh; out.err != nil || out.answer != "manual" {
		t.Fatalf("unexpected manual result: %+v", out)
	}
	cfg.closeCaptchaWeb(true)

	// Explicit terminal mode must also disable the web page without a TTY.
	isInteractiveTerminal = func() bool { return false }
	if _, _, handled := cfg.promptCaptchaInBrowser(withCaptchaTerminal(t.Context()), easyconnect.Challenge{Kind: "captcha", Image: img}); handled {
		t.Fatal("expected not handled when -captcha terminal is active")
	}

	// Invalid -captcha flag rejected by Run.
	if err := Run(t.Context(), []string{"-captcha", "invalid", "-config", "missing.yaml"}, io.Discard); err == nil || !strings.Contains(err.Error(), "-captcha") {
		t.Fatalf("expected -captcha validation error, got %v", err)
	}

	// SSH env disables graphical auto-open detection.
	t.Setenv("SSH_TTY", "/dev/pts/0")
	if detectGraphicalSession() {
		t.Fatal("expected detectGraphicalSession false under SSH")
	}
}

func TestCaptchaServerConcurrentFinishAndMFAHandoff(t *testing.T) {
	cs, err := startCaptchaServer()
	if err != nil {
		t.Fatal(err)
	}
	img := makeTestCaptchaPNG(t, 80, 40)
	resCh := make(chan captchaOutcome, 1)
	go func() {
		a, e := cs.prompt(t.Context(), easyconnect.Challenge{Kind: "captcha", Image: img, Message: "请核对原密码"})
		resCh <- captchaOutcome{a, e}
	}()
	st := waitReady(t, cs.URL())
	if st.Message != "请核对原密码" {
		t.Fatal("missing password retry notice")
	}

	// Submit captcha, then transition to SMS step before finishing login.
	r := postAction(t, cs.URL()+"action", captchaActionRequest{Seq: st.Seq, Action: "submit", Code: "ab12"}, nil)
	r.Body.Close()
	if r.StatusCode != http.StatusOK {
		t.Fatalf("submit status=%d", r.StatusCode)
	}
	if out := <-resCh; out.err != nil || out.answer != "ab12" {
		t.Fatalf("unexpected submit outcome: %+v", out)
	}

	pollCh := make(chan captchaStateResponse, 1)
	go func() {
		pollCh <- getState(t, cs.URL()+"state?v="+jsonNumber(st.Seq+1))
	}()
	time.Sleep(20 * time.Millisecond)
	cs.notifyTerminalStep("sms")
	mfaState := <-pollCh
	if mfaState.Status != captchaStatusWaiting || !strings.Contains(mfaState.Message, "终端") || !strings.Contains(mfaState.Message, "短信") {
		t.Fatalf("unexpected MFA handoff state: %+v", mfaState)
	}

	// Delayed poll after finish(true) still receives done status (between-polls window).
	finished := make(chan struct{})
	go func() {
		cs.finish(true)
		close(finished)
	}()
	time.Sleep(40 * time.Millisecond)
	final := getState(t, cs.URL()+"state?v="+jsonNumber(mfaState.Seq))
	if final.Status != captchaStatusDone {
		t.Fatalf("expected done status for delayed poll, got %+v", final)
	}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("finish(true) did not return promptly after delivering done state")
	}
}

func TestCaptchaServerFinishWaitsForEachPage(t *testing.T) {
	for _, status := range []string{captchaStatusDone, captchaStatusFailed} {
		t.Run(status, func(t *testing.T) {
			cs, err := startCaptchaServer()
			if err != nil {
				t.Fatal(err)
			}
			defer cs.srv.Close()
			url := cs.URL() + "state"
			getPageState(t, url, "desktop")
			getPageState(t, url, "phone")
			cs.mu.Lock()
			changed := cs.changed
			cs.mu.Unlock()
			finished := make(chan struct{})
			go func() {
				cs.finish(status == captchaStatusDone)
				close(finished)
			}()
			<-changed
			// A duplicate poll from the first tab must not count for the second.
			for range 2 {
				if got := getPageState(t, url, "desktop"); got.Status != status {
					t.Fatalf("desktop got %+v, want %s", got, status)
				}
			}
			select {
			case <-finished:
				t.Fatal("server shut down between polls on the second page")
			case <-time.After(50 * time.Millisecond):
			}
			if got := getPageState(t, url, "phone"); got.Status != status {
				t.Fatalf("phone got %+v, want %s", got, status)
			}
			select {
			case <-finished:
			case <-time.After(time.Second):
				t.Fatal("server waited after both pages received the result")
			}
		})
	}
}

func TestCaptchaServerConcurrentPollAndFinishRace(t *testing.T) {
	for range 20 {
		cs, err := startCaptchaServer()
		if err != nil {
			t.Fatal(err)
		}
		stop := make(chan struct{})
		done := make(chan struct{})
		// Hammer /state concurrently with finish(true) to catch any Add/Wait or shutdown race.
		for range 4 {
			go func() {
				for {
					select {
					case <-stop:
						return
					default:
						resp, err := http.Get(cs.URL() + "state")
						if err == nil {
							_, _ = io.Copy(io.Discard, resp.Body)
							resp.Body.Close()
						}
					}
				}
			}()
		}
		go func() {
			time.Sleep(5 * time.Millisecond)
			cs.finish(true)
			close(done)
		}()
		<-done
		close(stop)
	}
}

func TestCaptchaServerFinishWithoutBrowserIsImmediate(t *testing.T) {
	cs, err := startCaptchaServer()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	cs.finish(true)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("finish(true) without browser took too long: %v", elapsed)
	}
}

func TestCaptchaServerAllowedHostsAndLAN(t *testing.T) {
	cs, err := startCaptchaServer()
	if err != nil {
		t.Fatal(err)
	}
	defer cs.srv.Close()

	// Private IPv4 enumeration only returns private IPv4 addresses.
	for _, ip := range detectPrivateIPv4s() {
		if !ip.Is4() || !ip.IsPrivate() || ip.IsLoopback() {
			t.Fatalf("unexpected IP from detectPrivateIPv4s: %s", ip)
		}
	}

	// A virtual interface can bind successfully but route its own address
	// off-machine. Check every advertised Host over the loopback listener.
	urls := cs.URLs()
	if len(urls) != len(cs.listeners) {
		t.Fatalf("got %d URLs for %d listeners", len(urls), len(cs.listeners))
	}
	for i, ln := range cs.listeners {
		host := ln.Addr().String()
		if urls[i] != "http://"+host+cs.prefix {
			t.Fatalf("URL %d does not match listener %s", i, host)
		}
		checkCaptchaStateHost(t, cs.URL(), host)
	}

	// localhost:<port> is allowed (useful for SSH port forwarding); mismatched Origin rejected.
	img := makeTestCaptchaPNG(t, 80, 40)
	done := make(chan captchaOutcome, 1)
	go func() {
		a, e := cs.prompt(t.Context(), easyconnect.Challenge{Kind: "captcha", Image: img})
		done <- captchaOutcome{a, e}
	}()
	st := waitReady(t, cs.URL())
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(cs.origin, "http://"))
	localhostHost := net.JoinHostPort("localhost", port)

	body, _ := json.Marshal(captchaActionRequest{Seq: st.Seq, Action: "submit", Code: "lan"})
	badOriginReq, _ := http.NewRequest(http.MethodPost, cs.URL()+"action", bytes.NewReader(body))
	badOriginReq.Host = localhostHost
	badOriginReq.Header.Set("Content-Type", "application/json")
	badOriginReq.Header.Set("Origin", cs.origin)
	badOriginResp, err := http.DefaultClient.Do(badOriginReq)
	if err != nil {
		t.Fatal(err)
	}
	badOriginResp.Body.Close()
	if badOriginResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for mismatched Origin, got %d", badOriginResp.StatusCode)
	}

	okReq, _ := http.NewRequest(http.MethodPost, cs.URL()+"action", bytes.NewReader(body))
	okReq.Host = localhostHost
	okReq.Header.Set("Content-Type", "application/json")
	okReq.Header.Set("Origin", "http://"+localhostHost)
	okResp, err := http.DefaultClient.Do(okReq)
	if err != nil {
		t.Fatal(err)
	}
	okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for localhost Host+Origin, got %d", okResp.StatusCode)
	}
	if out := <-done; out.err != nil || out.answer != "lan" {
		t.Fatalf("unexpected result: %+v", out)
	}
}

func TestCaptchaServerLANAccess(t *testing.T) {
	ip := os.Getenv("UEC_TEST_CAPTCHA_LAN_IP")
	if ip == "" {
		t.Skip("set UEC_TEST_CAPTCHA_LAN_IP to a local private IPv4 address")
	}
	cs, err := startCaptchaServer()
	if err != nil {
		t.Fatal(err)
	}
	defer cs.srv.Close()

	for i, ln := range cs.listeners {
		addr := ln.Addr().(*net.TCPAddr)
		if addr.IP.IsPrivate() && addr.IP.String() == ip {
			checkCaptchaStateHost(t, cs.URLs()[i], addr.String())
			return
		}
	}
	t.Fatalf("captcha server has no LAN listener on %s", ip)
}

func checkCaptchaStateHost(t *testing.T, baseURL, host string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"state", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	// Connect directly so a proxy cannot receive the temporary captcha URL.
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET state for Host %s: %v", host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET state for Host %s: status=%d", host, resp.StatusCode)
	}
}

func waitReady(t *testing.T, baseURL string) captchaStateResponse {
	t.Helper()
	return waitReadyAfter(t, baseURL, 0)
}

func waitReadyAfter(t *testing.T, baseURL string, after uint64) captchaStateResponse {
	t.Helper()
	for range 100 {
		st := getState(t, baseURL+"state")
		if st.Status == captchaStatusReady && st.Seq > after {
			return st
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for ready state after seq %d", after)
	return captchaStateResponse{}
}

func jsonNumber(v uint64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
