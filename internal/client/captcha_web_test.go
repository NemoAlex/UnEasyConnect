package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"image"
	"image/png"
	"io"
	"net/http"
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
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected state status: %d", resp.StatusCode)
	}
	var st captchaStateResponse
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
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

	// Invalid click submissions rejected.
	for _, pts := range [][][2]int{nil, {{120, 10}}, {{-1, 5}}} {
		r := postAction(t, cs.URL()+"action", captchaActionRequest{Seq: st.Seq, Action: "submit", Points: pts}, nil)
		r.Body.Close()
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid points %v, got %d", pts, r.StatusCode)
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

func TestCaptchaWebFallback(t *testing.T) {
	origGUI, origOpen, origTerm := hasGraphicalSession, openBrowserFunc, isInteractiveTerminal
	defer func() {
		hasGraphicalSession, openBrowserFunc, isInteractiveTerminal = origGUI, origOpen, origTerm
	}()

	img := makeTestCaptchaPNG(t, 80, 40)
	var cfg Config

	// Headless / no GUI -> not handled (falls back to terminal).
	hasGraphicalSession = func() bool { return false }
	isInteractiveTerminal = func() bool { return true }
	if _, _, handled := cfg.promptCaptchaInBrowser(t.Context(), easyconnect.Challenge{Kind: "captcha", Image: img}); handled {
		t.Fatal("expected fallback when no GUI")
	}

	// Browser launch failure -> closes server and falls back.
	hasGraphicalSession = func() bool { return true }
	openBrowserFunc = func(string) error { return errors.New("no browser") }
	if _, _, handled := cfg.promptCaptchaInBrowser(t.Context(), easyconnect.Challenge{Kind: "captcha", Image: img}); handled {
		t.Fatal("expected fallback when browser open fails")
	}
	if cfg.captchaWeb != nil {
		t.Fatal("expected server cleared after failed browser open")
	}

	// SSH env disables graphical detection.
	t.Setenv("SSH_TTY", "/dev/pts/0")
	if detectGraphicalSession() {
		t.Fatal("expected detectGraphicalSession false under SSH")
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
