package browserlogin

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const casPath = "/passport/v1/auth/cas"

var errCASWindow = errors.New("独立登录窗口已关闭或无法启动")

// OpenCAS launches an isolated browser, never attaching to an existing profile.
// Only the gateway's CAS document navigation is paused, before the one-use
// ticket reaches the network. The aTrust session validates and submits it.
func OpenCAS(ctx context.Context, entry, gateway string) (string, error) {
	return openLoginWindow(ctx, entry, gateway, casPath)
}

// OpenTopsec uses a separate, temporary browser profile. Never accept a
// callback path supplied by the provider or an arbitrary browser profile.
func OpenTopsec(ctx context.Context, entry, gateway string) (string, error) {
	return openLoginWindow(ctx, entry, gateway, "/vone/login/oauth2")
}

func openLoginWindow(ctx context.Context, entry, gateway, path string) (string, error) {
	u, err := url.Parse(entry)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.Contains(entry, "\\") {
		return "", errors.New("无效的浏览器登录地址")
	}
	browser := casBrowser()
	if browser == "" {
		return "", errors.New("未找到 Chrome、Edge 或 Chromium")
	}
	return runLoginWindow(ctx, browser, entry, gateway, path)
}

func casBrowser() string {
	var paths []string
	switch runtime.GOOS {
	case "darwin":
		for _, dir := range []string{"/Applications", os.Getenv("HOME") + "/Applications"} {
			for _, name := range []string{"Google Chrome", "Microsoft Edge", "Chromium"} {
				paths = append(paths, filepath.Join(dir, name+".app", "Contents", "MacOS", name))
			}
		}
	case "windows":
		for _, key := range []string{"ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"} {
			if dir := os.Getenv(key); dir != "" {
				paths = append(paths, filepath.Join(dir, "Microsoft", "Edge", "Application", "msedge.exe"), filepath.Join(dir, "Google", "Chrome", "Application", "chrome.exe"), filepath.Join(dir, "Chromium", "Application", "chrome.exe"))
			}
		}
	default:
		paths = []string{"google-chrome-stable", "google-chrome", "microsoft-edge", "chromium", "chromium-browser"}
	}
	for _, path := range paths {
		if exe, err := exec.LookPath(path); err == nil {
			return exe
		}
	}
	return ""
}

func runLoginWindow(parent context.Context, browser, entry, gateway, path string, extra ...string) (string, error) {
	ctx, cancel := context.WithTimeout(parent, 5*time.Minute)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp("", "uneasyconnect-cas-")
	if err != nil {
		return "", errCASWindow
	}
	defer os.RemoveAll(dir)
	// The login URL may contain session parameters. Send it over inherited
	// pipes, not argv. No debugging port, browser extension or cookie export.
	args := []string{"--user-data-dir=" + dir, "--remote-debugging-pipe", "--no-first-run", "--no-default-browser-check", "--disable-sync", "--disable-extensions", "--disable-background-networking", "--disable-session-crashed-bubble", "--disable-features=Translate", "--incognito"}
	args = append(args, extra...)
	cmd := exec.Command(browser, append(args, "about:blank")...)
	in, send, err := os.Pipe()
	if err != nil {
		return "", errCASWindow
	}
	defer send.Close()
	recv, out, err := os.Pipe()
	if err != nil {
		in.Close()
		return "", errCASWindow
	}
	defer recv.Close()
	err = startCASBrowser(cmd, in, out)
	in.Close()
	out.Close()
	if err != nil {
		return "", errCASWindow
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	stop := context.AfterFunc(ctx, func() { cmd.Process.Kill(); recv.Close(); send.Close() })
	defer stop()
	defer func() {
		// Closing the private pipe also tells Chromium to shut down.
		send.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			cmd.Process.Kill()
			<-done
		}
	}()
	callback, err := loginNavigation(send, recv, entry, gateway, path)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil {
		return "", errCASWindow
	}
	return callback, nil
}

type casEvent struct {
	ID      int             `json:"id"`
	Method  string          `json:"method"`
	Session string          `json:"sessionId"`
	Error   json.RawMessage `json:"error"`
	Result  struct {
		Targets   []struct{ Type, URL, TargetID string } `json:"targetInfos"`
		SessionID string
		FrameTree struct{ Frame struct{ ID string } }
		ErrorText string
	}
	Params struct {
		RequestID, FrameID, ResourceType string
		Request                          struct{ URL, Method, URLFragment string }
	}
}

// Chromium's pipe transport uses NUL-delimited JSON. Separate command replies
// from asynchronous events, including redirects during Page.navigate.
func casNavigation(w io.Writer, r io.Reader, entry, gateway string) (string, error) {
	return loginNavigation(w, r, entry, gateway, casPath)
}

func loginNavigation(w io.Writer, r io.Reader, entry, gateway, path string) (string, error) {
	host, port, err := net.SplitHostPort(gateway)
	if err != nil || host == "" || strings.ContainsAny(host, "*?/@#\\") {
		return "", errCASWindow
	}
	origin := strings.ToLower(net.JoinHostPort(host, port))
	if port == "443" {
		origin = strings.TrimSuffix(origin, ":443")
	}
	endpoint := "https://" + origin + path
	scan := bufio.NewScanner(r)
	scan.Buffer(nil, 1024*1024)
	scan.Split(func(b []byte, atEOF bool) (int, []byte, error) {
		if i := bytes.IndexByte(b, 0); i >= 0 {
			return i + 1, b[:i], nil
		}
		if atEOF && len(b) > 0 {
			return 0, nil, io.ErrUnexpectedEOF
		}
		return 0, nil, nil
	})
	type params = map[string]any
	id := 0
	session := ""
	send := func(method string, p params) error {
		id++
		msg := params{"id": id, "method": method}
		if session != "" {
			msg["sessionId"] = session
		}
		if p != nil {
			msg["params"] = p
		}
		b, err := json.Marshal(msg)
		if err != nil {
			return err
		}
		_, err = w.Write(append(b, 0))
		return err
	}
	if err := send("Target.getTargets", nil); err != nil {
		return "", err
	}
	var frame, callback string
	var aborted int
	for scan.Scan() {
		var ev casEvent
		if json.Unmarshal(scan.Bytes(), &ev) != nil || ev.Error != nil {
			return "", errCASWindow
		}
		if ev.Method == "Target.detachedFromTarget" || ev.Method == "Inspector.detached" {
			return "", errCASWindow
		}
		if ev.Session != session {
			continue
		}
		if ev.ID != 0 && ev.ID == aborted {
			return callback, nil
		}
		if ev.Method == "Fetch.requestPaused" {
			p := ev.Params
			// A subframe must neither complete login nor consume a CAS ticket.
			if strings.HasPrefix(p.Request.URL, endpoint+"?") {
				err = send("Fetch.failRequest", params{"requestId": p.RequestID, "errorReason": "Aborted"})
				if aborted == 0 && frame != "" && p.FrameID == frame && p.ResourceType == "Document" && p.Request.Method == "GET" && p.Request.URLFragment == "" {
					callback, aborted = p.Request.URL, id
				}
			} else {
				err = send("Fetch.continueRequest", params{"requestId": p.RequestID})
			}
			if err != nil {
				return "", err
			}
			continue
		}
		if ev.ID == 0 {
			continue
		}
		switch ev.ID {
		case 1:
			target := ""
			for _, t := range ev.Result.Targets {
				if t.Type == "page" && (t.URL == "about:blank" || t.URL == "") {
					target = t.TargetID
					break
				}
			}
			if target == "" {
				return "", errCASWindow
			}
			err = send("Target.attachToTarget", params{"targetId": target, "flatten": true})
		case 2:
			session = ev.Result.SessionID
			if session == "" {
				return "", errCASWindow
			}
			err = send("Page.getFrameTree", nil)
		case 3:
			frame = ev.Result.FrameTree.Frame.ID
			if frame == "" {
				return "", errCASWindow
			}
			err = send("Fetch.enable", params{"patterns": []params{{"urlPattern": endpoint + "*", "resourceType": "Document", "requestStage": "Request"}}})
		case 4:
			err = send("Page.navigate", params{"url": entry})
		case 5:
			if aborted == 0 && ev.Result.ErrorText != "" {
				return "", errCASWindow
			}
		}
		if err != nil {
			return "", err
		}
	}
	return "", errCASWindow
}
