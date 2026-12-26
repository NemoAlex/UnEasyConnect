package topsec

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"uneasyconnect/internal/easyconnect"
)

var errQRExpired = errors.New("TopSAP 登录二维码已过期，请重新连接")

func (c *Client) portalURL() url.URL {
	port := c.entry.Port()
	if port == "" {
		port = "443"
	}
	return url.URL{Scheme: "https", Host: net.JoinHostPort(c.entry.Hostname(), port)}
}

func (c *Client) approvalChallenge(ctx context.Context) (easyconnect.Challenge, string, error) {
	var ch easyconnect.Challenge
	u := c.portalURL()
	if c.method == "qrcode" {
		b, headers, err := c.authRequestWithHeaders(ctx, c.authEndpoint, "/vone/login/qrcode", nil)
		if err != nil {
			return ch, "", err
		}
		var reply struct {
			ID  string `json:"qrid"`
			Ret json.RawMessage
		}
		if json.Unmarshal(b, &reply) != nil || !validToken(reply.ID) {
			return ch, "", errors.New("TopSAP 未返回有效的扫码登录信息")
		}
		if reply.Ret != nil || headers.Get("X-sv-ret") != "" {
			code, err := responseStatus(b, headers)
			if err != nil {
				return ch, "", err
			}
			if code != 0 {
				return ch, "", &AuthError{Code: code}
			}
		}
		if !c.hasLoginCookie("/vone/login/qrcode_auth_status", "topsecqr_uid") {
			return ch, "", errors.New("TopSAP 缺少扫码登录凭据")
		}
		u.RawQuery = url.Values{"qrid": {reply.ID}}.Encode()
		ch.Kind, ch.Message = "qrcode", "手机 TopSAP 扫码登录"
		ch.Image, err = encodeQR(u.String())
		return ch, "", err
	}
	form := url.Values{"HASH": {""}, "S_CODE": {c.deviceCode}}
	b, headers, err := c.submitLogin(ctx, "/vone/login/get_sso_random", form)
	if err != nil {
		return ch, "", err
	}
	var reply struct{ Random string }
	ret, err := responseStatus(b, headers)
	if err != nil || ret != 0 || json.Unmarshal(b, &reply) != nil || !validToken(reply.Random) {
		return ch, "", errors.New("TopSAP 未返回有效的浏览器登录信息")
	}
	u.Path = "/vone/login/sso_midjump"
	u.RawQuery = url.Values{"random": {reply.Random}}.Encode()
	ch.Kind, ch.LoginURL = "topsec-sso", u.String()
	return ch, u.RawQuery, nil
}

func (c *Client) loginApproval(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	var session string
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		var ch easyconnect.Challenge
		var query string
		ch, query, err = c.approvalChallenge(ctx)
		if err != nil {
			return err
		}
		session, err = c.waitForApproval(ctx, ch, query)
		if !errors.Is(err, errQRExpired) || ctx.Err() != nil {
			break
		}
	}
	if ctx.Err() == context.DeadlineExceeded {
		return errors.New("TopSAP 登录已超时，请重新连接")
	}
	if err != nil {
		return err
	}
	return c.loadSessionConfig(ctx, session)
}

// The UI may close while it is awaiting a poll. Join the network worker
// before returning so cancellation cannot race a refresh or Client.Close.
func (c *Client) waitForApproval(ctx context.Context, ch easyconnect.Challenge, query string) (string, error) {
	pollCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	start, done := make(chan struct{}), make(chan struct{})
	begin := sync.OnceFunc(func() { close(start) })
	var session string
	var pollErr error
	go func() {
		defer close(done)
		select {
		case <-pollCtx.Done():
			pollErr = pollCtx.Err()
		case <-start:
			session, pollErr = c.pollApproval(pollCtx, query)
		}
	}()
	ch.WaitForQR = func(func()) error {
		begin()
		<-done
		return pollErr
	}
	answer, err := c.opts.ChallengeHandler(ctx, ch)
	cancel()
	<-done
	if err != nil {
		return "", err
	}
	if answer != "确认" || ctx.Err() != nil {
		return "", context.Canceled
	}
	return session, pollErr
}

func (c *Client) pollApproval(ctx context.Context, query string) (string, error) {
	path, interval := "/vone/login/qrcode_auth_status", 1500*time.Millisecond
	if c.method == "oauth2" {
		path, interval = "/vone/login/query_sso_random_status?"+query, 2*time.Second
	}
	for {
		b, headers, err := c.submitLogin(ctx, path, url.Values{})
		if err != nil {
			return "", err
		}
		ret, err := responseStatus(b, headers)
		if err != nil {
			return "", err
		}
		switch {
		case c.method == "qrcode" && ret == 0:
			if !c.hasLoginCookie("/vone/login/qrcode_get_session_id", "topsecqr_uid") {
				return "", errors.New("TopSAP 扫码登录凭据已失效")
			}
			b, headers, err = c.submitLogin(ctx, "/vone/login/qrcode_get_session_id", url.Values{"HASH": {""}, "S_CODE": {c.deviceCode}})
			if err != nil {
				return "", err
			}
			ret, err = responseStatus(b, headers)
			if err != nil {
				return "", err
			}
			if ret != 0 {
				return "", &AuthError{Code: ret}
			}
			return responseSession(b, (&http.Response{Header: headers}).Cookies())
		case c.method == "qrcode" && ret == -40146:
			return "", errQRExpired
		case c.method == "oauth2" && ret == -40253:
			// Only the authorization response's Set-Cookie proves approval.
			return resolveSession((&http.Response{Header: headers}).Cookies())
		case c.method == "qrcode" && ret == -40144, c.method == "oauth2" && ret == -40252:
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(interval):
			}
		default:
			return "", &AuthError{Code: ret}
		}
	}
}
