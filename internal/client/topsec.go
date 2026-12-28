package client

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/topsec"
)

type topsecCLI struct {
	*topsec.Client
	caPEM        []byte
	cfg          *Config
	reconnecting bool
}

func (c *topsecCLI) Login(ctx context.Context, user, password string) error {
	if c.cfg != nil && c.cfg.TopsecMethod != "" {
		if c.reconnecting {
			return &stopReconnectError{errors.New("TopSAP 当前登录方式需要手动重新连接")}
		}
		return c.loginOnce(ctx, user, password)
	}
	if c.reconnecting {
		// NonInteractive permits configured TOTP, never prompts or session takeover.
		err := c.Client.Login(ctx, user, password, c.caPEM)
		var ae *topsec.AuthError
		if errors.As(err, &ae) {
			if c.CaptchaPending() || ae.RequiresPasswordChange() {
				return &stopReconnectError{errors.New("TopSAP 需要验证密码、输入验证码或修改密码，请手动连接")}
			}
			return &stopReconnectError{err}
		}
		return err
	}
	return c.loginWithPasswordChange(ctx, user, password, func() (string, error) {
		return c.cfg.requestPassword(ctx, easyconnect.PasswordPolicy{Message: "天融信要求修改密码。"}, password)
	})
}

func (c *topsecCLI) loginWithPasswordChange(ctx context.Context, user, password string, prompt func() (string, error)) error {
	err := c.loginOnce(ctx, user, password)
	var ae *topsec.AuthError
	if !errors.As(err, &ae) || !ae.RequiresPasswordChange() {
		return err
	}
	next, err := prompt()
	if err != nil {
		return err
	}
	if err := c.ChangePassword(ctx, user, password, next); err != nil {
		return err
	}
	c.cfg.passwordChanged(next)
	if err := c.loginOnce(ctx, user, next); err != nil {
		return fmt.Errorf("密码已修改，但使用新密码登录失败：%w", err)
	}
	return nil
}

func (c *topsecCLI) loginOnce(ctx context.Context, user, password string) error {
	err := c.Client.Login(ctx, user, password, c.caPEM)
	var ae *topsec.AuthError
	if !errors.As(err, &ae) || !c.CaptchaPending() {
		return err
	}
	for {
		captcha, err := c.FetchCaptcha(ctx, c.caPEM)
		if err != nil {
			return err
		}
		answer, err := c.cfg.challenge(ctx, protocol.Challenge{Kind: "captcha", Image: captcha.Image})
		if errors.Is(err, protocol.ErrRefreshCaptcha) {
			continue
		}
		if err != nil {
			return err
		}
		return c.LoginWithCaptcha(ctx, user, password, answer, c.caPEM)
	}
}

func (c *topsecCLI) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := c.Logout(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "TopSAP logout could not be confirmed:", err)
	}
	c.Client.Close()
}
