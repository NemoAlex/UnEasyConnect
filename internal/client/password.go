package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/term"

	"uneasyconnect/internal/atrust"
	"uneasyconnect/internal/easyconnect"
)

// Strip terminal control characters from gateway-controlled policy text.
func policyText(s string) string {
	s = strings.ReplaceAll(s, `\n`, "\n")
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return -1
		}
		return r
	}, s)
}

// PasswordUI is called on the connection goroutine. A desktop submission
// explicitly requests saving this profile once the gateway confirms the change.
type PasswordUI interface {
	PromptPassword(context.Context, string, PasswordRequest) (PasswordAnswer, error)
	PasswordSaved(string, ProfileFile, error)
}

type PasswordAnswer struct {
	Username string
	Password string
}

type PasswordRequest struct {
	Username  string
	Rename    bool
	Message   string
	MinLength int
	old       string
}

func (r PasswordRequest) ValidateUsername(name string) error {
	if !r.Rename {
		return nil
	}
	return atrust.ValidateNewUsername(strings.TrimSpace(name))
}

func (r PasswordRequest) Validate(next, confirm string) error {
	switch {
	case next == "":
		return errors.New("请输入新密码")
	case strings.ContainsAny(next, "\x00\r\n"):
		return errors.New("密码不能包含换行或空字符")
	case next == r.old:
		return errors.New("新密码不能与原密码相同")
	case utf8.RuneCountInString(next) < r.MinLength:
		return fmt.Errorf("新密码至少需要 %d 个字符", r.MinLength)
	case next != confirm:
		return errors.New("两次输入的密码不一致")
	}
	return nil
}

func (cfg *Config) requestPassword(ctx context.Context, policy easyconnect.PasswordPolicy, old string) (string, error) {
	req := PasswordRequest{Username: cfg.Username, Message: policyText(policy.Message), MinLength: policy.MinLength, old: old}
	_, next, err := cfg.requestCredentials(ctx, req)
	return next, err
}

func (cfg *Config) requestCredentials(ctx context.Context, req PasswordRequest) (string, string, error) {
	var answer PasswordAnswer
	var err error
	if cfg.passwordUI == nil {
		if cfg.captchaWeb != nil {
			cfg.captchaWeb.notifyTerminalStep("password")
		}
		answer, err = promptTerminalPassword(ctx, req)
	} else {
		answer, err = cfg.passwordUI.PromptPassword(ctx, cfg.profilePath, req)
	}
	if err != nil {
		return "", "", err
	}
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	if err := req.ValidateUsername(answer.Username); err != nil {
		return "", "", err
	}
	return strings.TrimSpace(answer.Username), answer.Password, req.Validate(answer.Password, answer.Password)
}

var ErrExternalPassword = errors.New("密码已修改，请在外部来源中更新密码。配置引用保持不变。")
var ErrExternalUsername = errors.New("账号名已修改，请在外部来源中更新账号名。配置引用保持不变。")
var ErrSaveCredentials = errors.New("账号名和密码已修改，但未能保存到本地。请手动更新账号名和密码。")

func (cfg *Config) passwordChanged(next string) {
	cfg.credentialsChanged("", next)
}

func (cfg *Config) credentialsChanged(name, next string) {
	var edits []profileEdit
	var notice error
	if name != "" {
		cfg.Username = name
		if cfg.sources["vpn.username"].Present() {
			cfg.externalUsername = true
			notice = ErrExternalUsername
		} else {
			edits = append(edits, profileEdit{[]string{"vpn", "username"}, func(string) string { return name }})
		}
	}
	cfg.Password = next
	if cfg.sources["vpn.password"].Present() {
		cfg.externalPassword = true
		if notice == nil {
			notice = ErrExternalPassword
		} else {
			notice = errors.Join(notice, ErrExternalPassword)
		}
	} else {
		edits = append(edits, profileEdit{[]string{"vpn", "password"}, func(string) string { return next }})
	}
	var file ProfileFile
	if len(edits) > 0 {
		var err error
		file, err = cfg.updateProfileFields(edits, func(saved Config) error {
			if !cfg.externalPassword && saved.Password != next || name != "" && !cfg.externalUsername && saved.Username != name {
				return errors.New("新登录信息无法原样保存")
			}
			return nil
		})
		if err != nil {
			notice = err
			if name != "" {
				notice = errors.Join(ErrSaveCredentials, err)
			}
		}
	}
	if cfg.passwordUI != nil {
		cfg.passwordUI.PasswordSaved(cfg.profilePath, file, notice)
		return
	}
	if errors.Is(notice, ErrExternalPassword) || errors.Is(notice, ErrExternalUsername) {
		fmt.Fprintln(os.Stderr, notice)
		return
	}
	if errors.Is(notice, ErrSaveCredentials) {
		fmt.Fprintln(os.Stderr, ErrSaveCredentials)
		return
	}
	if notice != nil {
		fmt.Fprintf(os.Stderr, "VPN 服务器密码已修改，但未能保存到 %q。请手动更新 vpn.password。正在使用新密码重新登录。\n", cfg.profilePath)
		return
	}
	if name != "" {
		fmt.Fprintf(os.Stderr, "账号名和密码已修改并保存到 %q。\n", cfg.profilePath)
		return
	}
	fmt.Fprintf(os.Stderr, "密码已修改并保存到 %q，正在重新登录。\n", cfg.profilePath)
}

func promptNewPassword(policy easyconnect.PasswordPolicy, old string, read func(string) (string, error), out io.Writer) (string, error) {
	req := PasswordRequest{MinLength: policy.MinLength, old: old}
	fmt.Fprintln(out, "VPN 服务器要求修改密码。输入内容不会显示，留空可取消。")
	if policy.MinLength > 0 {
		fmt.Fprintf(out, "新密码至少需要 %d 个字符。\n", policy.MinLength)
	}
	if policy.Message != "" {
		fmt.Fprintln(out, policyText(policy.Message))
	}
	return readCredentialPair("新密码", read, out, req.Validate)
}

func readCredentialPair(label string, read func(string) (string, error), out io.Writer, validate func(string, string) error) (string, error) {
	for {
		value, err := read(label + "：")
		if err != nil {
			return "", err
		}
		if value == "" {
			return "", context.Canceled
		}
		if err := validate(value, value); err != nil {
			fmt.Fprintln(out, err)
			continue
		}
		confirm, err := read("确认" + label + "：")
		if err != nil {
			return "", err
		}
		if confirm == "" {
			return "", context.Canceled
		}
		if err := validate(value, confirm); err != nil {
			fmt.Fprintln(out, err)
			continue
		}
		return value, nil
	}
}

func loginInteractivePassword(ctx context.Context, c *easyconnect.Client, cfg *Config) (err error) {
	err = c.Login(ctx, cfg.Username, cfg.Password)
	var required *easyconnect.PasswordChangeRequired
	if !errors.As(err, &required) {
		return err
	}
	defer func() {
		if err != nil {
			err = &stopReconnectError{err}
		}
	}()
	if cfg.passwordUI == nil && !term.IsTerminal(int(os.Stdin.Fd())) {
		return fmt.Errorf("VPN 服务器要求修改密码，请在交互式终端重新连接（策略码 %d）", required.Code)
	}
	policy, err := c.PasswordPolicy(ctx)
	if err != nil {
		return err
	}
	next, err := cfg.requestPassword(ctx, policy, cfg.Password)
	if err != nil {
		return err
	}
	if err = c.ChangePassword(ctx, policy, cfg.Password, next); err != nil {
		return err
	}
	cfg.passwordChanged(next)
	if err = c.Login(ctx, cfg.Username, next); err != nil {
		return fmt.Errorf("密码已修改，但使用新密码登录失败：%w", err)
	}
	return nil
}

func promptTerminalPassword(ctx context.Context, req PasswordRequest) (PasswordAnswer, error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return PasswordAnswer{}, errors.New("请在交互式终端运行以设置新密码")
	}
	terminal, err := beginPrompt(ctx)
	if err != nil {
		return PasswordAnswer{}, err
	}
	defer terminal.close()
	fd := int(os.Stdin.Fd())
	state, err := term.GetState(fd)
	if err != nil {
		return PasswordAnswer{}, err
	}
	defer term.Restore(fd, state)
	read := func(prompt string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		fmt.Fprint(os.Stderr, prompt)
		return terminal.read(ctx, fd)
	}
	return promptCredentials(req, read, os.Stderr)
}

func promptCredentials(req PasswordRequest, read func(string) (string, error), out io.Writer) (PasswordAnswer, error) {
	var answer PasswordAnswer
	if req.Rename {
		fmt.Fprintln(out, "VPN 服务器要求同时修改账号名和密码。输入内容不会显示，留空可取消。")
		name, err := readCredentialPair("新账号名", read, out, func(name, confirm string) error {
			if strings.TrimSpace(name) != strings.TrimSpace(confirm) {
				return errors.New("两次输入的账号名不一致")
			}
			return req.ValidateUsername(name)
		})
		if err != nil {
			return PasswordAnswer{}, err
		}
		answer.Username = strings.TrimSpace(name)
	}
	policy := easyconnect.PasswordPolicy{Message: req.Message, MinLength: req.MinLength}
	password, err := promptNewPassword(policy, req.old, read, out)
	if err != nil {
		return PasswordAnswer{}, err
	}
	answer.Password = password
	return answer, nil
}
