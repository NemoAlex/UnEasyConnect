package main

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/icons/lucide"
	"github.com/nsgo-dev/nsgo/ui"
	"golang.org/x/mod/semver"
	"gopkg.in/yaml.v3"
)

// Set by tools/release.py. A local build must never replace its own executable.
var releaseVersion string

// Local builds can check manually against the version in the app manifest.
//
//go:embed nsgo.yaml
var appManifest []byte

func currentVersion() string {
	if releaseVersion != "" {
		return releaseVersion
	}
	var app struct{ Version string }
	if yaml.Unmarshal(appManifest, &app) != nil {
		return ""
	}
	return "v" + app.Version
}

var updateClient = &http.Client{}

const (
	githubRepo    = "NemoAlex/UnEasyConnect"
	repositoryURL = "https://github.com/" + githubRepo
	releasesURL   = repositoryURL + "/releases"
	latestURL     = "https://api.github.com/repos/" + githubRepo + "/releases/latest"
)

type githubRelease struct {
	Tag               string `json:"tag_name"`
	Draft, Prerelease bool
	Assets            []struct {
		Name, Digest string
		Size         int64
	}
}

type updatePackage struct {
	tag, name, digest string
	size              int64
}

func (r githubRelease) newer(current, system, arch string) (updatePackage, error) {
	tag := r.Tag
	if !semver.IsValid(current) || r.Draft || r.Prerelease || !semver.IsValid(tag) || semver.Canonical(tag) != tag || semver.Prerelease(tag) != "" {
		return updatePackage{}, errors.New("invalid stable release")
	}
	if semver.Compare(tag, current) <= 0 {
		return updatePackage{}, nil
	}
	ext := map[string]string{"darwin": "dmg", "windows": "zip", "linux": "tar.gz"}[system]
	name := fmt.Sprintf("uneasyconnect-desktop_%s_%s_%s.%s", tag, system, arch, ext)
	for _, a := range r.Assets {
		if a.Name != name {
			continue
		}
		digest, ok := strings.CutPrefix(a.Digest, "sha256:")
		_, err := hex.DecodeString(digest)
		if ok && len(digest) == sha256.Size*2 && err == nil && a.Size > 0 && a.Size <= 256<<20 {
			return updatePackage{tag, name, digest, a.Size}, nil
		}
	}
	return updatePackage{tag: tag}, nil // Offer the release page if automatic installation is unavailable.
}

func fetchUpdate(ctx context.Context, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "UnEasyConnect/"+currentVersion())
	resp, err := updateClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, errors.New(resp.Status)
	}
	return resp.Body, nil
}

func latestUpdate(ctx context.Context) (updatePackage, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	body, err := fetchUpdate(ctx, latestURL)
	if err != nil {
		return updatePackage{}, err
	}
	defer body.Close()
	var r githubRelease
	if err = json.NewDecoder(io.LimitReader(body, 2<<20)).Decode(&r); err != nil {
		return updatePackage{}, err
	}
	return r.newer(currentVersion(), runtime.GOOS, runtime.GOARCH)
}

func (p updatePackage) verifyAndCopy(dst io.Writer, src io.Reader) error {
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(src, p.size+1))
	if err != nil {
		return err
	}
	if n != p.size || !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), p.digest) {
		return errors.New("安装包校验失败")
	}
	return nil
}

func (p updatePackage) install(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	body, err := fetchUpdate(ctx, releasesURL+"/download/"+p.tag+"/"+p.name)
	if err != nil {
		return errors.New("下载失败")
	}
	defer body.Close()
	dir, err := os.MkdirTemp("", "UnEasyConnect-update-*")
	if err != nil {
		return errors.New("无法创建临时目录")
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, p.name)
	file, err := os.Create(path)
	if err != nil {
		return errors.New("无法保存安装包")
	}
	err = p.verifyAndCopy(file, body)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return errors.New("下载或校验失败")
	}
	exe, err := os.Executable()
	if err != nil || ctx.Err() != nil || installPackage(ctx, path, exe) != nil {
		return errors.New("安装失败，请手动更新")
	}
	return nil
}

type updateState struct {
	pkg                                          updatePackage
	message                                      string
	checking, checkFailed, installing, installed bool
}

func (c *updateManager) watchUpdates() {
	if releaseVersion == "" {
		return
	}
	c.checkUpdate()
	c.scope.AfterFunc(12*time.Hour, c.watchUpdates)
}

func (c *controller) checkAndShowUpdate() {
	c.checkUpdate()
	c.showUpdate()
}

func (c *updateManager) checkUpdate() {
	s := c.updates.GetUntracked()
	if s.checking || s.installing || s.installed {
		return
	}
	s.checking = true
	c.updates.Set(s)
	go func() {
		p, err := latestUpdate(c.updateContext)
		c.scope.Post(func() {
			if err != nil {
				s.checking = false
				s.checkFailed = true
				c.updates.Set(s)
				return
			}
			c.updates.Set(updateState{pkg: p})
		})
	}()
}

func (c *updateManager) installUpdate() {
	s := c.updates.GetUntracked()
	if s.checking || s.installing || s.installed || s.pkg.name == "" || releaseVersion == "" {
		return
	}
	s.installing = true
	s.message = "正在下载并安装…"
	c.updates.Set(s)
	ctx := c.updateContext
	done := make(chan struct{})
	c.installDone = done
	go func() {
		err := s.pkg.install(ctx)
		close(done)
		c.scope.Post(func() { c.finishUpdate(err) })
	}()
}

func (c *updateManager) finishUpdate(err error) {
	s := c.updates.GetUntracked()
	s.installing = false
	s.installed = err == nil
	s.message = ""
	if err != nil {
		s.message = err.Error()
	}
	c.updates.Set(s)
	if s.installed && c.onInstalled != nil {
		c.onInstalled()
	}
}

func (c *controller) restartAfterUpdate() {
	// A pending profile deletion vetoes quit until the session finishes.
	if c.pendingDelete == "" && c.updates.GetUntracked().installed {
		desktop.RequestRestart(c.app)
	}
}

func (c *controller) updateIcon(cx *core.Scope) core.Node {
	s := c.updates.Get()
	if s.pkg.tag == "" || s.installed {
		return nil
	}
	label := "发现新版本 " + s.pkg.tag
	if s.installing {
		label = s.message
	}
	return ui.Tooltip{Text: label, Trigger: ui.Button{
		Icon: lucide.CircleArrowDown, IconSize: 16, Side: 26, Variant: ui.ButtonGhost,
		Tint:  func() core.Color { return cx.Palette().Accent },
		Label: label, TestID: "下载更新", OnPress: c.showUpdate,
	}}
}

func (c *controller) showUpdate() {
	c.openWindow(desktop.WindowOptions{Key: "update", Title: "检查更新", Width: 400, Height: 180, Constraints: desktop.WindowConstraints{MinWidth: 380, MinHeight: 170}}, func(cx *core.Scope) core.Node {
		cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyAlways}, cx.CloseWindow)
		return core.Dynamic(func(cx *core.Scope) core.Node {
			colors := ui.ColorsOf(cx)
			s := c.updates.Get()
			title, detail := "已是最新版", "当前版本 "+currentVersion()
			var leading core.Node = tintedIcon(lucide.CircleCheck, 20, colors.Up)
			actions := box("flex-row gap-2 justify-end", button("关闭", false, nil, cx.CloseWindow))
			switch {
			case s.checking:
				title = "正在检查更新…"
				leading = ui.Spinner{Size: 18, LineWidth: 2, Tint: colors.Accent}
			case s.installed:
				title, detail = "已安装 "+s.pkg.tag, "正在重新启动 UnEasyConnect…"
				leading = tintedIcon(lucide.CircleCheck, 20, colors.Up)
			case s.installing:
				title, detail = s.message, "正在更新至 "+s.pkg.tag+"，安装完成后将自动重启应用。"
				leading = ui.Spinner{Size: 18, LineWidth: 2, Tint: colors.Accent}
			case s.checkFailed:
				title = "检查失败，请检查网络后重试"
				leading = tintedIcon(lucide.CircleAlert, 20, colors.Danger)
				actions.Children = append(actions.Children, button("重试", true, nil, c.checkUpdate))
			case s.message != "":
				title, detail = s.message, "目标版本 "+s.pkg.tag
				leading = tintedIcon(lucide.CircleAlert, 20, colors.Danger)
			case s.pkg.tag != "":
				title = "发现新版本 " + s.pkg.tag
				leading = tintedIcon(lucide.CircleArrowDown, 20, colors.Accent)
			}
			if s.pkg.tag != "" && !s.checking && !s.checkFailed && !s.installing && !s.installed {
				install := s.pkg.name != "" && releaseVersion != ""
				if install {
					detail += "。安装成功后将断开 VPN 并自动重启应用。"
				}
				actions.Children = append(actions.Children, button("发布页", !install, nil, func() { cx.OpenURL(releasesURL+"/tag/"+s.pkg.tag, nil) }))
				if install {
					actions.Children = append(actions.Children, button("下载并安装", true, nil, c.installUpdate))
				}
			}
			return box("flex-1 bg-background p-5 gap-3",
				box("flex-row items-center gap-2.5", leading, text(title, "text-lg font-semibold")),
				text(detail, "flex-1 text-sm text-text-muted"), actions)
		})
	})
}
