package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"math"
	"strings"

	"github.com/nsgo-dev/nsgo/base"
	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"github.com/nsgo-dev/nsgo/ui"
	"uneasyconnect/internal/client"
	"uneasyconnect/internal/easyconnect"
)

func (c *controller) PromptChallenge(ctx context.Context, path string, ch easyconnect.Challenge) (string, error) {
	label := map[string]string{"captcha": "图形验证码", "sms": "短信验证码", "totp": "动态口令"}[ch.Kind]
	if label == "" {
		return "", errors.New("不支持的认证方式")
	}
	if ch.Kind == "captcha" {
		cfg, _, err := image.DecodeConfig(bytes.NewReader(ch.Image))
		if err != nil || cfg.Width < 1 || cfg.Height < 1 || cfg.Width > 2048 || cfg.Height > 2048 {
			return "", errors.New("验证码图片无效或尺寸过大")
		}
	}
	result := make(chan string, 1)
	c.app.Post(func() {
		s := c.sessions[path]
		if s == nil || ctx.Err() != nil || c.quitting {
			result <- ""
			return
		}
		previous := s.state
		s.state = "等待验证"
		c.updateStatus()
		var win *core.Window
		win = c.openWindow(desktop.WindowOptions{Title: label + " · " + c.name(path), Width: 440, Height: 300, Constraints: desktop.WindowConstraints{MinWidth: 380, MinHeight: 300}}, func(cx *core.Scope) core.Node {
			var answer string
			stop := context.AfterFunc(ctx, func() { c.app.Post(func() { win.Close() }) })
			cx.Cleanup(func() {
				stop()
				if c.sessions[path] == s && s.state == "等待验证" {
					if answer == "" {
						c.log(path, "已取消"+label)
						c.stop(path)
					} else {
						s.state = previous
						c.updateStatus()
					}
				}
				result <- answer
			})
			cancel := func() { win.Close() }
			cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyAlways}, cancel)
			body := box("flex-1 bg-background p-5 gap-4 justify-center")
			input := core.NewSignal(cx, "")
			submit := func() {
				if ctx.Err() != nil {
					cancel()
					return
				}
				answer = strings.TrimSpace(input.GetUntracked())
				if answer != "" {
					win.Close()
				}
			}
			if ch.Kind == "captcha" {
				body.Children = append(body.Children, core.Image{Class: "h-20 w-full", Source: core.ImageSource{Data: ch.Image}, ResizeMode: core.Contain})
			}
			body.Children = append(body.Children, ui.FormField{Title: label, Input: base.Input{TestID: label, AutoFocus: true, NoAutoCorrect: true, Masked: ch.Kind != "captcha", OnChange: input.Set, OnSubmit: func(v string) { input.Set(v); submit() }}})
			body.Children = append(body.Children, box("flex-row justify-end gap-2", button("取消", false, nil, cancel), button("验证", true, func() bool { return strings.TrimSpace(input.Get()) == "" }, submit)))
			return body
		})
	})
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case answer := <-result:
		if answer == "" {
			return "", context.Canceled
		}
		return answer, nil
	}
}

// PromptClickCaptcha shows an aTrust click captcha and collects the user's
// clicks. Points are returned in source image pixels.
func (c *controller) PromptClickCaptcha(ctx context.Context, path string, data []byte) (client.ClickCaptchaResult, error) {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width < 1 || cfg.Height < 1 || cfg.Width > 2048 || cfg.Height > 2048 {
		return client.ClickCaptchaResult{}, errors.New("验证码图片无效或尺寸过大")
	}
	const maxWidth = 480.0
	scale := 1.0
	if cfg.Width > maxWidth {
		scale = maxWidth / float64(cfg.Width)
	}
	displayW := core.Points(float64(cfg.Width) * scale)
	displayH := core.Points(float64(cfg.Height) * scale)
	toSource := func(p core.Point) client.ClickPoint {
		x := int(math.Round(float64(p.X) / float64(displayW) * float64(cfg.Width)))
		y := int(math.Round(float64(p.Y) / float64(displayH) * float64(cfg.Height)))
		if x < 0 {
			x = 0
		}
		if y < 0 {
			y = 0
		}
		if x >= cfg.Width {
			x = cfg.Width - 1
		}
		if y >= cfg.Height {
			y = cfg.Height - 1
		}
		return client.ClickPoint{X: x, Y: y}
	}
	result := make(chan client.ClickCaptchaResult, 1)
	c.app.Post(func() {
		s := c.sessions[path]
		if s == nil || ctx.Err() != nil || c.quitting {
			result <- client.ClickCaptchaResult{}
			return
		}
		previous := s.state
		s.state = "等待验证"
		c.updateStatus()
		var points []client.ClickPoint
		var answer client.ClickCaptchaResult
		var win *core.Window
		win = c.openWindow(desktop.WindowOptions{
			Title:       "图形点选验证码 · " + c.name(path),
			Width:       displayW + 48,
			Height:      displayH + 196,
			Constraints: desktop.WindowConstraints{MinWidth: 380, MinHeight: 260},
		}, func(cx *core.Scope) core.Node {
			version := core.NewSignal(cx, 0)
			stop := context.AfterFunc(ctx, func() { c.app.Post(func() { win.Close() }) })
			cx.Cleanup(func() {
				stop()
				if c.sessions[path] == s && s.state == "等待验证" {
					if len(answer.Points) == 0 {
						c.log(path, "已取消图形点选验证码")
						c.stop(path)
					} else {
						s.state = previous
						c.updateStatus()
					}
				}
				result <- answer
			})
			cancel := func() { win.Close() }
			cx.OnKeyWith("escape", core.KeyOptions{When: core.KeyAlways}, cancel)
			submit := func() {
				if ctx.Err() != nil {
					cancel()
					return
				}
				if len(points) == 0 {
					version.Set(version.GetUntracked() + 1)
					return
				}
				answer = client.ClickCaptchaResult{Points: append([]client.ClickPoint(nil), points...), Width: cfg.Width, Height: cfg.Height}
				win.Close()
			}
			undo := func() {
				if len(points) == 0 {
					return
				}
				points = points[:len(points)-1]
				version.Set(version.GetUntracked() + 1)
			}
			clear := func() {
				if len(points) == 0 {
					return
				}
				points = nil
				version.Set(version.GetUntracked() + 1)
			}
			markers := core.Each(func() []int {
				version.Get()
				indices := make([]int, len(points))
				for i := range points {
					indices[i] = i
				}
				return indices
			}, func(i int) int { return i }, func(_ *core.Scope, item func() int, _ func() int) core.Node {
				p := points[item()]
				px := core.Points(float64(p.X) * scale)
				py := core.Points(float64(p.Y) * scale)
				return core.View{
					Style: core.Style{
						Position:     core.Absolute,
						Left:         core.Pt(px - 12),
						Top:          core.Pt(py - 12),
						Width:        core.Pt(24),
						Height:       core.Pt(24),
						Background:   core.RGBA(0x1890ff, 0.85),
						CornerRadius: 12,
					},
					Children: []core.Node{core.Text{Content: fmt.Sprintf("%d", item()+1), Class: "text-white text-xs text-center"}},
				}
			})
			captcha := core.View{
				Class: "relative self-center",
				Style: core.Style{Width: core.Pt(displayW), Height: core.Pt(displayH)},
				Children: []core.Node{
					core.Image{
						Source:     core.ImageSource{Data: data},
						ResizeMode: core.Contain,
						Style:      core.Style{Width: core.Pt(displayW), Height: core.Pt(displayH)},
						OnPress: func(ev core.PressEvent) {
							points = append(points, toSource(ev.Position))
							version.Set(version.GetUntracked() + 1)
						},
					},
					markers,
				},
			}
			status := core.Text{Class: "text-sm text-text-muted", ContentFunc: func() string {
				version.Get()
				if len(points) == 0 {
					return "请按顺序点击图中指定的文字"
				}
				return fmt.Sprintf("已选择 %d 个点", len(points))
			}}
			return box("flex-1 bg-background p-5 gap-3",
				text("请按顺序点击图中指定的文字", "font-semibold"),
				captcha,
				status,
				box("flex-row justify-end gap-2",
					button("撤销", false, nil, undo),
					button("清除", false, nil, clear),
					button("取消", false, nil, cancel),
					button("提交", true, nil, submit)))
		})
	})
	select {
	case <-ctx.Done():
		return client.ClickCaptchaResult{}, ctx.Err()
	case answer := <-result:
		if len(answer.Points) == 0 {
			return client.ClickCaptchaResult{}, context.Canceled
		}
		return answer, nil
	}
}
