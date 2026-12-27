package main

import (
	"encoding/json"
	"image"
	"slices"
	"strconv"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/ui"
)

func clickCaptcha(cx *core.Scope, data []byte, cfg image.Config, cancel, refresh, switchMode func(), submit func(string)) core.Node {
	colors := ui.ColorsOf(cx)
	// Size the hit target to the image itself so there are no clickable margins.
	scale := min(440/core.Points(cfg.Width), 320/core.Points(cfg.Height))
	w, h := core.Points(cfg.Width)*scale, core.Points(cfg.Height)*scale
	points := core.NewSignalFunc(cx, [][2]int(nil), slices.Equal[[][2]int])
	empty := func() bool { return len(points.Get()) == 0 }
	board := core.View{TestID: "点选图片", Style: core.Style{Width: core.Pt(w), Height: core.Pt(h), Cursor: core.CursorCrosshair},
		OnMouseDown: func(e core.MouseButtonEvent) {
			p := e.Position
			if e.Button != core.MouseButtonLeft || p.X < 0 || p.X >= w || p.Y < 0 || p.Y >= h {
				return
			}
			points.Set(append(points.GetUntracked(), [2]int{min(int(p.X/scale), cfg.Width-1), min(int(p.Y/scale), cfg.Height-1)}))
		},
		Children: []core.Node{
			core.Image{Class: "w-full h-full", Source: core.ImageSource{Data: data}, ResizeMode: core.Contain},
			core.Dynamic(func(*core.Scope) core.Node {
				var markers core.Group
				for i, p := range points.Get() {
					m := box("absolute w-6 h-6 rounded-full bg-blue-600 border border-white items-center justify-center", text(strconv.Itoa(i+1), "text-xs font-bold text-white"))
					m.PointerEvents = core.PointerEventsNone
					m.Style.Left = core.Pt((core.Points(p[0])+0.5)*scale - 12)
					m.Style.Top = core.Pt((core.Points(p[1])+0.5)*scale - 12)
					m.Style.Shadows = []core.BoxShadow{{Offset: core.Point{Y: 1}, Blur: 4, Color: core.RGBA(0x000000, 0.35)}}
					markers = append(markers, m)
				}
				return markers
			}),
		}}
	frame := core.View{
		Style: core.Style{
			AlignSelf: core.AlignCenter, CornerRadius: 8, BorderCurve: core.BorderCurveContinuous,
			BorderWidth: 1, Overflow: core.Hidden,
		},
		StyleFunc: func() core.Style { return core.Style{BorderColor: colors.Border()} },
		Children:  []core.Node{board},
	}
	hint := box("flex-row items-center gap-2", text("请按图片提示依次点选，完成后点击「验证」。", "flex-1 text-sm"))
	if switchMode != nil {
		hint.Children = append(hint.Children, button("改为字符", false, nil, switchMode))
	}
	return box("flex-1 bg-background p-5 gap-3 justify-center", hint,
		frame,
		box("flex-row gap-2 justify-end",
			button("换一张", false, nil, refresh), button("撤销", false, empty, func() {
				ps := points.GetUntracked()
				if len(ps) > 0 {
					points.Set(ps[:len(ps)-1])
				}
			}),
			button("取消", false, nil, cancel),
			button("验证", true, empty, func() {
				if ps := points.GetUntracked(); len(ps) > 0 {
					raw, _ := json.Marshal(ps)
					submit(string(raw))
				}
			})))
}
