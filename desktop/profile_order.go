package main

import (
	"cmp"
	"maps"
	"os"
	"slices"
	"time"

	"github.com/nsgo-dev/nsgo/core"
	"github.com/nsgo-dev/nsgo/desktop"
	"golang.org/x/text/collate"
	"golang.org/x/text/language"
)

const (
	sortRecent = ""
	sortName   = "name"
	sortAdded  = "added"
)

// Additions and successful connections share one sequence. Only their
// relative order matters, even when several events share a clock tick.
type profileOrder struct {
	Mode     string
	Sequence uint64
	Ranks    map[string]profileRank
}

type profileRank struct {
	Added, Recent uint64
}

func (o *profileOrder) record(path string) {
	o.Sequence++
	rank := o.Ranks[path]
	if rank.Added == 0 {
		rank.Added = o.Sequence
	}
	rank.Recent = o.Sequence
	o.Ranks[path] = rank
}

func (c *controller) saveProfileOrder(order profileOrder) {
	if err := c.profileOrder.Set(order); err != nil {
		c.setNotice(noticeWarn, "无法保存配置排序："+err.Error())
	}
}

func (c *controller) restoreProfileOrder() {
	order := c.profileOrder.GetUntracked()
	ranks := make(map[string]profileRank, len(c.paths))
	var missing []string
	modified := make(map[string]time.Time)
	for _, path := range c.paths {
		if rank, ok := order.Ranks[path]; ok {
			ranks[path] = rank
			continue
		}
		// Older versions did not track additions. Seed them once so later
		// edits to a YAML file cannot change its position.
		missing = append(missing, path)
		if info, err := os.Stat(path); err == nil {
			modified[path] = info.ModTime()
		}
	}
	if len(missing) == 0 && len(ranks) == len(order.Ranks) {
		return
	}
	order.Ranks = ranks
	slices.SortStableFunc(missing, func(a, b string) int {
		return modified[a].Compare(modified[b])
	})
	for _, path := range missing {
		order.record(path)
	}
	c.saveProfileOrder(order)
}

func (c *controller) recordProfileActivity(path string) {
	order := c.profileOrder.GetUntracked()
	order.Ranks = maps.Clone(order.Ranks)
	if order.Ranks == nil {
		order.Ranks = make(map[string]profileRank)
	}
	order.record(path)
	c.saveProfileOrder(order)
}

func (c *controller) forgetProfileOrder(path string) {
	order := c.profileOrder.GetUntracked()
	order.Ranks = maps.Clone(order.Ranks)
	delete(order.Ranks, path)
	c.saveProfileOrder(order)
}

func (c *controller) sortedProfilePaths() []string {
	c.refresh.Get()
	order := c.profileOrder.Get()
	paths := slices.Clone(c.paths)
	switch order.Mode {
	case sortName:
		names := make(map[string]string, len(paths))
		for _, path := range paths {
			names[path] = c.name(path)
		}
		collator := collate.New(language.Chinese, collate.IgnoreCase, collate.Numeric)
		slices.SortStableFunc(paths, func(a, b string) int {
			return collator.CompareString(names[a], names[b])
		})
	case sortAdded:
		slices.SortStableFunc(paths, func(a, b string) int {
			return cmp.Compare(order.Ranks[a].Added, order.Ranks[b].Added)
		})
	default:
		slices.SortStableFunc(paths, func(a, b string) int {
			return cmp.Compare(order.Ranks[b].Recent, order.Ranks[a].Recent)
		})
	}
	return paths
}

func (c *controller) profileSortMenu(cx *core.Scope, at core.Point) {
	selected := c.profileOrder.GetUntracked().Mode
	item := func(mode, label string) desktop.MenuItem {
		return desktop.MenuItem{Label: label, Radio: true, Checked: selected == mode, OnSelect: func() {
			order := c.profileOrder.GetUntracked()
			order.Mode = mode
			c.saveProfileOrder(order)
		}}
	}
	desktop.PopupMenu(cx, []desktop.MenuItem{
		item(sortRecent, "最近优先"),
		item(sortName, "按名称"),
		item(sortAdded, "按添加顺序"),
	}, at, nil)
}
