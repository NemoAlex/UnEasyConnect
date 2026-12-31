package main

import (
	"context"
	"time"

	"github.com/nsgo-dev/nsgo/core"

	"uneasyconnect/internal/client"
)

type editorState struct {
	file                     client.ProfileFile
	path, seconds, sourceKey string
	dirty                    bool
	editorRevision           uint64
	drafts                   gatewayDrafts
	proxy                    proxyForm
	rulesDraft               networkDraft
	suspendedFingerprint     string
	tab                      *core.Signal[string]
	draftSummary             *core.Signal[profileSummary]
	advanced, sshAdvanced    *core.Signal[bool]
	pinChanged               *core.Signal[int]
}

func newEditorState(app *core.Scope) editorState {
	return editorState{
		tab: core.NewSignal(app, "VPN 服务器"), draftSummary: core.NewSignal(app, profileSummary{}),
		advanced: core.NewSignal(app, false), sshAdvanced: core.NewSignal(app, false), pinChanged: core.NewSignal(app, 0),
	}
}

type leavingSession struct {
	session *connection
	endedAt time.Time
	stop    func() bool
}

type sessionState struct {
	sessions map[string]*connection
	leaving  map[string]*leavingSession
	status   *core.Signal[string]
	changes  *core.Signal[int]
}

func newSessionState(app *core.Scope) sessionState {
	return sessionState{
		sessions: make(map[string]*connection),
		leaving:  make(map[string]*leavingSession),
		status:   core.NewSignal(app, "未连接"),
		changes:  core.NewSignal(app, 0),
	}
}

func (m *sessionState) clearLeaving(path string) bool {
	l := m.leaving[path]
	if l == nil {
		return false
	}
	if l.stop != nil {
		l.stop()
	}
	delete(m.leaving, path)
	return true
}

// A queued event for an old attempt must not revive a stopped or replaced
// connection. The saved draft can be different from the running profile.
func (m *sessionState) applyEvent(s *connection, event client.ConnectionEvent, now time.Time) bool {
	if s == nil || m.sessions[event.Path] != s || s.state == "正在断开" || s.pendingSwitch != nil {
		return false
	}
	s.mode = event.Mode
	if event.Protocol != "" {
		s.protocol = protocolName(event.Protocol)
	}
	if event.Ready {
		s.switching = nil
		s.wasReady = true
		s.keepDetails = false
		s.disconnectedAt = time.Time{}
		s.connectedAt = now
		s.state, s.listen = "已连接", event.Listen
	} else {
		s.state, s.listen = "重连中", ""
		s.keepDetails = false
		s.disconnectedAt = time.Time{}
		s.clearResources()
		s.tunnel = client.TunnelInfo{}
		s.routeNotice = ""
	}
	return true
}

type logState struct {
	history       map[string]string
	reports       map[string][]reportLine
	reportVersion *core.Signal[int]
	logs          *core.Signal[string]
}

func newLogState(app *core.Scope) logState {
	return logState{history: make(map[string]string), reports: make(map[string][]reportLine), reportVersion: core.NewSignal(app, 0), logs: core.NewSignal(app, "")}
}

type updateManager struct {
	scope         *core.Scope
	updates       *core.Signal[updateState]
	updateContext context.Context
	installDone   <-chan struct{}
	onInstalled   func()
}
