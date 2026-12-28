package client

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	"uneasyconnect/internal/atrust"
	"uneasyconnect/internal/easyconnect"
	"uneasyconnect/internal/protocol"
	"uneasyconnect/internal/systemtun"
	"uneasyconnect/internal/topsec"
)

func TestKeepaliveTimerByProtocol(t *testing.T) {
	for _, tc := range []struct {
		name    string
		client  vpnClient
		enabled bool
	}{
		{"EasyConnect", &easyconnect.Client{}, false},
		{"aTrust", &atrust.Client{}, true},
		{"TopSAP", &topsecCLI{Client: &topsec.Client{}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			timer := newKeepaliveTimer(tc.client)
			defer timer.stop()
			if timer.spaTicks != nil {
				t.Fatal("armed a separate SPA timer without a verified policy")
			}
			if (timer.ticks != nil) != tc.enabled || (timer.request != nil) != tc.enabled || (timer.cancel != nil) != tc.enabled {
				t.Fatalf("ticks=%t request=%t cancel=%t, want all %t", timer.ticks != nil, timer.request != nil, timer.cancel != nil, tc.enabled)
			}
		})
	}
}

func TestSPAKeepaliveRevocationBeforeKnock(t *testing.T) {
	due := make(chan time.Time, 1)
	due <- time.Now()
	k := keepaliveTimer{
		ticks: due,
		request: func(context.Context) error {
			return easyconnect.ErrSessionExpired
		},
	}
	if err := k.checkSPA(t.Context(), io.Discard); !errors.Is(err, easyconnect.ErrSessionExpired) {
		t.Fatal("a simultaneous heartbeat must be processed first", err)
	}
}

func TestTUNRuntimeHandlesSPATicks(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	spaTicks := make(chan time.Time, 1)
	ticks := make(chan time.Time, 1)
	checked := false
	runtime := tunRuntime{
		open: func(netip.Addr, systemtun.PacketTunnel, systemtun.Plan) (tunRuntimeSession, error) {
			return tunRuntimeSession{name: "fake", close: func() error { return nil }}, nil
		},
		hosts: func(context.Context, vpnClient, *protocol.Tunnel, string, systemtun.Plan, map[string][]netip.Addr) (func() error, <-chan error, error) {
			return func() error { return nil }, nil, nil
		},
		keepalive: keepaliveTimer{
			spaTicks: spaTicks,
			ticks:    ticks,
			request: func(context.Context) error {
				checked = true
				return easyconnect.ErrSessionExpired
			},
		},
	}
	err := runTUNRuntime(ctx, &reconnectClient{}, &protocol.Tunnel{}, systemtun.Plan{}, nil, io.Discard, func() {
		// Queue both timers before sending on spaTicks so checkSPA processes
		// session revocation first if spaTicks wins the select.
		ticks <- time.Now()
		spaTicks <- time.Now()
	}, runtime)
	if !checked || !errors.Is(err, easyconnect.ErrSessionExpired) {
		t.Fatalf("runTUNRuntime did not process SPA/keepalive revocation: checked=%t err=%v", checked, err)
	}

	// Also verify spaTicks alone wakes runTUNRuntime without any ticks signal.
	ctx2, cancel2 := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel2()
	spaOnly := make(chan time.Time)
	readyCh := make(chan struct{})
	runtime2 := tunRuntime{
		open: func(netip.Addr, systemtun.PacketTunnel, systemtun.Plan) (tunRuntimeSession, error) {
			return tunRuntimeSession{name: "fake", close: func() error { return nil }}, nil
		},
		hosts: func(context.Context, vpnClient, *protocol.Tunnel, string, systemtun.Plan, map[string][]netip.Addr) (func() error, <-chan error, error) {
			return func() error { return nil }, nil, nil
		},
		keepalive: keepaliveTimer{
			spaTicks: spaOnly,
		},
	}
	done := make(chan error, 1)
	go func() {
		done <- runTUNRuntime(ctx2, &reconnectClient{}, &protocol.Tunnel{}, systemtun.Plan{}, nil, io.Discard, func() {
			close(readyCh)
		}, runtime2)
	}()
	<-readyCh
	select {
	case spaOnly <- time.Now():
	case <-ctx2.Done():
		t.Fatal("runTUNRuntime never consumed spaTicks")
	}
	cancel2()
	if err := <-done; err != nil {
		t.Fatalf("runTUNRuntime failed on spaTicks: %v", err)
	}
}

func TestResumeCheck(t *testing.T) {
	start := time.Now()
	state := resumeState{lastCheck: start, lastPoll: start}
	for _, tc := range []struct {
		sec                 int
		locked, known, want bool
	}{
		{2, true, true, false}, {4, false, false, false}, {6, false, true, true},
		{8, false, true, false}, {22, false, true, true}, {24, false, true, false},
		{26, true, true, false}, {48, true, true, false}, {50, false, true, true},
	} {
		if state.due(start.Add(time.Duration(tc.sec)*time.Second), tc.locked, tc.known) != tc.want {
			t.Fatal(tc)
		}
	}
	if macSessionState != nil {
		_, known := macSessionState()
		t.Log("macOS graphical session available:", known)
	}
}
