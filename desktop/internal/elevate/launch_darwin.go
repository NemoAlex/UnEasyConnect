package elevate

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"runtime"
	"structs"
	"sync"
	"time"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"

	"golang.org/x/sys/unix"
)

func peerCredentials(fd int) (int, uint32, error) {
	pid, err := unix.GetsockoptInt(fd, unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	if err != nil {
		return 0, 0, err
	}
	cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return 0, 0, err
	}
	return pid, cred.Uid, nil
}

// Security.framework's AuthorizationItem and AuthorizationRights (Authorization.h).
type authorizationItem struct {
	_      structs.HostLayout
	name   *byte
	length uintptr
	value  uintptr
	flags  uint32
}
type authorizationRights struct {
	_     structs.HostLayout
	count uint32
	items *authorizationItem
}

const (
	modifyDaemons         = "com.apple.ServiceManagement.daemons.modify"
	interactionAllowed    = 1 << 0
	extendRights          = 1 << 1
	destroyRights         = 1 << 3
	authorizationCanceled = -60006
)

type macServices struct {
	create     func(uintptr, uintptr, uint32, *uintptr) int32
	copyRights func(uintptr, *authorizationRights, uintptr, uint32, uintptr) int32
	free       func(uintptr, uint32) int32
	submit     func(objc.ID, objc.ID, uintptr, *objc.ID) bool
	domain     objc.ID
}

// Resolve on first TUN connection. An unavailable/deprecated ServiceManagement
// API must not prevent the GUI or a SOCKS-only connection from starting.
var nativeServices = sync.OnceValues(func() (*macServices, error) {
	const frameworks = "/System/Library/Frameworks/"
	security, err := purego.Dlopen(frameworks+"Security.framework/Security", purego.RTLD_LAZY)
	if err != nil {
		return nil, err
	}
	sm, err := purego.Dlopen(frameworks+"ServiceManagement.framework/ServiceManagement", purego.RTLD_LAZY)
	if err != nil {
		return nil, err
	}
	var api macServices
	for _, symbol := range []struct {
		lib  uintptr
		name string
		fn   any
	}{
		{security, "AuthorizationCreate", &api.create},
		{security, "AuthorizationCopyRights", &api.copyRights},
		{security, "AuthorizationFree", &api.free},
		{sm, "SMJobSubmit", &api.submit},
	} {
		addr, err := purego.Dlsym(symbol.lib, symbol.name)
		if err != nil {
			return nil, err
		}
		purego.RegisterFunc(symbol.fn, addr)
	}
	// kSMDomainSystemLaunchd is an exported CFStringRef, not a function.
	var lookup func(uintptr, string) *objc.ID
	purego.RegisterLibFunc(&lookup, purego.RTLD_DEFAULT, "dlsym")
	domain := lookup(sm, "kSMDomainSystemLaunchd")
	if domain == nil || *domain == 0 {
		return nil, errors.New("找不到 macOS 系统 launchd 域")
	}
	api.domain = *domain
	return &api, nil
})

func nsString(value string) objc.ID {
	return objc.ID(objc.GetClass("NSString")).Send(objc.RegisterName("stringWithUTF8String:"), value)
}

func helperJob(exe, path, pid string) objc.ID {
	sel := objc.RegisterName
	args := objc.ID(objc.GetClass("NSMutableArray")).Send(sel("array"))
	for _, arg := range []string{exe, helperFlag, path, pid} {
		args.Send(sel("addObject:"), nsString(arg))
	}
	job := objc.ID(objc.GetClass("NSMutableDictionary")).Send(sel("dictionary"))
	set := sel("setObject:forKey:")
	yes := objc.ID(objc.GetClass("NSNumber")).Send(sel("numberWithBool:"), true)
	job.Send(set, nsString("io.github.nemoalex.uneasyconnect.tun."+rand.Text()), nsString("Label"))
	job.Send(set, args, nsString("ProgramArguments"))
	job.Send(set, yes, nsString("RunAtLoad"))
	job.Send(set, yes, nsString("LaunchOnlyOnce"))
	return job
}

func authorizationError(status int32) error {
	if status == authorizationCanceled {
		return ErrCanceled
	}
	return fmt.Errorf("macOS 系统TUN 授权失败（OSStatus %d）", status)
}

// A one-shot system-domain job runs the same binary directly. No shell,
// installed plist, custom authorization rule or persistent service.
func (api *macServices) start(ctx context.Context, exe, path, pid string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	pool := objc.ID(objc.GetClass("NSAutoreleasePool")).Send(objc.RegisterName("new"))
	defer pool.Send(objc.RegisterName("drain"))
	if err := ctx.Err(); err != nil {
		return err
	}
	var auth uintptr
	if status := api.create(0, 0, 0, &auth); status != 0 {
		return authorizationError(status)
	}
	defer api.free(auth, destroyRights)
	name, err := unix.BytePtrFromString(modifyDaemons)
	if err != nil {
		return err
	}
	rights := authorizationRights{count: 1, items: &authorizationItem{name: name}}
	if status := api.copyRights(auth, &rights, 0, interactionAllowed|extendRights, 0); status != 0 {
		return authorizationError(status)
	}
	// A user may have disconnected while the system prompt was open.
	if err := ctx.Err(); err != nil {
		return err
	}
	job := helperJob(exe, path, pid)
	var cause objc.ID
	if !api.submit(api.domain, job, auth, &cause) {
		if cause == 0 {
			return errors.New("macOS 未能启动临时网络进程")
		}
		defer cause.Send(objc.RegisterName("release"))
		message := cause.Send(objc.RegisterName("localizedDescription"))
		return fmt.Errorf("macOS 未能启动临时网络进程：%s", objc.Send[string](message, objc.RegisterName("UTF8String")))
	}
	return nil
}

func authorize(ctx context.Context, exe, path, pid string, _ chan<- uint32) error {
	api, err := nativeServices()
	if err != nil {
		return fmt.Errorf("macOS 原生授权不可用：%w", err)
	}
	if err = api.start(ctx, exe, path, pid); err != nil {
		return err
	}
	// SMJobSubmit returns before the helper connects. Keep the listener
	// alive until launchWith completes the handshake or cancels startup.
	select {
	case <-ctx.Done():
		return nil
	case <-time.After(15 * time.Second):
		return errors.New("macOS 临时网络进程启动超时")
	}
}
