package elevate

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"uneasyconnect/internal/systemtun"
)

var ErrCanceled = errors.New("已取消系统TUN 授权")
var errDenied = errors.New("未获得系统TUN 授权。请重新连接并完成授权。若没有出现授权框，请检查桌面 polkit 认证代理。")

const helperFlag = "--temporary-tun-helper"

// RunHelper must run before the UI or the application single-instance lock.
// The helper only connects back to the authorizing process; it never listens.
func RunHelper(args []string) bool {
	if len(args) == 0 || args[0] != helperFlag {
		return false
	}
	if len(args) != 3 || !privileged() {
		return true
	}
	pid, err := strconv.Atoi(args[2])
	if err != nil || pid <= 0 {
		return true
	}
	conn, err := dialParent(args[1], pid)
	if err != nil {
		return true
	}
	defer conn.Close()
	var status response
	if err := prepare(); err != nil {
		status.Error = err.Error()
	}
	if err := send(conn, status); err != nil || status.Error != "" {
		return true
	}
	serve(conn, systemtun.OpenLocal)
	return true
}

func launch(ctx context.Context) (net.Conn, error) {
	return launchWith(ctx, authorize)
}

func launchWith(ctx context.Context, authorize func(context.Context, string, string, string, chan<- uint32) error) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	l, cleanup, err := listen()
	if err != nil {
		return nil, err
	}
	defer cleanup()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	// Closing the one-shot listener on cancellation also prevents a late
	// approval from leaving a privileged process running without a client.
	stopped := context.AfterFunc(ctx, func() { l.Close() })
	defer stopped()
	failed := make(chan error, 1)
	launched := make(chan uint32, 1)
	go func() {
		err := authorize(ctx, exe, l.Addr().String(), strconv.Itoa(os.Getpid()), launched)
		close(launched)
		if err == nil {
			err = errors.New("临时网络进程已退出")
		}
		failed <- err
		l.Close()
	}()
	c, err := l.Accept()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		select {
		case e := <-failed:
			return nil, e
		default:
			return nil, err
		}
	}
	if err = verifyHelper(ctx, c, launched); err != nil {
		c.Close()
		return nil, err
	}
	interrupt := context.AfterFunc(ctx, func() { c.Close() })
	defer interrupt()
	c.SetReadDeadline(time.Now().Add(20 * time.Second))
	var status response
	if err = receive(c, &status); err != nil {
		c.Close()
		return nil, fmt.Errorf("临时网络进程未就绪：%w", err)
	}
	c.SetReadDeadline(time.Time{})
	if status.Error != "" {
		c.Close()
		return nil, errors.New(status.Error)
	}
	if !interrupt() {
		err = ctx.Err()
		c.Close()
		return nil, err
	}
	return c, nil
}
