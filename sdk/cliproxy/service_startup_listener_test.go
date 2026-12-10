package cliproxy

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// TestServiceRun_DoesNotListenBeforeInitialModelRegistration pins the startup
// order: the listener must not open until the watcher's initial client load has
// registered the auth models. Otherwise requests that arrive during startup for
// a model that does exist are answered with a non-retryable 400 model_not_found
// (upstream issue #6702).
func TestServiceRun_DoesNotListenBeforeInitialModelRegistration(t *testing.T) {
	ln, errListen := net.Listen("tcp", "127.0.0.1:0")
	if errListen != nil {
		t.Fatalf("failed to listen: %v", errListen)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if errClose := ln.Close(); errClose != nil {
		t.Fatalf("failed to close listener: %v", errClose)
	}

	authDir := t.TempDir()
	cfgPath := filepath.Join(authDir, "config.yaml")
	if errWrite := os.WriteFile(cfgPath, []byte("{}"), 0o600); errWrite != nil {
		t.Fatalf("write dummy config: %v", errWrite)
	}

	cfg := &config.Config{
		Host:    "127.0.0.1",
		Port:    port,
		AuthDir: authDir,
	}

	started := make(chan struct{})
	release := make(chan struct{})
	customWatcherFactory := func(_, _ string, _ func(*config.Config)) (*WatcherWrapper, error) {
		return &WatcherWrapper{
			start: func(context.Context) error {
				close(started)
				<-release
				return nil
			},
			stop: func() error { return nil },
			setConfig: func(*config.Config) {
			},
			setPluginAuthParser: func(PluginAuthParser) {},
		}, nil
	}

	service, errBuild := NewBuilder().
		WithConfig(cfg).
		WithConfigPath(cfgPath).
		WithWatcherFactory(customWatcherFactory).
		Build()
	if errBuild != nil {
		t.Fatalf("Build() failed: %v", errBuild)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	runErrCh := make(chan error, 1)
	go func() {
		runErrCh <- service.Run(runCtx)
	}()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for watcher Start")
	}

	dial := func() error {
		conn, errDial := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 300*time.Millisecond)
		if errDial == nil {
			_ = conn.Close()
		}
		return errDial
	}
	if errDial := dial(); errDial == nil {
		t.Fatal("listener accepted a connection before the initial client load finished")
	}

	close(release)

	deadline := time.Now().Add(5 * time.Second)
	for {
		if errDial := dial(); errDial == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("listener did not open after the initial client load finished")
		}
		time.Sleep(20 * time.Millisecond)
	}

	cancel()
	select {
	case errRun := <-runErrCh:
		if errRun != nil && !errors.Is(errRun, context.Canceled) {
			t.Fatalf("unexpected Run error: %v", errRun)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Run to exit")
	}
}
