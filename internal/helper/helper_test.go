package helper

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"yasuradns/internal/apply"
	"yasuradns/internal/configstate"
	"yasuradns/internal/render"
)

func testServer(t *testing.T, deps Deps) (*Client, func()) {
	t.Helper()
	dir := t.TempDir()
	sock := filepath.Join(dir, "helper.sock")
	token := "0123456789abcdef0123456789abcdef"
	tokFile := filepath.Join(dir, "helper.token")
	if err := os.WriteFile(tokFile, []byte(token), 0600); err != nil {
		t.Fatal(err)
	}
	if deps.Paths.Root == "" { // never the host's /etc
		deps.Paths.Root = t.TempDir()
	}
	if deps.Logger == nil {
		deps.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- Serve(ctx, sock, tokFile, deps) }()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	stop := func() {
		cancel()
		select {
		case <-errCh:
		case <-time.After(time.Second):
		}
	}
	return &Client{Socket: sock, Token: token}, stop
}

func helperTestState(ips ...string) configstate.State {
	st := configstate.State{Settings: map[string]string{"dnssec": "yes", "safesearch": "no"}}
	for _, ip := range ips {
		st.Lamanlabuh = append(st.Lamanlabuh, configstate.LamanlabuhIP{IP: ip, Family: "v4", Enabled: true})
	}
	return st
}

func TestClientServerRoundTrip(t *testing.T) {
	root := t.TempDir()
	env := &apply.SimulatedEnv{}
	staging := filepath.Join(t.TempDir(), "staging")
	svc := apply.New(env, apply.Options{StagingDir: staging, AllowTakeover: true})
	c, stop := testServer(t, Deps{Applier: svc, Version: "test-1", Env: env, Paths: render.Paths{Root: root}})
	defer stop()
	var out VersionInfo
	if err := c.Call(context.Background(), OpVersion, nil, &out); err != nil {
		t.Fatal(err)
	}
	if out.Version != "test-1" {
		t.Fatalf("%+v", out)
	}
	var steps []apply.Step
	res, err := c.Apply(context.Background(), apply.Request{
		Revision:      1,
		State:         helperTestState("9.9.9.9"),
		PreviousState: helperTestState(),
		Paths:         render.Paths{Root: filepath.Join(root, "caller")}, // ignored
	}, func(s apply.Step) { steps = append(steps, s) })
	if err != nil {
		t.Fatal(err)
	}
	if res.Activation != "reload" || len(steps) == 0 {
		t.Fatalf("res=%+v steps=%v", res, steps)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/unbound/unbound.conf")); err != nil {
		t.Fatal("not written to the helper's own paths", err)
	}
	if fi, err := os.Stat(filepath.Join(root, "etc/snmp/snmpd.conf")); err != nil || fi.Mode().Perm() != 0600 {
		t.Fatal("snmpd.conf readable by others", fi, err)
	}
	if _, err := os.Stat(filepath.Join(root, "caller")); err == nil {
		t.Fatal("caller chose where root writes")
	}
	if !env.Ran("unbound-control", "reload") {
		t.Fatalf("commands=%v", env.Commands)
	}
}

func TestServerRejectsBadToken(t *testing.T) {
	c, stop := testServer(t, Deps{Env: &apply.SimulatedEnv{}})
	defer stop()
	c.Token = "wrong-token-wrong-token"
	var out VersionInfo
	err := c.Call(context.Background(), OpVersion, nil, &out)
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "unauthorized" {
		t.Fatalf("err=%v", err)
	}
}

func TestServerRejectsUnknownOp(t *testing.T) {
	c, stop := testServer(t, Deps{Env: &apply.SimulatedEnv{}})
	defer stop()
	err := c.Call(context.Background(), "nope.op", nil, nil)
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "unknown_op" {
		t.Fatalf("err=%v", err)
	}
}

type blockingRunner struct {
	started chan struct{}
	release chan struct{}
}

func (b *blockingRunner) Apply(ctx context.Context, req apply.Request, emit func(apply.Step)) (apply.Result, error) {
	close(b.started)
	<-b.release
	return apply.Result{Revision: req.Revision, Activation: "none", Health: "skipped"}, nil
}

func TestServerAllowsOneApplyAtATime(t *testing.T) {
	br := &blockingRunner{started: make(chan struct{}), release: make(chan struct{})}
	c, stop := testServer(t, Deps{Applier: br, Env: &apply.SimulatedEnv{}})
	defer stop()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = c.Apply(context.Background(), apply.Request{Revision: 1}, nil)
	}()
	<-br.started
	_, err := c.Apply(context.Background(), apply.Request{Revision: 2}, nil)
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "busy" {
		t.Fatalf("err=%v", err)
	}
	close(br.release)
	wg.Wait()
}

type errorRunner struct{ err error }

func (e *errorRunner) Apply(ctx context.Context, req apply.Request, emit func(apply.Step)) (apply.Result, error) {
	return apply.Result{}, e.err
}

func TestClientReturnsErrorFrame(t *testing.T) {
	er := &errorRunner{err: &apply.Error{Code: "unmanaged_config_present", Detail: "old"}}
	c, stop := testServer(t, Deps{Applier: er, Env: &apply.SimulatedEnv{}})
	defer stop()
	_, err := c.Apply(context.Background(), apply.Request{Revision: 1}, nil)
	var re *RemoteError
	if !errors.As(err, &re) || re.Code != "unmanaged_config_present" || !strings.Contains(re.Message, "old") {
		t.Fatalf("err=%v", err)
	}
}
