package helper

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"yasuradns/internal/apply"
	"yasuradns/internal/render"
)

// kernelEnv remembers which tables have been loaded.
type kernelEnv struct {
	apply.SimulatedEnv
	loaded []string
}

func (e *kernelEnv) Run(_ context.Context, name string, args ...string) (string, error) {
	switch {
	case name == nftBin && args[0] == "list":
		if !slices.Contains(e.loaded, args[3]) {
			return "Error: No such file or directory", errors.New("exit status 1")
		}
	case name == nftBin && args[0] == "-f":
		table := "yasuradns_dns"
		if filepath.Base(args[1]) == "tproxy.conf" {
			table = tproxyTable
		}
		e.loaded = append(e.loaded, table)
	}
	return "", nil
}

func TestRestoreFirewall(t *testing.T) {
	tproxy, err := render.RenderTProxy(true, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		header string
		loaded []string
		want   []string
	}{
		"after boot":          {render.Header, nil, []string{"yasuradns_dns", tproxyTable}},
		"still loaded":        {render.Header, []string{"yasuradns_dns", tproxyTable}, []string{"yasuradns_dns", tproxyTable}},
		"legacy panel's file": {"", nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			p := render.Paths{Root: t.TempDir()}
			for path, body := range map[string]string{
				p.ClientSet4(): tc.header + "elements = { 127.0.0.0/8 }\n",
				p.ClientSet6(): tc.header + "elements = { ::1/128 }\n",
				p.TProxyConf(): string(tproxy),
			} {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			env := &kernelEnv{loaded: tc.loaded}
			// The fake kernel lists no rules, so verification errors are expected here.
			_ = DirectCaller{Deps: Deps{Env: env, Paths: p}}.RestoreFirewall(context.Background())
			if !slices.Equal(env.loaded, tc.want) {
				t.Fatalf("loaded=%v want=%v", env.loaded, tc.want)
			}
		})
	}
}
