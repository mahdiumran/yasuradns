package fail2ban

import (
	"reflect"
	"strings"
	"testing"
)

func TestRenderDeterministicSortedWhitelist(t *testing.T) {
	s := Settings{Enabled: true, Bantime: "1h", Findtime: "10m", Maxretry: 5}
	a, err := Render(s, []string{"10.0.0.9", "192.168.1.0/24", "10.0.0.9/32"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Render(s, []string{"192.168.1.0/24", "10.0.0.9"})
	if a != b {
		t.Fatalf("not deterministic:\n%s\n%s", a, b)
	}
	for _, want := range []string{"[sshd]", "enabled = true", "bantime = 1h", "findtime = 10m", "maxretry = 5", "ignoreip = 127.0.0.1/8 ::1 10.0.0.9/32 192.168.1.0/24\n"} {
		if !strings.Contains(a, want) {
			t.Fatalf("missing %q in\n%s", want, a)
		}
	}
}

func TestValidate(t *testing.T) {
	ok := Settings{Bantime: "-1", Findtime: "600", Maxretry: 100}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, s := range []Settings{
		{Bantime: "0", Findtime: "10m", Maxretry: 5},
		{Bantime: "1h; rm", Findtime: "10m", Maxretry: 5},
		{Bantime: "1h", Findtime: "-1", Maxretry: 5},
		{Bantime: "1h", Findtime: "10x", Maxretry: 5},
		{Bantime: "1h", Findtime: "10m", Maxretry: 0},
		{Bantime: "1h", Findtime: "10m", Maxretry: 101},
	} {
		if s.Validate() == nil {
			t.Fatalf("expected error for %+v", s)
		}
	}
	if _, err := Render(ok, []string{"nope"}); err == nil {
		t.Fatal("bad whitelist accepted")
	}
}

func TestParseBanned(t *testing.T) {
	full := "Status for the jail: sshd\n|- Filter\n|  `- Currently failed: 0\n`- Actions\n   |- Currently banned: 2\n   `- Banned IP list:\t1.2.3.4   2001:db8::1  \n"
	if got := ParseBanned(full); !reflect.DeepEqual(got, []string{"1.2.3.4", "2001:db8::1"}) {
		t.Fatalf("%v", got)
	}
	for _, empty := range []string{"   `- Banned IP list:   \n", "   `- Banned IP list:", ""} {
		if got := ParseBanned(empty); got == nil || len(got) != 0 {
			t.Fatalf("%q -> %#v", empty, got)
		}
	}
	if n, err := ParseInt("3600\n"); err != nil || n != 3600 {
		t.Fatal(n, err)
	}
}
