package configstate

import (
	"context"
	"testing"
)

func TestDefaultsIncludeSNMPSettings(t *testing.T) {
	st := Defaults()
	if st.Settings["snmp_enabled"] != "no" {
		t.Fatalf("snmp_enabled=%q", st.Settings["snmp_enabled"])
	}
	if _, ok := st.Settings["snmp_community"]; !ok {
		t.Fatal("snmp_community missing")
	}
}

func TestStableSortParentResolvers(t *testing.T) {
	st := State{ParentResolvers: []ParentResolver{
		{ID: 4, Addr: "9.9.9.9", Sort: 2},
		{ID: 3, Addr: "b.example", Sort: 1},
		{ID: 1, Addr: "a.example", Sort: 1},
		{ID: 2, Addr: "c.example", Sort: 1},
		{ID: 0, Addr: "0.example", Sort: 0},
	}}
	stableSort(&st)
	want := []string{"0.example", "a.example", "c.example", "b.example", "9.9.9.9"}
	if len(st.ParentResolvers) != len(want) {
		t.Fatalf("len=%d", len(st.ParentResolvers))
	}
	for i, addr := range want {
		if st.ParentResolvers[i].Addr != addr {
			t.Fatalf("index %d = %q want %q: %+v", i, st.ParentResolvers[i].Addr, addr, st.ParentResolvers)
		}
	}
}

func TestRestoreSnapshotM4EntitiesAndDefaults(t *testing.T) {
	db := testDB2(t)
	ctx := context.Background()
	in := Defaults()
	in.Clients = []Client{{CIDR: "203.0.113.0/24", Family: "v4", Note: "ops"}, {CIDR: "2001:db8::/32", Family: "v6"}}
	in.ForwarderZones = []ForwarderZone{{Name: "example.com", Upstreams: []string{"1.1.1.1", "tls://8.8.8.8#dns.google"}}}
	in.ParentResolvers = []ParentResolver{{ID: 0, Addr: "9.9.9.9", Sort: 2}, {ID: 0, Addr: "8.8.8.8", Sort: 1}, {ID: 0, Addr: "1.1.1.1", Sort: 1}}
	in.Hosts = []HostEntry{{IP: "192.168.1.10", Family: "v4", Names: []string{"router.lan"}}}
	in.BloomfilterZones = []BloomfilterZone{{Zone: "ads.example"}}
	in.Settings["snmp_enabled"] = "yes"
	in.Settings["snmp_community"] = "public"
	if err := Restore(ctx, db, in); err != nil {
		t.Fatal(err)
	}
	got, err := Snapshot(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if got.Settings["snmp_enabled"] != "yes" || got.Settings["snmp_community"] != "public" {
		t.Fatalf("settings=%+v", got.Settings)
	}
	if len(got.Clients) != 2 || len(got.ForwarderZones) != 1 || len(got.ForwarderZones[0].Upstreams) != 2 || len(got.Hosts) != 1 || len(got.BloomfilterZones) != 1 {
		t.Fatalf("entities lost: %+v", got)
	}
	wantResolvers := []string{"8.8.8.8", "1.1.1.1", "9.9.9.9"}
	if len(got.ParentResolvers) != len(wantResolvers) {
		t.Fatalf("resolvers=%+v", got.ParentResolvers)
	}
	for i, addr := range wantResolvers {
		if got.ParentResolvers[i].Addr != addr {
			t.Fatalf("resolver %d=%q want %q (%+v)", i, got.ParentResolvers[i].Addr, addr, got.ParentResolvers)
		}
	}
}

func TestLoadAddsMissingM4Defaults(t *testing.T) {
	db := testDB2(t)
	ctx := context.Background()
	if _, err := db.ExecContext(ctx, `DELETE FROM settings WHERE k IN ('snmp_enabled','snmp_community')`); err != nil {
		t.Fatal(err)
	}
	st, err := Load(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if st.Settings["snmp_enabled"] != "no" {
		t.Fatalf("snmp_enabled=%q", st.Settings["snmp_enabled"])
	}
	if _, ok := st.Settings["snmp_community"]; !ok {
		t.Fatal("snmp_community default not loaded")
	}
}
