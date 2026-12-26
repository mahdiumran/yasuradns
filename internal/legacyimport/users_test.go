package legacyimport

import "testing"

func TestMapUsersRoles(t *testing.T) {
	rows := []LegacyUser{{"admin", ""}, {"a.b", "Admin"}, {"ops", "operator"}, {"noc", "noc"}, {"ro1", "readonly"}, {"odd", "wizard"}, {"x", ""}, {"admin", ""}}
	u, c := MapUsers(rows, []HtpasswdUser{{"stale"}}, RolePolicy{})
	want := map[string]string{"admin": "superuser", "a.b": "superuser", "ops": "noc", "noc": "noc", "ro1": "viewer", "odd": "viewer"}
	if len(u) != len(want) {
		t.Fatalf("%+v", u)
	}
	for _, x := range u {
		if x.Role != want[x.Username] || !x.MustReset || !x.Disabled || x.Source != "auth.db" {
			t.Errorf("%+v", x)
		}
	}
	for kind, v := range map[string]string{"role": "odd", "username": "x", "duplicate": "admin"} {
		if !hasConflict(c, kind, v) {
			t.Errorf("missing %s/%s: %+v", kind, v, c)
		}
	}
	u, _ = MapUsers(nil, []HtpasswdUser{{"lawas"}}, RolePolicy{Roles: map[string]string{"": "noc"}})
	if len(u) != 1 || u[0].Role != "noc" || u[0].Source != ".htpasswd" || !u[0].MustReset {
		t.Fatalf("%+v", u)
	}
}
