package authz

import "testing"

func TestPermissionMatrix(t *testing.T) {
	permissions := []Permission{PermUsersManage, PermSecurityManage, PermDNSWrite, PermMaintenanceRoutine, PermMaintenanceDestructive, PermRollbackImport, PermView}
	want := map[string]map[Permission]bool{
		"superuser": {PermUsersManage: true, PermSecurityManage: true, PermDNSWrite: true, PermMaintenanceRoutine: true, PermMaintenanceDestructive: true, PermRollbackImport: true, PermView: true},
		"noc":       {PermDNSWrite: true, PermMaintenanceRoutine: true, PermView: true},
		"viewer":    {PermView: true},
	}
	for role, cases := range want {
		for _, p := range permissions {
			if got := Require(role, p); got != cases[p] {
				t.Errorf("Require(%q,%q)=%v want %v", role, p, got, cases[p])
			}
		}
	}
	if Require("unexpected", PermView) {
		t.Fatal("unknown role granted access")
	}
}
