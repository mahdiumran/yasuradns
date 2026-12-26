package authz

// Permission names are stable identifiers used by API policy checks.
type Permission string

const (
	PermUsersManage            Permission = "users.manage"
	PermSecurityManage         Permission = "security.manage"
	PermDNSWrite               Permission = "dns.write"
	PermMaintenanceRoutine     Permission = "maintenance.routine"
	PermMaintenanceDestructive Permission = "maintenance.destructive"
	PermRollbackImport         Permission = "rollback.import"
	PermView                   Permission = "view"
)

var matrix = map[string]map[Permission]bool{
	"superuser": {PermUsersManage: true, PermSecurityManage: true, PermDNSWrite: true, PermMaintenanceRoutine: true, PermMaintenanceDestructive: true, PermRollbackImport: true, PermView: true},
	"noc":       {PermDNSWrite: true, PermMaintenanceRoutine: true, PermView: true},
	"viewer":    {PermView: true},
}

func Require(role string, p Permission) bool { return matrix[role][p] }
