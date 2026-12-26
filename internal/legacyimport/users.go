package legacyimport

import (
	"regexp"
	"strings"
)

// LegacyUser is a row of the legacy auth.db; Role is empty on stock installs.
type LegacyUser struct{ Username, Role string }

type HtpasswdUser struct{ Username string }

// RolePolicy maps lower-cased legacy role names to panel roles. A nil map uses
// defaultRoles. Unknown roles become viewer and are reported.
type RolePolicy struct{ Roles map[string]string }

// The legacy panel had no roles: every account had full access, so an empty
// role maps to superuser. Accounts stay disabled until reviewed and reset.
var defaultRoles = map[string]string{
	"": "superuser", "admin": "superuser", "superuser": "superuser",
	"noc": "noc", "operator": "noc", "viewer": "viewer", "readonly": "viewer",
}

// UserSeed is an account to create. It carries no credential on purpose: legacy
// hashes are not trusted, so the account is unusable until a password reset.
type UserSeed struct {
	Username  string `json:"username"`
	Role      string `json:"role"`
	Source    string `json:"source"` // "auth.db" or ".htpasswd"
	MustReset bool   `json:"must_reset"`
	Disabled  bool   `json:"disabled"`
}

// Same username rule as the users API.
var usernameRE = regexp.MustCompile(`^[A-Za-z0-9._-]{3,64}$`)

// MapUsers prefers authRows; htpasswdRows are used only when authRows is nil.
func MapUsers(authRows []LegacyUser, htpasswdRows []HtpasswdUser, policy RolePolicy) ([]UserSeed, []Conflict) {
	roles := policy.Roles
	if roles == nil {
		roles = defaultRoles
	}
	source := "auth.db"
	if authRows == nil {
		source = ".htpasswd"
		for _, h := range htpasswdRows {
			authRows = append(authRows, LegacyUser{Username: h.Username})
		}
	}
	var out []UserSeed
	var conflicts []Conflict
	seen := map[string]bool{}
	for _, u := range authRows {
		if !usernameRE.MatchString(u.Username) {
			conflicts = append(conflicts, Conflict{"username", truncate(u.Username), "nama pengguna tidak memenuhi aturan panel; tidak diimpor"})
			continue
		}
		if seen[u.Username] {
			conflicts = append(conflicts, Conflict{"duplicate", u.Username, "pengguna ganda"})
			continue
		}
		seen[u.Username] = true
		role, ok := roles[strings.ToLower(strings.TrimSpace(u.Role))]
		if !ok {
			role = "viewer"
			conflicts = append(conflicts, Conflict{"role", u.Username, "peran lama tidak dikenal; dipetakan ke viewer"})
		}
		out = append(out, UserSeed{Username: u.Username, Role: role, Source: source, MustReset: true, Disabled: true})
	}
	return out, conflicts
}
