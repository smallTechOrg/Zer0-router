package zer0

// Agent roles at Zer0, in order: viewer < editor < admin.
const (
	RoleViewer = "viewer"
	RoleEditor = "editor"
	RoleAdmin  = "admin"
)

var roleRank = map[string]int{RoleViewer: 1, RoleEditor: 2, RoleAdmin: 3}

// HighestRole returns the strongest known role in roles ("" if none).
func HighestRole(roles []string) string {
	best := ""
	for _, r := range roles {
		if roleRank[r] > roleRank[best] {
			best = r
		}
	}
	return best
}

// HasAtLeast reports whether roles contains min or a stronger role.
func HasAtLeast(roles []string, min string) bool {
	return roleRank[min] > 0 && roleRank[HighestRole(roles)] >= roleRank[min]
}

// OrgRoleFor maps a Zer0 router0 role to the router0 org role, which follows it on
// every sign-in. router0 org roles are owner/admin (may change tokens, keys, routing,
// aliases) and member (read only), so: admin -> owner, editor -> admin, viewer -> member.
// "" = no access.
func OrgRoleFor(roles []string) string {
	switch HighestRole(roles) {
	case RoleAdmin:
		return "owner"
	case RoleEditor:
		return "admin"
	case RoleViewer:
		return "member"
	}
	return ""
}
