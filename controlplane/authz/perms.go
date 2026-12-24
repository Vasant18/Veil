package authz

// Permission is one permission of a role, as the matcher reads it. The
// assistant's explanations use it, so what they say about a permission is
// what enforcement does with it.
type Permission struct{ Server, Tool string }

// ParsePermission reads server:tool the way a role's lists are read.
func ParsePermission(s string) (Permission, bool) {
	p, ok := parsePerm(s)
	return Permission{p.server, p.tool}, ok
}

// Matches reports whether the permission allows a call to tool on server.
func (p Permission) Matches(server, tool string) bool {
	return perm{p.Server, p.Tool}.matches(server, tool)
}
