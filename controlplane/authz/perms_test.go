package authz

import "testing"

func TestAPermissionIsReadAndMatchedAsEnforcementDoesIt(t *testing.T) {
	for _, c := range []struct {
		perm, server, tool string
		want               bool
	}{
		{"files:read_*", "files", "read_file", true},
		{"files:read_*", "files", "write_file", false},
		{"files:read_*", "db", "read_file", false},
		{"**:**", "anything", "at-all", true},
		{"s*:*", "srv", "x", true},
		{"s*:*", "files", "x", false},
	} {
		p, ok := ParsePermission(c.perm)
		if !ok || p.Matches(c.server, c.tool) != c.want {
			t.Errorf("%s on %s:%s: ok %v, matches %v, want %v", c.perm, c.server, c.tool, ok, p.Matches(c.server, c.tool), c.want)
		}
	}
	for _, bad := range []string{"", "files", ":x", "x:", "a:b:c"} {
		if _, ok := ParsePermission(bad); ok {
			t.Errorf("%q read as a permission", bad)
		}
	}
}
