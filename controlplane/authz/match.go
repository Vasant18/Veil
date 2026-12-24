package authz

import "strings"

// A permission is server:tool. Each side may hold * for any run of characters,
// and * never reaches across the colon: `*:*` is every tool of every server,
// `files:read_*` is the read tools of one.
type perm struct{ server, tool string }

func parsePerm(s string) (perm, bool) {
	server, tool, ok := strings.Cut(s, ":")
	return perm{server, tool}, ok && server != "" && tool != "" && !strings.Contains(tool, ":")
}

// matches reports whether the permission allows a call to tool on server.
func (p perm) matches(server, tool string) bool {
	return glob(p.server, server) && glob(p.tool, tool)
}

// covers reports whether every call q allows, p allows too. q's stars are
// treated as ordinary characters: a star in p absorbs them, and nothing else
// can match one, so this never says yes where the answer is no.
func (p perm) covers(q perm) bool {
	return glob(p.server, q.server) && glob(p.tool, q.tool)
}

// glob matches s against a pattern where * is any run, empty included.
func glob(pattern, s string) bool {
	px, sx := 0, 0
	star, mark := -1, 0
	for sx < len(s) {
		switch {
		case px < len(pattern) && pattern[px] == '*':
			star, mark = px, sx
			px++
		case px < len(pattern) && pattern[px] == s[sx]:
			px++
			sx++
		case star >= 0:
			px = star + 1
			mark++
			sx = mark
		default:
			return false
		}
	}
	for px < len(pattern) && pattern[px] == '*' {
		px++
	}
	return px == len(pattern)
}
