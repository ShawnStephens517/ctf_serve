package server

import (
	"path"
	"strings"
)

// policy decides which paths may be listed or served. It is evaluated on the
// cleaned, root-relative slash path (never on raw user input), so it cannot be
// bypassed with encoded or doubled separators.
//
// Rules, in order:
//  1. Any path segment starting with "." is hidden unless showHidden is set.
//  2. A deny glob matching any segment, or any leading path prefix, hides it.
//  3. If allow globs are given, a file must match one (folders stay
//     navigable so allowed files below them can be reached).
//
// Hidden and denied paths answer 404, the same as a missing file.
type policy struct {
	showHidden  bool
	allow, deny []string
}

func (p policy) permitted(rel string, isDir bool) bool {
	if rel == "." || rel == "" {
		return true
	}
	segs := strings.Split(rel, "/")
	prefix := ""
	for _, s := range segs {
		if !p.showHidden && strings.HasPrefix(s, ".") {
			return false
		}
		if prefix == "" {
			prefix = s
		} else {
			prefix += "/" + s
		}
		if matchAny(p.deny, s, prefix) {
			return false
		}
	}
	if !isDir && len(p.allow) > 0 && !matchAny(p.allow, segs[len(segs)-1], rel) {
		return false
	}
	return true
}

// matchAny reports whether any glob matches name (a single path segment) or
// full (the path up to and including that segment). Case-sensitive. Bad
// patterns never match; config validation rejects them up front.
func matchAny(globs []string, name, full string) bool {
	for _, g := range globs {
		if ok, _ := path.Match(g, name); ok {
			return true
		}
		if strings.Contains(g, "/") {
			if ok, _ := path.Match(strings.TrimPrefix(g, "/"), full); ok {
				return true
			}
		}
	}
	return false
}
