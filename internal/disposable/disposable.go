// Package disposable matches domains against the bundled disposable-domain list (see
// data/README.md). A domain counts as disposable when it or one of its parent domains is on
// the list, so x.mailinator.com matches mailinator.com. Top-level domains alone never match.
package disposable

import (
	_ "embed"
	"strings"
	"sync"
)

//go:embed data/disposable_domains.txt
var raw string

var domains = sync.OnceValue(func() map[string]struct{} {
	set := make(map[string]struct{}, 13000)
	for line := range strings.Lines(raw) {
		d := strings.ToLower(strings.TrimSpace(line))
		if isHostName(d) {
			set[d] = struct{}{}
		}
	}
	return set
})

// Match returns the list entry that domain matches. domain must be lowercase.
func Match(domain string) (string, bool) {
	set := domains()
	for candidate := domain; strings.Contains(candidate, "."); {
		if _, ok := set[candidate]; ok {
			return candidate, true
		}
		candidate = candidate[strings.IndexByte(candidate, '.')+1:]
	}
	return "", false
}

// Count reports how many domains the bundled list has.
func Count() int { return len(domains()) }

// isHostName keeps plain host names and drops comments, blanks and anything else.
func isHostName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '.' && c != '-' {
			return false
		}
	}
	return true
}
