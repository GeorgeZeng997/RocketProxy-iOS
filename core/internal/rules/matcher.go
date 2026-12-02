package rules

import (
	"net"
	"strings"
)

// MatchHostname checks whether host matches a Surge/Shadowrocket hostname list.
// Exclusion entries prefixed with "-" take precedence over inclusion entries.
func MatchHostname(host string, patterns []string) bool {
	h := normalizeHost(host)
	if h == "" {
		return false
	}

	var includes []string
	var excludes []string
	for _, raw := range patterns {
		p := strings.TrimSpace(raw)
		if p == "" || p == "%APPEND%" || p == "%INSERT%" {
			continue
		}
		if strings.HasPrefix(p, "-") {
			ex := normalizeHost(strings.TrimPrefix(p, "-"))
			if ex != "" {
				excludes = append(excludes, ex)
			}
		} else {
			inc := normalizeHost(p)
			if inc != "" {
				includes = append(includes, inc)
			}
		}
	}

	for _, ex := range excludes {
		if globMatch(ex, h) {
			return false
		}
	}
	for _, inc := range includes {
		if globMatch(inc, h) {
			return true
		}
	}
	return false
}

func normalizeHost(raw string) string {
	s := strings.TrimSpace(raw)
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.Trim(s, "[]")
	return strings.ToLower(s)
}

// globMatch matches pattern (supporting '*' and '?') against target.
func globMatch(pattern, target string) bool {
	if pattern == "*" {
		return true
	}
	pIdx, tIdx := 0, 0
	starIdx, matchIdx := -1, 0

	for tIdx < len(target) {
		if pIdx < len(pattern) && (pattern[pIdx] == '?' || pattern[pIdx] == target[tIdx]) {
			pIdx++
			tIdx++
		} else if pIdx < len(pattern) && pattern[pIdx] == '*' {
			starIdx = pIdx
			matchIdx = tIdx
			pIdx++
		} else if starIdx != -1 {
			pIdx = starIdx + 1
			matchIdx++
			tIdx = matchIdx
		} else {
			return false
		}
	}
	for pIdx < len(pattern) && pattern[pIdx] == '*' {
		pIdx++
	}
	return pIdx == len(pattern)
}
