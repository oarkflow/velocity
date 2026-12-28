package iam

import "strings"

// patternMatches reports whether value matches pattern, where pattern is
// either exactly "*" (matches anything), an exact literal match, or a
// prefix ending in "*" (e.g. "kv:*" matches "kv:Put" and "kv:Get" but not
// "object:Put", and "kv:" alone — no trailing "*" — matches ONLY the
// literal string "kv:", not "kv:Put"). This is intentionally the entire
// pattern language: no "?" single-char wildcard, no mid-string "*", no
// regex. A richer pattern language is a real feature request but also a
// real way to introduce a subtle over-permission bug; keep this small and
// exhaustively tested instead.
func patternMatches(pattern, value string) bool {
	if pattern == "*" {
		return true
	}
	if strings.HasSuffix(pattern, "*") {
		prefix := pattern[:len(pattern)-1]
		if !strings.HasPrefix(value, prefix) {
			return false
		}
		if len(value) == len(prefix) {
			return true
		}
		// Boundary rule: kv:Get* must not match kv:GetawaySecrets.
		last := prefix[len(prefix)-1]
		if last == ':' || last == '/' || last == '-' || last == '_' || last == '.' {
			return true
		}
		next := value[len(prefix)]
		return next == ':' || next == '/' || next == '-' || next == '_' || next == '.'
	}
	return pattern == value
}

// anyPatternMatches reports whether value matches any pattern in
// patterns. An empty patterns slice matches nothing (not "anything") —
// callers building a statement with no actions/resources listed get a
// statement that can never fire, which is the safe failure direction for
// an access-control system.
func anyPatternMatches(patterns []string, value string) bool {
	for _, p := range patterns {
		if patternMatches(p, value) {
			return true
		}
	}
	return false
}

func anyActionMatches(patterns []string, action string) bool {
	for _, p := range patterns {
		if patternMatches(strings.ToLower(p), strings.ToLower(action)) {
			return true
		}
	}
	return false
}
