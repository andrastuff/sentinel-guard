package config

import (
	"regexp"
	"strings"
)

// WildcardToRegexp mengubah pola wildcard sederhana menjadi regex berjangkar.
// "*" cocok dengan apa pun (termasuk spasi dan "/"), "?" satu karakter.
// Pengguna menulis wildcard di .env; regex hanya dipakai di dalam.
func WildcardToRegexp(pattern string) string {
	var b strings.Builder
	b.WriteString("^")
	for _, r := range pattern {
		switch r {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(r)))
		}
	}
	b.WriteString("$")
	return b.String()
}

func wildcardsToRegexps(patterns []string) []string {
	out := make([]string, 0, len(patterns))
	for _, p := range patterns {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, WildcardToRegexp(p))
		}
	}
	return out
}

func literalsToRegexps(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, regexp.QuoteMeta(v))
		}
	}
	return out
}
