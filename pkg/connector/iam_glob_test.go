package connector

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIAMGlobMatch(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
		s       string
		want    bool
	}{
		{"empty pattern, empty input", "", "", true},
		{"empty pattern, input", "", "a", false},
		{"star alone, empty input", "*", "", true},
		{"star alone", "*", "sts:assumerole", true},
		{"several stars", "s*:*role*", "sts:assumerole", true},
		{"adjacent stars", "sts:**", "sts:assumerole", true},
		{"question mark", "sts:assumerol?", "sts:assumerole", true},
		{"question mark needs one char", "sts:assumerole?", "sts:assumerole", false},
		{"only question marks", "???", "abc", true},
		{"trailing star", "sts:assume*", "sts:assumerole", true},
		{"trailing star matches none", "sts:assumerole*", "sts:assumerole", true},
		{"leading star", "*role", "sts:assumerole", true},
		{"no match", "sts:getcalleridentity", "sts:assumerole", false},
		{"pattern longer than input", "sts:assumerolewithsaml", "sts:assumerole", false},
		{"star needs backtrack", "*a*b", "aab", true},
		{"literal brackets are not special", "[a]", "a", false},
		{"literal backslash is not special", `\a`, "a", false},
		{"literal dot is not special", "a.c", "abc", false},
		{"two stars with a gap", "a*b*c", "axxbyyc", true},
		{"two stars, missing tail", "a*b*c", "axxbyy", false},
		{"question mark in the middle", "a?c", "abc", true},
		{"question mark needs a char", "a?c", "ac", false},
		{"equal strings", "abc", "abc", true},
		{"input longer than pattern", "abc", "abcd", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, iamGlobMatch(tt.pattern, tt.s))
		})
	}
}

// globRegexp is the reference matcher for the fuzz test.
func globRegexp(pattern string) *regexp.Regexp {
	q := regexp.QuoteMeta(pattern)
	q = strings.ReplaceAll(q, `\*`, ".*")
	q = strings.ReplaceAll(q, `\?`, ".")
	return regexp.MustCompile("^" + q + "$")
}

func lowerASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && c != '*' && c != '?' && c != ':' {
			return false
		}
	}
	return true
}

func FuzzIAMGlobMatch(f *testing.F) {
	seeds := [][2]string{
		{"", ""}, {"*", ""}, {"*", "abc"}, {"a*b*c", "aXbYc"}, {"sts:assume*", "sts:assumerole"},
		{"???", "abc"}, {"a?", "a"}, {"sts:*", "sts:assumerole"}, {"abc", "abcd"}, {"*a*b", "aab"},
	}
	for _, s := range seeds {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, pattern, s string) {
		// Lower-case ASCII only, so both matchers see the same input. The
		// pattern may also hold the glob characters "*" and "?".
		if !lowerASCII(pattern) || !lowerASCII(s) || strings.ContainsAny(s, "*?") {
			t.Skip()
		}
		want := globRegexp(pattern).MatchString(s)
		if got := iamGlobMatch(pattern, s); got != want {
			t.Fatalf("iamGlobMatch(%q, %q) = %v, regexp says %v", pattern, s, got, want)
		}
	})
}
