package deps

import (
	"strconv"
	"strings"
)

type semver struct {
	major int
	minor int
	patch int
	pre   string
}

func parseSemver(raw string) (semver, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if idx := strings.IndexByte(s, '+'); idx != -1 {
		s = s[:idx]
	}
	var pre string
	if idx := strings.IndexByte(s, '-'); idx != -1 {
		pre = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) == 0 || len(parts) > 3 {
		return semver{}, false
	}
	nums := [3]int{}
	for i := 0; i < len(parts); i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return semver{}, false
		}
		nums[i] = n
	}
	return semver{major: nums[0], minor: nums[1], patch: nums[2], pre: pre}, true
}

// CompareSemver compares two semver strings (-1, 0, +1).
func CompareSemver(a, b string) (int, bool) {
	sa, ok := parseSemver(a)
	if !ok {
		return 0, false
	}
	sb, ok := parseSemver(b)
	if !ok {
		return 0, false
	}
	switch {
	case sa.major != sb.major:
		return cmpInt(sa.major, sb.major), true
	case sa.minor != sb.minor:
		return cmpInt(sa.minor, sb.minor), true
	case sa.patch != sb.patch:
		return cmpInt(sa.patch, sb.patch), true
	case sa.pre == sb.pre:
		return 0, true
	case sa.pre == "":
		return 1, true // release > prerelease
	case sb.pre == "":
		return -1, true
	default:
		return strings.Compare(sa.pre, sb.pre), true
	}
}

// MatchesRange evaluates a space-separated conjunction of version constraints
// such as "<3.5.0" or ">=0.8.1 <1.6.0".
func MatchesRange(version, expr string) bool {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return false
	}
	for _, tok := range strings.Fields(expr) {
		if !matchesSingleConstraint(version, tok) {
			return false
		}
	}
	return true
}

func matchesSingleConstraint(version, c string) bool {
	switch {
	case strings.HasPrefix(c, ">="):
		cmp, ok := CompareSemver(version, c[2:])
		return ok && cmp >= 0
	case strings.HasPrefix(c, "<="):
		cmp, ok := CompareSemver(version, c[2:])
		return ok && cmp <= 0
	case strings.HasPrefix(c, ">"):
		cmp, ok := CompareSemver(version, c[1:])
		return ok && cmp > 0
	case strings.HasPrefix(c, "<"):
		cmp, ok := CompareSemver(version, c[1:])
		return ok && cmp < 0
	case strings.HasPrefix(c, "="):
		cmp, ok := CompareSemver(version, strings.TrimPrefix(c, "=="))
		if !ok {
			cmp, ok = CompareSemver(version, c[1:])
		}
		return ok && cmp == 0
	default:
		cmp, ok := CompareSemver(version, c)
		return ok && cmp == 0
	}
}

func cmpInt(a, b int) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}
