package sourcemap

import (
	"regexp"
	"strings"

	"github.com/jagath-sajjan/jsmine/internal/output"
)

var (
	reNodeModules = regexp.MustCompile(`(?i)node_modules/((?:\.pnpm/([^/]+)/node_modules/)?(@[^/]+/[^/]+|[^/@]+)(?:@([^/]+))?)`)
	reInternalSeg = regexp.MustCompile(`(?i)(?:^|/)(src/)?(admin|internal|private|secret|secrets|backoffice|staging|debug|ops|infra)(?:/|$)`)
	reDevUserPath = regexp.MustCompile(`(?i)(/(?:Users|home)/([^/\\]+)|[a-zA-Z]:[/\\]Users[/\\]([^/\\]+))`)
	rePkgVersion  = regexp.MustCompile(`^(@?[^@]+)@(\d+\.\d+[\w.+-]*)$`)
)

// Intel summarizes interesting metadata extracted from source map paths.
type Intel struct {
	Packages      []PackageRef
	InternalPaths []string
	DevPaths      []DevPath
}

// PackageRef identifies a node_modules dependency and optional inferred version.
type PackageRef struct {
	Name    string
	Version string
}

// DevPath captures a developer username discovered in a source path.
type DevPath struct {
	RawPath  string
	Username string
}

// ExtractIntel scans raw source map paths for node_modules dependencies,
// internal-looking paths, and developer usernames.
func ExtractIntel(rawPaths []string) Intel {
	var intel Intel
	seenPkg := make(map[string]struct{})
	seenInternal := make(map[string]struct{})
	seenDev := make(map[string]struct{})

	for _, raw := range rawPaths {
		norm := strings.ReplaceAll(raw, `\`, "/")

		if m := reNodeModules.FindStringSubmatch(norm); m != nil {
			name, version := parsePackageMatch(m[2], m[3], m[4])
			if name != "" && !strings.HasPrefix(name, ".") {
				key := name + "@" + version
				if _, ok := seenPkg[key]; !ok {
					seenPkg[key] = struct{}{}
					intel.Packages = append(intel.Packages, PackageRef{Name: name, Version: version})
				}
			}
		}

		if reInternalSeg.MatchString(norm) && !strings.Contains(strings.ToLower(norm), "node_modules/") {
			if _, ok := seenInternal[raw]; !ok {
				seenInternal[raw] = struct{}{}
				intel.InternalPaths = append(intel.InternalPaths, raw)
			}
		}

		if m := reDevUserPath.FindStringSubmatch(norm); m != nil {
			user := m[2]
			if user == "" {
				user = m[3]
			}
			// Ignore generic system directories.
			lowerUser := strings.ToLower(user)
			if user != "" && lowerUser != "runner" && lowerUser != "public" && lowerUser != "default" && lowerUser != "shared" {
				key := lowerUser
				if _, ok := seenDev[key]; !ok {
					seenDev[key] = struct{}{}
					intel.DevPaths = append(intel.DevPaths, DevPath{RawPath: raw, Username: user})
				}
			}
		}
	}
	return intel
}

func parsePackageMatch(pnpmDir, pkgName, inlineVer string) (string, string) {
	if pnpmDir != "" {
		// pnpm dirs look like "react@18.2.0" or "@scope+pkg@1.2.3_peer@..."
		candidate := pnpmDir
		if idx := strings.IndexByte(candidate, '_'); idx != -1 {
			candidate = candidate[:idx]
		}
		if m := rePkgVersion.FindStringSubmatch(candidate); m != nil {
			return strings.ReplaceAll(m[1], "+", "/"), m[2]
		}
	}
	return pkgName, inlineVer
}

// RedactDevPath replaces the discovered developer username with its redacted
// form when noRedact is false.
func RedactDevPath(rawPath, username string, noRedact bool) string {
	if noRedact || username == "" {
		return rawPath
	}
	return strings.ReplaceAll(rawPath, username, output.Redact(username))
}
