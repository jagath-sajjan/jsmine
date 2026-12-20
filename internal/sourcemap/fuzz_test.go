package sourcemap

import (
	"strings"
	"testing"
)

func FuzzParseAndSanitize(f *testing.F) {
	seeds := []string{
		`{"version":3,"sources":["webpack:///./src/app.js"],"sourcesContent":["console.log(1)"]}`,
		`{"version":3,"sources":["../../etc/passwd","/etc/shadow","src/a\u0000b.js"],"sourcesContent":["x","y","z"]}`,
		")]}'\n{\"version\":3,\"sections\":[{\"map\":{\"version\":3,\"sources\":[\"src/a.js\"]}}]}",
		`{"version":3,"sourceRoot":"../../","sources":["secret.js"]}`,
		`{"version":2}`,
		`not json at all`,
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data string) {
		m, err := Parse([]byte(data), 1<<20, 100)
		if err != nil {
			return
		}
		for _, e := range m.Entries {
			rel, serr := SanitizeSourcePath(e.RawPath)
			if serr != nil {
				continue
			}
			if strings.HasPrefix(rel, "/") || strings.ContainsRune(rel, '\x00') {
				t.Fatalf("unsafe sanitized path %q from %q", rel, e.RawPath)
			}
			for _, seg := range strings.Split(rel, "/") {
				if seg == ".." || seg == "." || seg == "" {
					t.Fatalf("unsafe path segment %q in %q (from %q)", seg, rel, e.RawPath)
				}
			}
		}
	})
}
