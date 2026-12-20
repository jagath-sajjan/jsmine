package jsast

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dop251/goja/ast"
)

func FuzzParseAndWalk(f *testing.F) {
	seeds := []string{
		`fetch("/api/v1/users", { method: "POST" });`,
		`const x = ` + strings.Repeat("(", 100) + "1" + strings.Repeat(")", 100),
		`const broken = {{{ fetch("/api/x");`,
		`import.meta.url; new URL("./a.js", import.meta.url);`,
		"const s = `a${b}${c}`;",
		`class A { async m(x) { return x?.y?.z ?? 1; } }`,
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, src string) {
		res := Parse(context.Background(), "fuzz.js", []byte(src), ParseOptions{
			Timeout:  50 * time.Millisecond,
			MaxBytes: 64 * 1024,
		})
		if !res.Fallback && res.Program != nil {
			Walk(res.Program, 64, func(_ ast.Node, _ int) bool { return true })
			r := NewResolver(res.Program, 64)
			_ = r.AllStrings()
		}
	})
}
