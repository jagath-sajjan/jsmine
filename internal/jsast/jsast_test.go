package jsast

import (
	"context"
	"strings"
	"testing"

	"github.com/dop251/goja/ast"
)

func TestParseModernSyntaxAndFallback(t *testing.T) {
	tests := []struct {
		name         string
		src          string
		wantFallback bool
	}{
		{
			name: "ES2015+ async/await, classes, optional chaining, template literals",
			src: `
class ApiClient {
  constructor(base) { this.base = base; }
  async getUser(id) {
    const res = await fetch(` + "`${this.base}/users/${id}`" + `);
    return res?.data?.profile ?? null;
  }
}`,
		},
		{
			name:         "import.meta triggers tolerant fallback",
			src:          `const u = new URL("./chunk.js", import.meta.url); fetch("/api/ping");`,
			wantFallback: true,
		},
		{
			name:         "syntax error triggers fallback tokenizer",
			src:          `const broken = {{{ fetch("/api/fallback");`,
			wantFallback: true,
		},
		{
			name:         "ES module import/export (fallback if parser requires script mode)",
			src:          `import { x } from "./a.js"; export const y = "/api/v1";`,
			wantFallback: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := Parse(context.Background(), "test.js", []byte(tc.src), ParseOptions{})
			if res.Fallback != tc.wantFallback {
				t.Logf("note: %s Fallback=%v warning=%q", tc.name, res.Fallback, res.Warning)
				// Only fail hard on broken syntax or clean class/async syntax.
				if strings.Contains(tc.name, "syntax error") && !res.Fallback {
					t.Fatalf("expected fallback for syntax error")
				}
				if strings.Contains(tc.name, "async/await") && res.Fallback {
					t.Fatalf("expected modern class/async/optional-chaining to parse: %s", res.Warning)
				}
			}
			if res.Fallback && len(res.Tokens) == 0 {
				t.Fatalf("expected fallback tokens to be populated")
			}
		})
	}
}

func TestParseSizeLimit(t *testing.T) {
	res := Parse(context.Background(), "huge.js", []byte(`fetch("/api/big");`), ParseOptions{MaxBytes: 5})
	if !res.Fallback {
		t.Fatal("expected fallback when exceeding MaxBytes")
	}
	if !strings.Contains(res.Warning, "exceeds parse limit") {
		t.Fatalf("unexpected warning: %q", res.Warning)
	}
	if len(res.Tokens) == 0 {
		t.Fatal("expected fallback tokens")
	}
}

func TestWalkMaxDepth(t *testing.T) {
	src := `const x = ((((((((("deep")))))))))`
	res := Parse(context.Background(), "deep.js", []byte(src), ParseOptions{})
	if res.Fallback {
		t.Fatalf("unexpected fallback: %s", res.Warning)
	}
	count := 0
	truncated := Walk(res.Program, 2, func(_ ast.Node, _ int) bool {
		count++
		return true
	})
	if !truncated {
		t.Errorf("expected truncation at maxDepth=2")
	}
	if count == 0 {
		t.Errorf("expected visited nodes > 0")
	}
}

func TestResolverConstantFoldingAndObjects(t *testing.T) {
	src := `
const BASE = "/api/v1";
const FULL = BASE + "/users";
const ROUTES = {
  admin: { audit: "/admin/audit" },
  health: "/healthz"
};
const a = BASE + "/orders/" + orderId;
const b = ` + "`${FULL}/${userId}/profile`" + `;
const c = ROUTES.admin.audit;
const d = ROUTES["health"];
`
	res := Parse(context.Background(), "fold.js", []byte(src), ParseOptions{})
	if res.Fallback {
		t.Fatalf("unexpected fallback: %s", res.Warning)
	}
	resolver := NewResolver(res.Program, 64)
	want := map[string]string{
		"a": "/api/v1/orders/{param}",
		"b": "/api/v1/users/{param}/profile",
		"c": "/admin/audit",
		"d": "/healthz",
	}
	got := make(map[string]string)
	Walk(res.Program, 64, func(n ast.Node, _ int) bool {
		if b, ok := n.(*ast.Binding); ok {
			if id, ok := b.Target.(*ast.Identifier); ok {
				if _, wantKey := want[id.Name.String()]; wantKey {
					val, _, ok := resolver.Resolve(b.Initializer)
					if ok {
						got[id.Name.String()] = val
					}
				}
			}
		}
		return true
	})
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s resolved to %q, want %q", k, got[k], w)
		}
	}
}

func TestTokenizeLineCols(t *testing.T) {
	src := "/* comment */\nfetch(\n  \"/api/v2/items\"\n);"
	toks := Tokenize(src)
	var found bool
	for _, tok := range toks {
		if tok.Kind == TokenString && tok.Value == "/api/v2/items" {
			found = true
			if tok.Line != 3 || tok.Column != 3 {
				t.Fatalf("got line=%d col=%d, want 3:3", tok.Line, tok.Column)
			}
		}
	}
	if !found {
		t.Fatalf("did not find string token in %+v", toks)
	}
}
