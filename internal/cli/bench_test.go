package cli

import (
	"context"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/jagath-sajjan/jsmine/internal/collect"
	"github.com/jagath-sajjan/jsmine/internal/limits"
	"github.com/jagath-sajjan/jsmine/internal/rules"
)

func buildLargeSyntheticBundle(funcs int) []byte {
	var b strings.Builder
	b.WriteString("const API_BASE = \"https://api.example.com/v1\";\n")
	for i := 0; i < funcs; i++ {
		fmt.Fprintf(&b, `async function fn_%d(id) {
  const res = await fetch(API_BASE + "/items/%d/" + id, { method: "POST", headers: { "X-Req": "1" }, body: JSON.stringify({ name: "x", count: %d }) });
  return res.status;
}
`, i, i, i)
	}
	return []byte(b.String())
}

func BenchmarkSinglePassPipelineLargeBundle(b *testing.B) {
	bundle := buildLargeSyntheticBundle(800) // ~145 KiB synthetic bundle
	ruleList, err := rules.LoadEmbedded()
	if err != nil {
		b.Fatal(err)
	}
	assets := []collect.Asset{
		{URL: "https://example.com/large.bundle.js", Content: bundle},
	}
	logger := NewLogger(io.Discard, true, false)
	lim := limits.Default()

	b.SetBytes(int64(len(bundle)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		findings, st := analyzeAssetsConcurrently(context.Background(), assets, ruleList, 4, lim, logger)
		if st.Endpoints == 0 || len(findings) == 0 {
			b.Fatalf("expected endpoints from large bundle, got stats=%+v", st)
		}
	}
}
