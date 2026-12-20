#!/usr/bin/env bash
set -euo pipefail

echo "=== Environment ==="
uname -a
go version
git rev-parse --short HEAD 2>/dev/null || echo "no-git"

echo ""
echo "=== Go Pipeline Benchmark (single-pass AST + endpoints + secrets) ==="
go test -run='^$' -bench=BenchmarkSinglePassPipelineLargeBundle -benchmem -count=3 ./internal/cli

echo ""
echo "=== Fixture Smoke Check ==="
ls -lh testdata/endpoints/*.js testdata/chunks/*.js
