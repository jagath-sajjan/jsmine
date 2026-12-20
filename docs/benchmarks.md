# Benchmarks

This page documents a reproducible benchmark method for `jsmine`. Run the
harness on your own hardware before publishing numbers—no unverified numbers
are fabricated here.

## Reproducible Harness

Run:

```sh
./scripts/bench.sh
```

The script executes Go benchmarks across the single-pass pipeline using a
synthetic 800-function (~160 KiB) bundle in
[bench_test.go](../internal/cli/bench_test.go), plus optional CLI smoke timing
against the synthetic bundles in `testdata/endpoints/`.

## Scenarios & Fixtures

| Scenario | Fixture / Input | Command | Time/op | Throughput | Alloc B/op | Allocs/op |
| --- | --- | --- | --- | --- | --- | --- |
| Single-pass AST + endpoints + 31 secret rules | Synthetic 800-function bundle (`bench_test.go`) | `go test -run=^$ -bench=BenchmarkSinglePassPipelineLargeBundle -benchmem -count=3 ./internal/cli` | *to be filled after running* | *to be filled after running* | *to be filled after running* | *to be filled after running* |
| Realistic app bundle (end-to-end) | `testdata/endpoints/realistic_bundle.js` | `./scripts/bench.sh` | *to be filled after running* | *to be filled after running* | *to be filled after running* | *to be filled after running* |
| Messy minified bundle (end-to-end) | `testdata/endpoints/minified_messy.js` | `./scripts/bench.sh` | *to be filled after running* | *to be filled after running* | *to be filled after running* | *to be filled after running* |

## Environment Template

Record your test machine details alongside any numbers you publish:

- OS / Arch: *(to be filled)*
- CPU / RAM: *(to be filled)*
- Go version: *(to be filled)*
- `jsmine` commit/tag: *(to be filled)*
