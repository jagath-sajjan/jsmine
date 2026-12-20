// Package jsast parses JavaScript files into ASTs using pure-Go static parsing
// with depth and per-file time budgets. It never executes JavaScript and falls
// back to a tolerant token-based extractor with a warning when parsing fails.
package jsast
