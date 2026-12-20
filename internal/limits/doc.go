// Package limits centralizes safety ceilings and resource budgets for treating
// untrusted JavaScript and HTTP responses as hostile, including max body size,
// decompression ratio, AST recursion depth, and per-file analysis timeouts.
package limits
