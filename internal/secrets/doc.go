// Package secrets detects potential credentials, API keys, and tokens inside
// JavaScript assets using RE2-safe patterns, entropy heuristics, and context
// scoring. It performs static detection only, never validates secrets live, and
// redacts matched values by default.
package secrets
