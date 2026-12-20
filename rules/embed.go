// Package rulesfs embeds the built-in community YAML rule definitions.
package rulesfs

import "embed"

// DefaultFS contains all built-in YAML rule files shipped in rules/.
//
//go:embed *.yaml
var DefaultFS embed.FS
