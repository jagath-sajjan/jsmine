// Package sourcemap parses JavaScript source maps and recovers original source
// files safely. It sanitizes every source path, rejects absolute paths, parent
// directory traversals, and symlinks, and never writes outside the configured
// output directory.
package sourcemap
