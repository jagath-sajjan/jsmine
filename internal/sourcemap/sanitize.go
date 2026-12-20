package sourcemap

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	maxPathDepth     = 24
	maxSegmentLength = 100
	maxTotalRelBytes = 220
)

var (
	reBundlerScheme = regexp.MustCompile(`^(?i)(webpack|webpack-internal|vite|ng|turbopack|parcel|source|file|https?)://`)
	reDriveLetter   = regexp.MustCompile(`^[a-zA-Z]:`)
)

// SanitizeSourcePath turns a source map `sources` entry into a safe, clean,
// relative slash-separated path suitable for writing under a recovery root.
//
// It rejects null bytes, control characters, bare absolute paths (without a
// bundler/file scheme), paths that escape via "..", and excessively deep paths.
// Bundler schemes (webpack://, file://, etc.), Windows drive letters, and
// scheme-relative leading slashes are stripped. Very long segment names are
// deterministically truncated with a hash suffix.
func SanitizeSourcePath(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("empty source path")
	}
	if strings.ContainsRune(raw, '\x00') {
		return "", errors.New("source path contains null byte")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("source path contains control character")
		}
	}

	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("empty source path")
	}

	// Normalize backslashes before scheme/traversal checks so Windows-style
	// payloads are caught on every OS.
	s = strings.ReplaceAll(s, `\`, "/")

	hadBundlerScheme := false
	if loc := reBundlerScheme.FindStringIndex(s); loc != nil {
		hadBundlerScheme = true
		s = s[loc[1]:]
		// Strip URL host for http(s)://host/path forms? For webpack://pkg/src,
		// keeping pkg/src preserves project structure without escaping.
	}

	// Reject bare absolute paths (e.g. /etc/passwd) and UNC paths (//server/share).
	if !hadBundlerScheme && strings.HasPrefix(s, "/") {
		return "", errors.New("absolute source path rejected")
	}

	// Drop query string and fragment (e.g. webpack ?hash suffixes).
	if idx := strings.IndexAny(s, "?#"); idx != -1 {
		s = s[:idx]
	}

	// Strip Windows drive letters (e.g. C:/ or c:).
	s = reDriveLetter.ReplaceAllString(s, "")

	// Strip leading slashes produced by bundler schemes (webpack:///./src/a.js).
	s = strings.TrimLeft(s, "/")
	if s == "" {
		return "", errors.New("source path empty after sanitization")
	}

	// Clean path WITHOUT prepending "/" so leading ".." traversal is preserved
	// and rejected rather than silently flattened.
	cleaned := path.Clean(s)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", errors.New("source path escapes output directory")
	}

	rawParts := strings.Split(cleaned, "/")
	if len(rawParts) > maxPathDepth {
		return "", fmt.Errorf("source path depth %d exceeds limit %d", len(rawParts), maxPathDepth)
	}

	safeParts := make([]string, 0, len(rawParts))
	for _, part := range rawParts {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return "", errors.New("source path contains traversal segment")
		}
		safeParts = append(safeParts, sanitizeSegment(part))
	}
	if len(safeParts) == 0 {
		return "", errors.New("source path has no valid segments")
	}

	rel := strings.Join(safeParts, "/")
	if len(rel) > maxTotalRelBytes {
		rel = shortenRelPath(rel)
	}
	return rel, nil
}

func sanitizeSegment(seg string) string {
	var b strings.Builder
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == '@' || c == '+' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	out := b.String()
	// Prevent dot-only segments.
	if out == "" || out == "." || out == ".." {
		return "file_" + shortHash(seg)
	}
	if len(out) > maxSegmentLength {
		ext := path.Ext(out)
		if len(ext) > 16 {
			ext = ""
		}
		h := shortHash(seg)
		keep := maxSegmentLength - len(ext) - len(h) - 1
		if keep < 8 {
			keep = 8
		}
		out = out[:keep] + "_" + h + ext
	}
	return out
}

func shortenRelPath(rel string) string {
	ext := path.Ext(rel)
	if len(ext) > 16 {
		ext = ""
	}
	h := shortHash(rel)
	base := path.Base(rel)
	stem := strings.TrimSuffix(base, ext)
	if len(stem) > 40 {
		stem = stem[:40]
	}
	return "_long/" + stem + "_" + h + ext
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:8]
}

// diskWriter writes recovered source files safely inside rootDir with symlink
// rejection, collision hash suffixes, and cumulative file/byte limits.
type diskWriter struct {
	rootAbs      string
	maxFiles     int
	maxBytes     int64
	filesWritten int
	bytesWritten int64
	usedPaths    map[string]string // lower(rel) -> sha256 hex
}

func newDiskWriter(rootDir string, maxFiles int, maxBytes int64) (*diskWriter, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, fmt.Errorf("resolve maps-dir: %w", err)
	}
	if err := ensureDirNoSymlink(absRoot); err != nil {
		return nil, fmt.Errorf("prepare maps-dir %q: %w", rootDir, err)
	}
	return &diskWriter{
		rootAbs:   absRoot,
		maxFiles:  maxFiles,
		maxBytes:  maxBytes,
		usedPaths: make(map[string]string),
	}, nil
}

func (w *diskWriter) write(relPath string, content []byte) (string, error) {
	if w.filesWritten >= w.maxFiles {
		return "", fmt.Errorf("max recovered file limit (%d) reached", w.maxFiles)
	}
	if w.bytesWritten+int64(len(content)) > w.maxBytes {
		return "", fmt.Errorf("max recovered byte limit (%d) reached", w.maxBytes)
	}

	contentSum := sha256.Sum256(content)
	contentHash := hex.EncodeToString(contentSum[:])

	finalRel := relPath
	key := strings.ToLower(finalRel)
	if prevHash, exists := w.usedPaths[key]; exists {
		if prevHash == contentHash {
			return filepath.Join(w.rootAbs, filepath.FromSlash(finalRel)), nil
		}
		finalRel = addHashSuffix(finalRel, contentHash[:8])
		key = strings.ToLower(finalRel)
	}

	target := filepath.Join(w.rootAbs, filepath.FromSlash(finalRel))
	relCheck, err := filepath.Rel(w.rootAbs, target)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) || filepath.IsAbs(relCheck) {
		return "", errors.New("resolved output path escapes maps-dir")
	}

	// Ensure every parent directory inside rootAbs exists and is not a symlink.
	parentDir := filepath.Dir(target)
	if err := ensureSubdirNoSymlink(w.rootAbs, parentDir); err != nil {
		return "", err
	}

	if fi, err := os.Lstat(target); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("refusing to overwrite symlink")
		}
		if fi.IsDir() {
			finalRel = addHashSuffix(finalRel, contentHash[:8])
			target = filepath.Join(w.rootAbs, filepath.FromSlash(finalRel))
			key = strings.ToLower(finalRel)
		}
	}

	f, err := openWriteNoFollow(target)
	if err != nil {
		return "", fmt.Errorf("open output file %q: %w", finalRel, err)
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("write output file %q: %w", finalRel, err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close output file %q: %w", finalRel, err)
	}

	w.usedPaths[key] = contentHash
	w.filesWritten++
	w.bytesWritten += int64(len(content))
	return target, nil
}

func addHashSuffix(relPath, suffix string) string {
	dir := path.Dir(relPath)
	base := path.Base(relPath)
	ext := path.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	newBase := stem + "." + suffix + ext
	if dir == "." {
		return newBase
	}
	return path.Join(dir, newBase)
}

func ensureDirNoSymlink(absDir string) error {
	if fi, err := os.Lstat(absDir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return errors.New("directory must not be a symlink")
		}
		if !fi.IsDir() {
			return errors.New("path exists and is not a directory")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(absDir, 0o750); err != nil {
		return err
	}
	fi, err := os.Lstat(absDir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return errors.New("created path is not a regular directory")
	}
	return nil
}

func ensureSubdirNoSymlink(rootAbs, targetDir string) error {
	rel, err := filepath.Rel(rootAbs, targetDir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return errors.New("parent directory escapes maps-dir")
	}
	if rel == "." {
		return ensureDirNoSymlink(rootAbs)
	}
	cur := rootAbs
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		if fi, err := os.Lstat(cur); err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing to traverse symlink directory %q", part)
			}
			if !fi.IsDir() {
				return fmt.Errorf("path component %q exists and is not a directory", part)
			}
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Mkdir(cur, 0o750); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		fi, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("created directory %q is not a regular directory", part)
		}
	}
	return nil
}
