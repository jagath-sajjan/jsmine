package sourcemap

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
)

const maxSectionDepth = 8

// SourceEntry represents a single source path extracted from a source map,
// with optional inline content when `sourcesContent` is provided.
type SourceEntry struct {
	RawPath    string
	Content    string
	HasContent bool
}

// Map represents a parsed source map v3 document (including flattened indexed
// sections).
type Map struct {
	Version int
	Entries []SourceEntry
}

type rawSourceMap struct {
	Version        int          `json:"version"`
	SourceRoot     string       `json:"sourceRoot"`
	Sources        []string     `json:"sources"`
	SourcesContent []*string    `json:"sourcesContent"`
	Sections       []rawSection `json:"sections"`
}

type rawSection struct {
	Map *rawSourceMap `json:"map"`
}

// Parse parses a source map v3 JSON payload (including indexed/sectioned maps
// and optional XSSI `)]}'` prefixes), capping total size and entry count.
func Parse(data []byte, maxBytes int64, maxFiles int) (*Map, error) {
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("source map size %d exceeds limit %d bytes", len(data), maxBytes)
	}
	trimmed := stripXSSIPrefix(bytes.TrimSpace(data))
	if len(trimmed) == 0 {
		return nil, errors.New("empty source map")
	}

	var raw rawSourceMap
	if err := json.Unmarshal(trimmed, &raw); err != nil {
		return nil, fmt.Errorf("decode source map JSON: %w", err)
	}
	if raw.Version != 3 {
		return nil, fmt.Errorf("unsupported source map version %d (expected 3)", raw.Version)
	}

	out := &Map{Version: raw.Version}
	if err := collectEntries(&raw, out, maxFiles, 0); err != nil {
		return nil, err
	}
	return out, nil
}

func collectEntries(raw *rawSourceMap, out *Map, maxFiles, depth int) error {
	if raw == nil {
		return nil
	}
	if depth > maxSectionDepth {
		return fmt.Errorf("indexed source map nesting exceeds limit %d", maxSectionDepth)
	}
	for i, src := range raw.Sources {
		if maxFiles > 0 && len(out.Entries) >= maxFiles {
			return nil
		}
		joined := joinSourceRoot(raw.SourceRoot, src)
		var content string
		hasContent := false
		if i < len(raw.SourcesContent) && raw.SourcesContent[i] != nil {
			content = *raw.SourcesContent[i]
			hasContent = true
		}
		out.Entries = append(out.Entries, SourceEntry{
			RawPath:    joined,
			Content:    content,
			HasContent: hasContent,
		})
	}
	for _, sec := range raw.Sections {
		if maxFiles > 0 && len(out.Entries) >= maxFiles {
			return nil
		}
		if sec.Map != nil {
			if err := collectEntries(sec.Map, out, maxFiles, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func joinSourceRoot(root, src string) string {
	r := strings.TrimSpace(root)
	if r == "" {
		return src
	}
	s := strings.TrimSpace(src)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") || strings.HasPrefix(s, "/") || reDriveLetter.MatchString(s) {
		return s
	}
	if strings.HasSuffix(r, "/") {
		return r + s
	}
	return path.Join(r, s)
}

func stripXSSIPrefix(b []byte) []byte {
	if bytes.HasPrefix(b, []byte(")]}'")) {
		if idx := bytes.IndexByte(b, '\n'); idx != -1 {
			return bytes.TrimSpace(b[idx+1:])
		}
		return bytes.TrimSpace(b[4:])
	}
	return b
}

// DecodeDataURI decodes an inline `data:` source map URI (base64 or
// percent-encoded) while enforcing maxBytes.
func DecodeDataURI(uri string, maxBytes int64) ([]byte, error) {
	if !strings.HasPrefix(strings.ToLower(uri), "data:") {
		return nil, errors.New("not a data URI")
	}
	rest := uri[5:]
	meta, payload, ok := strings.Cut(rest, ",")
	if !ok {
		return nil, errors.New("malformed data URI: missing comma")
	}
	isBase64 := strings.HasSuffix(strings.ToLower(strings.TrimSpace(meta)), ";base64")
	if isBase64 {
		// Reject clearly oversized base64 before allocating.
		if maxBytes > 0 && int64(len(payload))*3/4 > maxBytes+4 {
			return nil, fmt.Errorf("inline source map data URI exceeds limit %d bytes", maxBytes)
		}
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(payload))
		if err != nil {
			// Fall back to raw std encoding for unpadded data URIs.
			decoded, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(payload))
			if err != nil {
				return nil, fmt.Errorf("decode base64 source map: %w", err)
			}
		}
		if maxBytes > 0 && int64(len(decoded)) > maxBytes {
			return nil, fmt.Errorf("inline source map exceeds limit %d bytes", maxBytes)
		}
		return decoded, nil
	}

	unescaped, err := url.PathUnescape(payload)
	if err != nil {
		return nil, fmt.Errorf("unescape data URI source map: %w", err)
	}
	if maxBytes > 0 && int64(len(unescaped)) > maxBytes {
		return nil, fmt.Errorf("inline source map exceeds limit %d bytes", maxBytes)
	}
	return []byte(unescaped), nil
}
