package params

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

var (
	reBraceReplace   = regexp.MustCompile(`\{[^}]+\}`)
	validOpenAPIVerb = map[string]bool{
		"get": true, "post": true, "put": true, "patch": true,
		"delete": true, "head": true, "options": true,
	}
)

// Export writes testing assets derived from inv in one of:
// openapi, postman, burp, ffuf, or curl.
func Export(w io.Writer, inv Inventory, format, defaultBaseURL string) error {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "openapi":
		return exportOpenAPI(w, inv, defaultBaseURL)
	case "postman":
		return exportPostman(w, inv, defaultBaseURL)
	case "burp":
		return exportBurp(w, inv, defaultBaseURL)
	case "ffuf":
		return exportFFUF(w, inv, defaultBaseURL)
	case "curl":
		return exportCurl(w, inv, defaultBaseURL)
	default:
		return fmt.Errorf("unsupported export format %q (use openapi, postman, burp, ffuf, or curl)", format)
	}
}

func resolveFullURL(ei EndpointInventory, defaultBaseURL string) string {
	raw := ei.URL
	if ei.ResolvedURL != "" {
		raw = ei.ResolvedURL
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return raw
	}
	if defaultBaseURL != "" && strings.HasPrefix(raw, "/") {
		return strings.TrimRight(defaultBaseURL, "/") + raw
	}
	return raw
}

func isHTTPMethod(method string) (string, bool) {
	m := strings.ToLower(strings.TrimSpace(method))
	if validOpenAPIVerb[m] {
		return m, true
	}
	if m == "any" || m == "" {
		return "get", true
	}
	return "", false
}

// OpenAPI 3.0.3 minimal typed model.
type openAPISpec struct {
	OpenAPI string                     `json:"openapi"`
	Info    openAPIInfo                `json:"info"`
	Servers []openAPIServer            `json:"servers"`
	Paths   map[string]openAPIPathItem `json:"paths"`
}

type openAPIInfo struct {
	Title   string `json:"title"`
	Version string `json:"version"`
}

type openAPIServer struct {
	URL string `json:"url"`
}

type openAPIPathItem map[string]openAPIOperation

type openAPIOperation struct {
	OperationID string                     `json:"operationId"`
	Parameters  []openAPIParameter         `json:"parameters,omitempty"`
	RequestBody *openAPIRequestBody        `json:"requestBody,omitempty"`
	Responses   map[string]openAPIResponse `json:"responses"`
}

type openAPIParameter struct {
	Name     string        `json:"name"`
	In       string        `json:"in"`
	Required bool          `json:"required"`
	Schema   openAPISchema `json:"schema"`
}

type openAPIRequestBody struct {
	Content map[string]openAPIMediaType `json:"content"`
}

type openAPIMediaType struct {
	Schema openAPISchema `json:"schema"`
}

type openAPISchema struct {
	Type       string                   `json:"type"`
	Properties map[string]openAPISchema `json:"properties,omitempty"`
}

type openAPIResponse struct {
	Description string `json:"description"`
}

func exportOpenAPI(w io.Writer, inv Inventory, defaultBaseURL string) error {
	serverSet := make(map[string]struct{})
	if defaultBaseURL != "" {
		if u, err := url.Parse(defaultBaseURL); err == nil && u.Scheme != "" && u.Host != "" {
			serverSet[u.Scheme+"://"+u.Host] = struct{}{}
		}
	}

	paths := make(map[string]openAPIPathItem)
	for _, ei := range inv.Endpoints {
		verb, ok := isHTTPMethod(ei.Method)
		if !ok {
			continue
		}
		full := resolveFullURL(ei, defaultBaseURL)
		pathKey := ei.URL
		if u, err := url.Parse(full); err == nil && u.Path != "" {
			if u.Scheme != "" && u.Host != "" {
				serverSet[u.Scheme+"://"+u.Host] = struct{}{}
			}
			pathKey = u.Path
		}
		if !strings.HasPrefix(pathKey, "/") {
			pathKey = "/" + pathKey
		}

		// Ensure repeated {param} tokens become unique OpenAPI path param names.
		idx := 0
		pathKey = reBraceReplace.ReplaceAllStringFunc(pathKey, func(tok string) string {
			name := strings.Trim(tok, "{}")
			if name == "param" {
				idx++
				if idx > 1 {
					return fmt.Sprintf("{param%d}", idx)
				}
			}
			return tok
		})

		opParams := make([]openAPIParameter, 0)
		bodyProps := make(map[string]openAPISchema)
		for _, p := range ei.Params {
			switch p.In {
			case InPath:
				opParams = append(opParams, openAPIParameter{
					Name:     p.Name,
					In:       InPath,
					Required: true,
					Schema:   openAPISchema{Type: p.InferredType},
				})
			case InQuery, InHeader:
				opParams = append(opParams, openAPIParameter{
					Name:     p.Name,
					In:       p.In,
					Required: false,
					Schema:   openAPISchema{Type: p.InferredType},
				})
			case InBody:
				bodyProps[p.Name] = openAPISchema{Type: p.InferredType}
			}
		}

		op := openAPIOperation{
			OperationID: makeOpID(verb, pathKey),
			Parameters:  opParams,
			Responses: map[string]openAPIResponse{
				"200": {Description: "OK (reconstructed from static JS analysis)"},
			},
		}
		if len(bodyProps) > 0 {
			op.RequestBody = &openAPIRequestBody{
				Content: map[string]openAPIMediaType{
					"application/json": {
						Schema: openAPISchema{
							Type:       "object",
							Properties: bodyProps,
						},
					},
				},
			}
		}

		item, exists := paths[pathKey]
		if !exists {
			item = make(openAPIPathItem)
			paths[pathKey] = item
		}
		item[verb] = op
	}

	var servers []openAPIServer
	serverList := make([]string, 0, len(serverSet))
	for s := range serverSet {
		serverList = append(serverList, s)
	}
	slices.Sort(serverList)
	for _, s := range serverList {
		servers = append(servers, openAPIServer{URL: s})
	}
	if len(servers) == 0 {
		servers = []openAPIServer{{URL: "https://target.example"}}
	}

	spec := openAPISpec{
		OpenAPI: "3.0.3",
		Info: openAPIInfo{
			Title:   "jsmine reconstructed API",
			Version: "0.2.0",
		},
		Servers: servers,
		Paths:   paths,
	}
	return writePrettyJSON(w, spec)
}

func makeOpID(verb, pathKey string) string {
	var b strings.Builder
	b.WriteString(verb)
	for _, ch := range pathKey {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') {
			b.WriteRune(ch)
		} else {
			b.WriteByte('_')
		}
	}
	return strings.Trim(b.String(), "_")
}

// Postman Collection v2.1.0 minimal structures.
type postmanCollection struct {
	Info postmanInfo   `json:"info"`
	Item []postmanItem `json:"item"`
}

type postmanInfo struct {
	Name   string `json:"name"`
	Schema string `json:"schema"`
}

type postmanItem struct {
	Name    string         `json:"name"`
	Request postmanRequest `json:"request"`
}

type postmanRequest struct {
	Method string          `json:"method"`
	Header []postmanHeader `json:"header,omitempty"`
	URL    postmanURL      `json:"url"`
	Body   *postmanBody    `json:"body,omitempty"`
}

type postmanHeader struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type postmanURL struct {
	Raw      string         `json:"raw"`
	Protocol string         `json:"protocol,omitempty"`
	Host     []string       `json:"host,omitempty"`
	Path     []string       `json:"path,omitempty"`
	Query    []postmanQuery `json:"query,omitempty"`
}

type postmanQuery struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type postmanBody struct {
	Mode string `json:"mode"`
	Raw  string `json:"raw"`
}

func exportPostman(w io.Writer, inv Inventory, defaultBaseURL string) error {
	items := make([]postmanItem, 0, len(inv.Endpoints))
	for _, ei := range inv.Endpoints {
		verb, ok := isHTTPMethod(ei.Method)
		if !ok {
			continue
		}
		method := strings.ToUpper(verb)
		full := resolveFullURL(ei, defaultBaseURL)
		pu := postmanURL{Raw: full}
		if u, err := url.Parse(full); err == nil {
			pu.Protocol = u.Scheme
			if u.Hostname() != "" {
				pu.Host = strings.Split(u.Hostname(), ".")
			}
			for _, seg := range strings.Split(strings.Trim(u.Path, "/"), "/") {
				if seg != "" {
					pu.Path = append(pu.Path, seg)
				}
			}
		}

		var headers []postmanHeader
		bodyMap := make(map[string]any)
		for _, p := range ei.Params {
			switch p.In {
			case InHeader:
				headers = append(headers, postmanHeader{Key: p.Name, Value: "REDACTED"})
			case InQuery:
				pu.Query = append(pu.Query, postmanQuery{Key: p.Name, Value: sampleValue(p.InferredType)})
			case InBody:
				bodyMap[p.Name] = sampleRawValue(p.InferredType)
			}
		}
		var body *postmanBody
		if len(bodyMap) > 0 {
			raw, _ := json.Marshal(bodyMap)
			body = &postmanBody{Mode: "raw", Raw: string(raw)}
		}
		items = append(items, postmanItem{
			Name: method + " " + ei.URL,
			Request: postmanRequest{
				Method: method,
				Header: headers,
				URL:    pu,
				Body:   body,
			},
		})
	}

	col := postmanCollection{
		Info: postmanInfo{
			Name:   "jsmine export",
			Schema: "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
		},
		Item: items,
	}
	return writePrettyJSON(w, col)
}

func exportBurp(w io.Writer, inv Inventory, defaultBaseURL string) error {
	seen := make(map[string]struct{})
	var lines []string
	for _, ei := range inv.Endpoints {
		if _, ok := isHTTPMethod(ei.Method); !ok {
			continue
		}
		full := resolveFullURL(ei, defaultBaseURL)
		if !strings.HasPrefix(strings.ToLower(full), "http://") && !strings.HasPrefix(strings.ToLower(full), "https://") {
			continue
		}
		if _, dup := seen[full]; dup {
			continue
		}
		seen[full] = struct{}{}
		lines = append(lines, full)
	}
	slices.Sort(lines)
	for _, l := range lines {
		if _, err := fmt.Fprintln(w, l); err != nil {
			return err
		}
	}
	return nil
}

func exportFFUF(w io.Writer, inv Inventory, defaultBaseURL string) error {
	seen := make(map[string]struct{})
	var lines []string
	for _, ei := range inv.Endpoints {
		if _, ok := isHTTPMethod(ei.Method); !ok {
			continue
		}
		full := resolveFullURL(ei, defaultBaseURL)
		fuzzed := reBraceReplace.ReplaceAllString(full, "FUZZ")
		var qParts []string
		for _, p := range ei.Params {
			if p.In == InQuery {
				qParts = append(qParts, url.QueryEscape(p.Name)+"=FUZZ")
			}
		}
		if len(qParts) > 0 {
			sep := "?"
			if strings.Contains(fuzzed, "?") {
				sep = "&"
			}
			fuzzed += sep + strings.Join(qParts, "&")
		}
		if _, dup := seen[fuzzed]; dup {
			continue
		}
		seen[fuzzed] = struct{}{}
		lines = append(lines, fuzzed)
	}
	slices.Sort(lines)
	for _, l := range lines {
		if _, err := fmt.Fprintln(w, l); err != nil {
			return err
		}
	}
	return nil
}

func exportCurl(w io.Writer, inv Inventory, defaultBaseURL string) error {
	for _, ei := range inv.Endpoints {
		verb, ok := isHTTPMethod(ei.Method)
		if !ok {
			continue
		}
		method := strings.ToUpper(verb)
		full := resolveFullURL(ei, defaultBaseURL)
		var qParts []string
		bodyMap := make(map[string]any)
		var hdrArgs []string
		for _, p := range ei.Params {
			switch p.In {
			case InQuery:
				qParts = append(qParts, url.QueryEscape(p.Name)+"=FUZZ")
			case InBody:
				bodyMap[p.Name] = sampleRawValue(p.InferredType)
			case InHeader:
				hdrArgs = append(hdrArgs, fmt.Sprintf("-H %s", shellQuote(p.Name+": REDACTED")))
			}
		}
		if len(qParts) > 0 {
			sep := "?"
			if strings.Contains(full, "?") {
				sep = "&"
			}
			full += sep + strings.Join(qParts, "&")
		}
		parts := []string{"curl -sS", "-X " + method, shellQuote(full)}
		parts = append(parts, hdrArgs...)
		if len(bodyMap) > 0 {
			raw, _ := json.Marshal(bodyMap)
			parts = append(parts, "-H 'Content-Type: application/json'", "-d "+shellQuote(string(raw)))
		}
		if _, err := fmt.Fprintln(w, strings.Join(parts, " ")); err != nil {
			return err
		}
	}
	return nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sampleValue(typ string) string {
	switch typ {
	case "integer":
		return "1"
	case "boolean":
		return "true"
	default:
		return "FUZZ"
	}
}

func sampleRawValue(typ string) any {
	switch typ {
	case "integer":
		return 1
	case "boolean":
		return true
	default:
		return "FUZZ"
	}
}

func writePrettyJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
