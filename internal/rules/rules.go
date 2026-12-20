package rules

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/jagath-sajjan/jsmine/internal/output"
	rulesfs "github.com/jagath-sajjan/jsmine/rules"
)

// Valid rule types.
const (
	TypeSecret   = "secret"
	TypeEndpoint = "endpoint"
	TypeSink     = "sink"
	TypeFlag     = "flag"
)

var reRuleID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,80}$`)

// Pattern defines a single RE2 regular expression and optional prefilter.
type Pattern struct {
	Regex    string   `yaml:"regex" json:"regex"`
	Group    int      `yaml:"group,omitempty" json:"group,omitempty"`
	Keywords []string `yaml:"keywords,omitempty" json:"keywords,omitempty"`

	compiled   *regexp.Regexp
	lowerWords []string
}

// Compiled returns the compiled RE2 regular expression.
func (p *Pattern) Compiled() *regexp.Regexp { return p.compiled }

// LowerKeywords returns pre-lowercased prefilter keywords.
func (p *Pattern) LowerKeywords() []string { return p.lowerWords }

// Allowlist suppresses expected matches by regex, source path regex, or substring.
type Allowlist struct {
	Regexes   []string `yaml:"regexes,omitempty" json:"regexes,omitempty"`
	Paths     []string `yaml:"paths,omitempty" json:"paths,omitempty"`
	Stopwords []string `yaml:"stopwords,omitempty" json:"stopwords,omitempty"`

	compiledRegexes []*regexp.Regexp
	compiledPaths   []*regexp.Regexp
	lowerStopwords  []string
}

// IsAllowedValue reports whether val matches any allowlist regex or stopword.
func (a *Allowlist) IsAllowedValue(val string) bool {
	if a == nil {
		return false
	}
	lower := strings.ToLower(val)
	for _, sw := range a.lowerStopwords {
		if strings.Contains(lower, sw) {
			return true
		}
	}
	for _, re := range a.compiledRegexes {
		if re.MatchString(val) {
			return true
		}
	}
	return false
}

// IsAllowedPath reports whether sourceURL/path matches any allowlist path regex.
func (a *Allowlist) IsAllowedPath(sourceURL string) bool {
	if a == nil {
		return false
	}
	for _, re := range a.compiledPaths {
		if re.MatchString(sourceURL) {
			return true
		}
	}
	return false
}

// ASTMatcher defines a declarative AST-based matcher for sink, flag, or
// endpoint community YAML rules.
type ASTMatcher struct {
	Kind     string `yaml:"kind" json:"kind"`                         // call, new, assign, member, property, compare
	Call     string `yaml:"call,omitempty" json:"call,omitempty"`     // function or member call name (e.g. "eval", "document.write")
	Member   string `yaml:"member,omitempty" json:"member,omitempty"` // member chain (e.g. "localStorage.getItem", "location.hash")
	ArgIndex *int   `yaml:"arg_index,omitempty" json:"arg_index,omitempty"`
	ArgType  string `yaml:"arg_type,omitempty" json:"arg_type,omitempty"` // string, not_function, any
	Operator string `yaml:"operator,omitempty" json:"operator,omitempty"` // e.g. "===", "==", "="
	Value    string `yaml:"value,omitempty" json:"value,omitempty"`       // optional expected string literal
}

// Rule defines a declarative YAML detection rule.
type Rule struct {
	ID          string       `yaml:"id" json:"id"`
	Name        string       `yaml:"name" json:"name"`
	Type        string       `yaml:"type" json:"type"`
	Severity    string       `yaml:"severity" json:"severity"`
	Confidence  int          `yaml:"confidence" json:"confidence"`
	Certainty   string       `yaml:"certainty,omitempty" json:"certainty,omitempty"` // "lead" or "confirmed"
	Description string       `yaml:"description" json:"description"`
	References  []string     `yaml:"references,omitempty" json:"references,omitempty"`
	Patterns    []Pattern    `yaml:"patterns,omitempty" json:"patterns,omitempty"`
	ASTMatchers []ASTMatcher `yaml:"ast,omitempty" json:"ast,omitempty"`
	Entropy     float64      `yaml:"entropy,omitempty" json:"entropy,omitempty"`
	Allowlist   Allowlist    `yaml:"allowlist,omitempty" json:"allowlist,omitempty"`
	Tags        []string     `yaml:"tags,omitempty" json:"tags,omitempty"`

	SourceFile string `yaml:"-" json:"source_file,omitempty"`
}

// DefaultUserDir returns ~/.config/jsmine/rules when a home directory exists.
func DefaultUserDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".config", "jsmine", "rules")
}

// LoadEmbedded loads and validates all built-in rules embedded from rules/.
func LoadEmbedded() ([]Rule, error) {
	return loadFS(rulesfs.DefaultFS, "embedded:rules")
}

// LoadPath loads and validates rules from a single YAML file or a directory.
func LoadPath(target string) ([]Rule, error) {
	info, err := os.Stat(target)
	if err != nil {
		return nil, fmt.Errorf("stat rules path %q: %w", target, err)
	}
	if !info.IsDir() {
		return LoadFile(target)
	}
	return LoadDir(target)
}

// LoadDir loads and validates all .yaml/.yml files under dir.
func LoadDir(dir string) ([]Rule, error) {
	return loadFS(os.DirFS(dir), dir)
}

// LoadAll merges embedded defaults, optional ~/.config/jsmine/rules/, and any
// explicit userDirs. Later rules with the same ID override earlier ones.
func LoadAll(userDirs []string) ([]Rule, error) {
	byID := make(map[string]Rule)
	add := func(list []Rule) {
		for _, r := range list {
			byID[r.ID] = r
		}
	}

	embedded, err := LoadEmbedded()
	if err != nil {
		return nil, fmt.Errorf("load embedded rules: %w", err)
	}
	add(embedded)

	if udir := DefaultUserDir(); udir != "" {
		if info, err := os.Stat(udir); err == nil && info.IsDir() {
			userRules, err := LoadDir(udir)
			if err != nil {
				return nil, fmt.Errorf("load user rules %q: %w", udir, err)
			}
			add(userRules)
		}
	}

	for _, dir := range userDirs {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		custom, err := LoadPath(dir)
		if err != nil {
			return nil, fmt.Errorf("load rules %q: %w", dir, err)
		}
		add(custom)
	}

	out := make([]Rule, 0, len(byID))
	for _, r := range byID {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b Rule) int {
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

// LoadFile parses and strictly validates a single YAML rule file.
func LoadFile(path string) ([]Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read rule file %q: %w", path, err)
	}
	return ParseYAML(path, data)
}

func loadFS(fsys fs.FS, label string) ([]Rule, error) {
	var paths []string
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(p))
		if ext == ".yaml" || ext == ".yml" {
			paths = append(paths, p)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk rules %q: %w", label, err)
	}
	slices.Sort(paths)

	var all []Rule
	seen := make(map[string]string)
	for _, p := range paths {
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return nil, fmt.Errorf("read rule %s/%s: %w", label, p, err)
		}
		fullName := p
		if label != "" {
			fullName = filepath.Join(label, p)
		}
		list, err := ParseYAML(fullName, data)
		if err != nil {
			return nil, err
		}
		for _, r := range list {
			if prev, dup := seen[r.ID]; dup {
				return nil, fmt.Errorf("%s: duplicate rule id %q (already defined in %s)", fullName, r.ID, prev)
			}
			seen[r.ID] = fullName
			all = append(all, r)
		}
	}
	return all, nil
}

// ParseYAML parses one or more rules from a YAML document (either a single
// rule mapping, a YAML sequence of rules, or a `{rules: [...]}` wrapper) with
// strict unknown-field checking and file:line error reporting.
func ParseYAML(filename string, data []byte) ([]Rule, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("%s:1: empty rule file", filename)
	}

	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("%s: invalid YAML: %w", filename, err)
	}
	if len(root.Content) == 0 {
		return nil, fmt.Errorf("%s:1: empty YAML document", filename)
	}
	doc := root.Content[0]

	var ruleNodes []*yaml.Node
	switch doc.Kind {
	case yaml.SequenceNode:
		ruleNodes = doc.Content
	case yaml.MappingNode:
		if seq := findMappingValue(doc, "rules"); seq != nil {
			if seq.Kind != yaml.SequenceNode {
				return nil, fmt.Errorf("%s:%d: 'rules' must be a sequence", filename, seq.Line)
			}
			ruleNodes = seq.Content
		} else {
			ruleNodes = []*yaml.Node{doc}
		}
	default:
		return nil, fmt.Errorf("%s:%d: expected YAML mapping or sequence of rules", filename, doc.Line)
	}

	if len(ruleNodes) == 0 {
		return nil, fmt.Errorf("%s:%d: no rules defined", filename, doc.Line)
	}

	seen := make(map[string]int, len(ruleNodes))
	out := make([]Rule, 0, len(ruleNodes))
	for _, rn := range ruleNodes {
		if rn.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("%s:%d: each rule must be a YAML mapping", filename, rn.Line)
		}
		var r Rule
		buf, err := yaml.Marshal(rn)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: marshal rule node: %w", filename, rn.Line, err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(buf))
		dec.KnownFields(true)
		if err := dec.Decode(&r); err != nil {
			line := rn.Line
			return nil, fmt.Errorf("%s:%d: %w", filename, line, err)
		}
		if err := validateAndCompile(&r, filename, rn); err != nil {
			return nil, err
		}
		if prevLine, dup := seen[r.ID]; dup {
			return nil, fmt.Errorf("%s:%d: duplicate rule id %q (previous at line %d)", filename, fieldLine(rn, "id"), r.ID, prevLine)
		}
		seen[r.ID] = rn.Line
		r.SourceFile = filename
		out = append(out, r)
	}
	return out, nil
}

func validateAndCompile(r *Rule, filename string, node *yaml.Node) error {
	fail := func(field, msg string) error {
		return fmt.Errorf("%s:%d: rule %q: %s", filename, fieldLine(node, field), r.ID, msg)
	}

	if strings.TrimSpace(r.ID) == "" {
		return fail("id", "missing required field 'id'")
	}
	if !reRuleID.MatchString(r.ID) {
		return fail("id", fmt.Sprintf("invalid rule id %q (use lowercase letters, digits, '.', '_', '-')", r.ID))
	}
	if strings.TrimSpace(r.Name) == "" {
		return fail("name", "missing required field 'name'")
	}
	r.Type = strings.ToLower(strings.TrimSpace(r.Type))
	switch r.Type {
	case TypeSecret, TypeEndpoint, TypeSink, TypeFlag:
	default:
		return fail("type", fmt.Sprintf("invalid type %q (must be secret, endpoint, sink, or flag)", r.Type))
	}
	r.Severity = strings.ToLower(strings.TrimSpace(r.Severity))
	if !output.ValidSeverity(r.Severity) {
		return fail("severity", fmt.Sprintf("invalid severity %q (must be info, low, medium, high, or critical)", r.Severity))
	}
	if r.Confidence < 0 || r.Confidence > 100 {
		return fail("confidence", fmt.Sprintf("confidence %d out of range 0..100", r.Confidence))
	}
	if strings.TrimSpace(r.Description) == "" {
		return fail("description", "missing required field 'description'")
	}
	if r.Entropy < 0 || r.Entropy > 8 {
		return fail("entropy", fmt.Sprintf("entropy %v out of range 0..8", r.Entropy))
	}
	if r.Certainty != "" {
		r.Certainty = strings.ToLower(strings.TrimSpace(r.Certainty))
		if r.Certainty != "lead" && r.Certainty != "confirmed" {
			return fail("certainty", fmt.Sprintf("invalid certainty %q (must be lead or confirmed)", r.Certainty))
		}
	}
	if len(r.Patterns) == 0 && len(r.ASTMatchers) == 0 {
		return fail("patterns", "at least one pattern or ast matcher is required")
	}

	astSeq := findMappingValue(node, "ast")
	for i := range r.ASTMatchers {
		m := &r.ASTMatchers[i]
		mLine := fieldLine(node, "ast")
		if astSeq != nil && i < len(astSeq.Content) {
			mLine = astSeq.Content[i].Line
		}
		m.Kind = strings.ToLower(strings.TrimSpace(m.Kind))
		switch m.Kind {
		case "call", "new", "assign", "member", "property", "compare":
		default:
			return fmt.Errorf("%s:%d: rule %q: ast[%d] invalid kind %q (must be call, new, assign, member, property, or compare)", filename, mLine, r.ID, i, m.Kind)
		}
		if m.Call == "" && m.Member == "" && m.Value == "" {
			return fmt.Errorf("%s:%d: rule %q: ast[%d] must specify call, member, or value", filename, mLine, r.ID, i)
		}
		if m.ArgIndex != nil && *m.ArgIndex < 0 {
			return fmt.Errorf("%s:%d: rule %q: ast[%d] arg_index must be >= 0", filename, mLine, r.ID, i)
		}
		if m.ArgType != "" {
			m.ArgType = strings.ToLower(strings.TrimSpace(m.ArgType))
			switch m.ArgType {
			case "string", "not_function", "any":
			default:
				return fmt.Errorf("%s:%d: rule %q: ast[%d] invalid arg_type %q (must be string, not_function, or any)", filename, mLine, r.ID, i, m.ArgType)
			}
		}
	}

	patSeq := findMappingValue(node, "patterns")
	for i := range r.Patterns {
		p := &r.Patterns[i]
		pLine := fieldLine(node, "patterns")
		if patSeq != nil && i < len(patSeq.Content) {
			pLine = patSeq.Content[i].Line
		}
		if strings.TrimSpace(p.Regex) == "" {
			return fmt.Errorf("%s:%d: rule %q: pattern[%d] missing required 'regex'", filename, pLine, r.ID, i)
		}
		re, err := regexp.Compile(p.Regex)
		if err != nil {
			return fmt.Errorf("%s:%d: rule %q: pattern[%d] invalid RE2 regex: %w", filename, pLine, r.ID, i, err)
		}
		if p.Group < 0 || p.Group > re.NumSubexp() {
			return fmt.Errorf("%s:%d: rule %q: pattern[%d] group %d out of range 0..%d", filename, pLine, r.ID, i, p.Group, re.NumSubexp())
		}
		p.compiled = re
		for _, kw := range p.Keywords {
			if k := strings.ToLower(strings.TrimSpace(kw)); k != "" {
				p.lowerWords = append(p.lowerWords, k)
			}
		}
	}

	for i, raw := range r.Allowlist.Regexes {
		re, err := regexp.Compile(raw)
		if err != nil {
			return fmt.Errorf("%s:%d: rule %q: allowlist.regexes[%d] invalid RE2 regex: %w", filename, fieldLine(node, "allowlist"), r.ID, i, err)
		}
		r.Allowlist.compiledRegexes = append(r.Allowlist.compiledRegexes, re)
	}
	for i, raw := range r.Allowlist.Paths {
		re, err := regexp.Compile(raw)
		if err != nil {
			return fmt.Errorf("%s:%d: rule %q: allowlist.paths[%d] invalid RE2 regex: %w", filename, fieldLine(node, "allowlist"), r.ID, i, err)
		}
		r.Allowlist.compiledPaths = append(r.Allowlist.compiledPaths, re)
	}
	for _, sw := range r.Allowlist.Stopwords {
		if k := strings.ToLower(strings.TrimSpace(sw)); k != "" {
			r.Allowlist.lowerStopwords = append(r.Allowlist.lowerStopwords, k)
		}
	}
	return nil
}

func findMappingValue(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func fieldLine(m *yaml.Node, key string) int {
	if m == nil || m.Kind != yaml.MappingNode {
		return 1
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i].Line
		}
	}
	return m.Line
}

// ErrRuleNotFound is returned when a requested rule ID does not exist.
var ErrRuleNotFound = errors.New("rule not found")

// FindByID locates a rule by exact ID in list.
func FindByID(list []Rule, id string) (Rule, error) {
	for _, r := range list {
		if r.ID == id {
			return r, nil
		}
	}
	return Rule{}, fmt.Errorf("%w: %q", ErrRuleNotFound, id)
}
