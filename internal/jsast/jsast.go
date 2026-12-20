package jsast

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dop251/goja/ast"
	"github.com/dop251/goja/file"
	"github.com/dop251/goja/parser"

	"github.com/jagath-sajjan/jsmine/internal/limits"
)

// ParseResult contains the parsed AST (when successful), source line metadata,
// fallback tokens (when AST parsing failed or timed out), and any non-fatal
// warning message describing why fallback was used.
type ParseResult struct {
	Filename   string
	Source     string
	Program    *ast.Program
	File       *file.File
	Tokens     []Token
	Fallback   bool
	Warning    string
	lineStarts []int
}

// TokenKind classifies tokens produced by the tolerant fallback tokenizer.
type TokenKind int

const (
	TokenString TokenKind = iota + 1
	TokenTemplate
	TokenIdent
	TokenNumber
	TokenPunct
)

// Token represents a single lexical unit from the tolerant fallback tokenizer.
type Token struct {
	Kind   TokenKind
	Value  string
	Offset int
	Line   int
	Column int
}

// ParseOptions configures AST parsing safety ceilings.
type ParseOptions struct {
	Timeout  time.Duration
	MaxBytes int64
}

// Parse parses JavaScript source strictly statically using goja/parser with
// size caps, timeout protection, and panic recovery. On any failure it never
// abandons the file: it sets Fallback=true, records Warning, and produces a
// tolerant token stream.
func Parse(ctx context.Context, filename string, src []byte, opts ParseOptions) *ParseResult {
	res := &ParseResult{
		Filename:   filename,
		Source:     string(src),
		lineStarts: computeLineStarts(string(src)),
	}

	if opts.MaxBytes > 0 && int64(len(src)) > opts.MaxBytes {
		res.Fallback = true
		res.Warning = fmt.Sprintf("file size %d exceeds parse limit %d bytes; using fallback tokenizer", len(src), opts.MaxBytes)
		res.Tokens = Tokenize(res.Source)
		return res
	}
	if opts.Timeout <= 0 {
		opts.Timeout = limits.DefaultParseTimeout
	}

	type parseOut struct {
		prog *ast.Program
		f    *file.File
		err  error
	}
	ch := make(chan parseOut, 1)

	parseCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- parseOut{err: fmt.Errorf("parser panic recovered: %v", r)}
			}
		}()
		prog, err := parser.ParseFile(nil, filename, res.Source, 0)
		var f *file.File
		if prog != nil {
			f = prog.File
		}
		ch <- parseOut{prog: prog, f: f, err: err}
	}()

	select {
	case out := <-ch:
		if out.err == nil && out.prog != nil {
			res.Program = out.prog
			res.File = out.f
			return res
		}
		res.Fallback = true
		res.Warning = fmt.Sprintf("AST parse failed (%v); using fallback tokenizer", out.err)
		res.Tokens = Tokenize(res.Source)
		return res
	case <-parseCtx.Done():
		res.Fallback = true
		res.Warning = fmt.Sprintf("AST parse timed out or cancelled (%v); using fallback tokenizer", parseCtx.Err())
		res.Tokens = Tokenize(res.Source)
		return res
	}
}

// LineCol converts a 0-based byte offset in the source into 1-based line and
// column numbers.
func (r *ParseResult) LineCol(offset int) (line, col int) {
	if offset < 0 {
		offset = 0
	}
	if offset > len(r.Source) {
		offset = len(r.Source)
	}
	idx := sort.Search(len(r.lineStarts), func(i int) bool {
		return r.lineStarts[i] > offset
	}) - 1
	if idx < 0 {
		return 1, offset + 1
	}
	return idx + 1, (offset - r.lineStarts[idx]) + 1
}

// NodeLineCol returns the 1-based line and column of an AST node's start.
func (r *ParseResult) NodeLineCol(node ast.Node) (line, col int) {
	if node == nil {
		return 1, 1
	}
	idx := int(node.Idx0())
	if idx > 0 {
		idx-- // goja file.Idx is 1-based
	}
	if r.File != nil {
		p := r.File.Position(idx)
		if p.Line > 0 {
			return p.Line, p.Column
		}
	}
	return r.LineCol(idx)
}

// Snippet returns a trimmed single-line context excerpt around the given
// 1-based line number, bounded to maxBytes.
func (r *ParseResult) Snippet(line, maxBytes int) string {
	if maxBytes <= 0 {
		maxBytes = limits.DefaultMaxSnippetBytes
	}
	if line < 1 || line > len(r.lineStarts) {
		return ""
	}
	start := r.lineStarts[line-1]
	end := len(r.Source)
	if line < len(r.lineStarts) {
		end = r.lineStarts[line] - 1
	}
	if end < start {
		end = start
	}
	s := strings.TrimSpace(r.Source[start:end])
	if len(s) > maxBytes {
		s = s[:maxBytes]
	}
	return s
}

func computeLineStarts(src string) []int {
	starts := []int{0}
	for i := 0; i < len(src); i++ {
		if src[i] == '\n' {
			starts = append(starts, i+1)
		}
	}
	return starts
}

// Walk traverses node recursively up to maxDepth, recovering from any panic.
// Returning false from visit skips descending into node's children.
// It returns true if any branch was truncated by maxDepth.
func Walk(node ast.Node, maxDepth int, visit func(n ast.Node, depth int) bool) (truncated bool) {
	if node == nil {
		return false
	}
	if maxDepth <= 0 {
		maxDepth = limits.DefaultMaxASTDepth
	}
	defer func() {
		if recover() != nil {
			truncated = true
		}
	}()

	var rec func(ast.Node, int)
	rec = func(cur ast.Node, depth int) {
		if cur == nil {
			return
		}
		if depth > maxDepth {
			truncated = true
			return
		}
		if !visit(cur, depth) {
			return
		}
		next := depth + 1
		switch n := cur.(type) {
		case *ast.Program:
			for _, s := range n.Body {
				rec(s, next)
			}
		case *ast.BlockStatement:
			for _, s := range n.List {
				rec(s, next)
			}
		case *ast.ExpressionStatement:
			rec(n.Expression, next)
		case *ast.SequenceExpression:
			for _, e := range n.Sequence {
				rec(e, next)
			}
		case *ast.VariableStatement:
			for _, b := range n.List {
				rec(b, next)
			}
		case *ast.LexicalDeclaration:
			for _, b := range n.List {
				rec(b, next)
			}
		case *ast.Binding:
			rec(n.Target, next)
			rec(n.Initializer, next)
		case *ast.AssignExpression:
			rec(n.Left, next)
			rec(n.Right, next)
		case *ast.BinaryExpression:
			rec(n.Left, next)
			rec(n.Right, next)
		case *ast.ConditionalExpression:
			rec(n.Test, next)
			rec(n.Consequent, next)
			rec(n.Alternate, next)
		case *ast.UnaryExpression:
			rec(n.Operand, next)
		case *ast.AwaitExpression:
			rec(n.Argument, next)
		case *ast.YieldExpression:
			rec(n.Argument, next)
		case *ast.CallExpression:
			rec(n.Callee, next)
			for _, a := range n.ArgumentList {
				rec(a, next)
			}
		case *ast.NewExpression:
			rec(n.Callee, next)
			for _, a := range n.ArgumentList {
				rec(a, next)
			}
		case *ast.DotExpression:
			rec(n.Left, next)
		case *ast.BracketExpression:
			rec(n.Left, next)
			rec(n.Member, next)
		case *ast.OptionalChain:
			rec(n.Expression, next)
		case *ast.Optional:
			rec(n.Expression, next)
		case *ast.TemplateLiteral:
			rec(n.Tag, next)
			for _, e := range n.Expressions {
				rec(e, next)
			}
		case *ast.ArrayLiteral:
			for _, e := range n.Value {
				rec(e, next)
			}
		case *ast.ObjectLiteral:
			for _, p := range n.Value {
				switch prop := p.(type) {
				case *ast.PropertyKeyed:
					rec(prop, next)
				case *ast.SpreadElement:
					rec(prop.Expression, next)
				}
			}
		case *ast.PropertyKeyed:
			rec(n.Value, next)
		case *ast.SpreadElement:
			rec(n.Expression, next)
		case *ast.FunctionLiteral:
			rec(n.ParameterList, next)
			rec(n.Body, next)
		case *ast.FunctionDeclaration:
			rec(n.Function, next)
		case *ast.ArrowFunctionLiteral:
			rec(n.ParameterList, next)
			rec(n.Body, next)
		case *ast.ParameterList:
			for _, p := range n.List {
				rec(p, next)
			}
			rec(n.Rest, next)
		case *ast.ExpressionBody:
			rec(n.Expression, next)
		case *ast.ClassDeclaration:
			rec(n.Class, next)
		case *ast.ClassLiteral:
			rec(n.SuperClass, next)
			for _, e := range n.Body {
				rec(e, next)
			}
		case *ast.MethodDefinition:
			rec(n.Body, next)
		case *ast.FieldDefinition:
			rec(n.Initializer, next)
		case *ast.ReturnStatement:
			rec(n.Argument, next)
		case *ast.ThrowStatement:
			rec(n.Argument, next)
		case *ast.IfStatement:
			rec(n.Test, next)
			rec(n.Consequent, next)
			rec(n.Alternate, next)
		case *ast.ForStatement:
			rec(n.Initializer, next)
			rec(n.Test, next)
			rec(n.Update, next)
			rec(n.Body, next)
		case *ast.ForInStatement:
			rec(n.Source, next)
			rec(n.Body, next)
		case *ast.ForOfStatement:
			rec(n.Source, next)
			rec(n.Body, next)
		case *ast.WhileStatement:
			rec(n.Test, next)
			rec(n.Body, next)
		case *ast.DoWhileStatement:
			rec(n.Test, next)
			rec(n.Body, next)
		case *ast.SwitchStatement:
			rec(n.Discriminant, next)
			for _, c := range n.Body {
				rec(c.Test, next)
				for _, s := range c.Consequent {
					rec(s, next)
				}
			}
		case *ast.TryStatement:
			rec(n.Body, next)
			if n.Catch != nil {
				rec(n.Catch.Body, next)
			}
			rec(n.Finally, next)
		}
	}

	rec(node, 0)
	return truncated
}

// Tokenize performs a tolerant, linear-time lexical scan over potentially
// broken or unsupported JavaScript so extraction never abandons a file.
func Tokenize(src string) []Token {
	var tokens []Token
	line, col := 1, 1
	n := len(src)

	advance := func(b byte) {
		if b == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}

	i := 0
	for i < n {
		c := src[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			advance(c)
			i++
			continue
		}
		// Line comment.
		if c == '/' && i+1 < n && src[i+1] == '/' {
			for i < n && src[i] != '\n' {
				advance(src[i])
				i++
			}
			continue
		}
		// Block comment.
		if c == '/' && i+1 < n && src[i+1] == '*' {
			advance(src[i])
			advance(src[i+1])
			i += 2
			for i < n {
				if src[i] == '*' && i+1 < n && src[i+1] == '/' {
					advance(src[i])
					advance(src[i+1])
					i += 2
					break
				}
				advance(src[i])
				i++
			}
			continue
		}
		// Quoted string or template literal.
		if c == '"' || c == '\'' || c == '`' {
			startOff, startLine, startCol := i, line, col
			quote := c
			advance(c)
			i++
			var b strings.Builder
			for i < n {
				ch := src[i]
				if ch == '\\' && i+1 < n {
					advance(ch)
					i++
					esc := src[i]
					advance(esc)
					i++
					switch esc {
					case 'n':
						b.WriteByte('\n')
					case 'r':
						b.WriteByte('\r')
					case 't':
						b.WriteByte('\t')
					default:
						b.WriteByte(esc)
					}
					continue
				}
				if ch == quote {
					advance(ch)
					i++
					break
				}
				if ch == '\n' && quote != '`' {
					break
				}
				advance(ch)
				b.WriteByte(ch)
				i++
			}
			kind := TokenString
			if quote == '`' {
				kind = TokenTemplate
			}
			tokens = append(tokens, Token{
				Kind:   kind,
				Value:  b.String(),
				Offset: startOff,
				Line:   startLine,
				Column: startCol,
			})
			continue
		}
		// Identifier.
		r, size := utf8.DecodeRuneInString(src[i:])
		if r == '_' || r == '$' || unicode.IsLetter(r) {
			startOff, startLine, startCol := i, line, col
			var b strings.Builder
			for i < n {
				rn, sz := utf8.DecodeRuneInString(src[i:])
				if rn == '_' || rn == '$' || unicode.IsLetter(rn) || unicode.IsDigit(rn) {
					b.WriteString(src[i : i+sz])
					col++
					i += sz
				} else {
					break
				}
			}
			tokens = append(tokens, Token{
				Kind:   TokenIdent,
				Value:  b.String(),
				Offset: startOff,
				Line:   startLine,
				Column: startCol,
			})
			continue
		}
		// Number.
		if unicode.IsDigit(r) {
			startOff, startLine, startCol := i, line, col
			var b strings.Builder
			for i < n && (src[i] == '.' || src[i] == '_' || (src[i] >= '0' && src[i] <= '9') || (src[i] >= 'a' && src[i] <= 'f') || (src[i] >= 'A' && src[i] <= 'F') || src[i] == 'x' || src[i] == 'X') {
				b.WriteByte(src[i])
				advance(src[i])
				i++
			}
			tokens = append(tokens, Token{
				Kind:   TokenNumber,
				Value:  b.String(),
				Offset: startOff,
				Line:   startLine,
				Column: startCol,
			})
			continue
		}
		// Punctuator.
		tokens = append(tokens, Token{
			Kind:   TokenPunct,
			Value:  src[i : i+size],
			Offset: i,
			Line:   line,
			Column: col,
		})
		col++
		i += size
	}
	return tokens
}

// ErrUnresolved indicates an expression cannot be folded to a string pattern.
var ErrUnresolved = errors.New("expression unresolved")
