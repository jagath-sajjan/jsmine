package jsast

import (
	"strings"

	"github.com/dop251/goja/ast"
)

const maxResolveDepth = 16

// Resolver performs lightweight, file-scoped constant folding and string
// resolution over a parsed AST (const/var/let string bindings, simple object
// property lookups, string concatenation, and template literals).
type Resolver struct {
	strings map[string]string
	objects map[string]map[string]any // nested map[string]any where leaf is string
}

// NewResolver collects string constants and simple object literals from prog.
func NewResolver(prog *ast.Program, maxDepth int) *Resolver {
	r := &Resolver{
		strings: make(map[string]string),
		objects: make(map[string]map[string]any),
	}
	if prog == nil {
		return r
	}
	// First pass: literal strings and object literals.
	Walk(prog, maxDepth, func(node ast.Node, _ int) bool {
		switch n := node.(type) {
		case *ast.Binding:
			if id, ok := n.Target.(*ast.Identifier); ok && n.Initializer != nil {
				r.record(id.Name.String(), n.Initializer)
			}
		case *ast.AssignExpression:
			if id, ok := n.Left.(*ast.Identifier); ok && n.Right != nil {
				name := id.Name.String()
				if _, exists := r.strings[name]; !exists {
					r.record(name, n.Right)
				}
			}
		}
		return true
	})

	// Second pass: fold constants that reference earlier constants.
	Walk(prog, maxDepth, func(node ast.Node, _ int) bool {
		if b, ok := node.(*ast.Binding); ok {
			if id, ok := b.Target.(*ast.Identifier); ok && b.Initializer != nil {
				name := id.Name.String()
				if _, exists := r.strings[name]; !exists {
					if val, exact, ok := r.Resolve(b.Initializer); ok && exact && val != "" {
						r.strings[name] = val
					}
				}
			}
		}
		return true
	})
	return r
}

func (r *Resolver) record(name string, expr ast.Expression) {
	if lit, ok := expr.(*ast.StringLiteral); ok {
		r.strings[name] = lit.Value.String()
		return
	}
	if obj, ok := expr.(*ast.ObjectLiteral); ok {
		m := extractStringObject(obj, 0)
		if len(m) > 0 {
			r.objects[name] = m
		}
	}
}

func extractStringObject(obj *ast.ObjectLiteral, depth int) map[string]any {
	if obj == nil || depth > 4 {
		return nil
	}
	m := make(map[string]any)
	for _, prop := range obj.Value {
		pk, ok := prop.(*ast.PropertyKeyed)
		if !ok {
			continue
		}
		key := PropertyKeyName(pk.Key)
		if key == "" {
			continue
		}
		switch v := pk.Value.(type) {
		case *ast.StringLiteral:
			m[key] = v.Value.String()
		case *ast.ObjectLiteral:
			if sub := extractStringObject(v, depth+1); len(sub) > 0 {
				m[key] = sub
			}
		}
	}
	return m
}

// LookupString returns a recorded string constant by identifier name.
func (r *Resolver) LookupString(name string) (string, bool) {
	if r == nil {
		return "", false
	}
	v, ok := r.strings[name]
	return v, ok
}

// AllStrings returns a copy of all string constants collected in the file.
func (r *Resolver) AllStrings() map[string]string {
	out := make(map[string]string, len(r.strings))
	if r == nil {
		return out
	}
	for k, v := range r.strings {
		out[k] = v
	}
	return out
}

// Resolve attempts to fold expr into a string value. Dynamic parts are
// rendered as "{param}" and exact is false whenever a placeholder was used.
func (r *Resolver) Resolve(expr ast.Expression) (val string, exact bool, ok bool) {
	return r.resolveDepth(expr, 0)
}

func (r *Resolver) resolveDepth(expr ast.Expression, depth int) (string, bool, bool) {
	if expr == nil || depth > maxResolveDepth {
		return "", false, false
	}
	switch e := expr.(type) {
	case *ast.StringLiteral:
		return e.Value.String(), true, true
	case *ast.Identifier:
		if v, exists := r.strings[e.Name.String()]; exists {
			return v, true, true
		}
		return "{param}", false, true
	case *ast.DotExpression:
		if v, exists := r.lookupChain(e); exists {
			return v, true, true
		}
		return "{param}", false, true
	case *ast.BracketExpression:
		if v, exists := r.lookupBracket(e); exists {
			return v, true, true
		}
		return "{param}", false, true
	case *ast.BinaryExpression:
		if e.Operator.String() != "+" {
			return "", false, false
		}
		lv, lexact, lok := r.resolveDepth(e.Left, depth+1)
		rv, rexact, rok := r.resolveDepth(e.Right, depth+1)
		if !lok && !rok {
			return "", false, false
		}
		if !lok {
			lv, lexact = "{param}", false
		}
		if !rok {
			rv, rexact = "{param}", false
		}
		return lv + rv, lexact && rexact, true
	case *ast.TemplateLiteral:
		if e.Tag != nil {
			return "", false, false
		}
		var b strings.Builder
		allExact := true
		for i, elem := range e.Elements {
			b.WriteString(elem.Parsed.String())
			if i < len(e.Expressions) {
				ev, eexact, eok := r.resolveDepth(e.Expressions[i], depth+1)
				if eok {
					b.WriteString(ev)
					if !eexact {
						allExact = false
					}
				} else {
					b.WriteString("{param}")
					allExact = false
				}
			}
		}
		return b.String(), allExact, true
	case *ast.ConditionalExpression:
		if tv, _, ok := r.resolveDepth(e.Consequent, depth+1); ok && tv != "{param}" {
			return tv, false, true
		}
		if av, _, ok := r.resolveDepth(e.Alternate, depth+1); ok && av != "{param}" {
			return av, false, true
		}
		return "", false, false
	default:
		return "", false, false
	}
}

func (r *Resolver) lookupChain(expr ast.Expression) (string, bool) {
	if r == nil {
		return "", false
	}
	var parts []string
	cur := expr
	for {
		switch e := cur.(type) {
		case *ast.DotExpression:
			parts = append(parts, e.Identifier.Name.String())
			cur = e.Left
		case *ast.BracketExpression:
			if key, ok := e.Member.(*ast.StringLiteral); ok {
				parts = append(parts, key.Value.String())
				cur = e.Left
				continue
			}
			return "", false
		case *ast.Identifier:
			root := e.Name.String()
			obj, ok := r.objects[root]
			if !ok {
				return "", false
			}
			var node any = obj
			for i := len(parts) - 1; i >= 0; i-- {
				m, ok := node.(map[string]any)
				if !ok {
					return "", false
				}
				next, exists := m[parts[i]]
				if !exists {
					return "", false
				}
				node = next
			}
			s, ok := node.(string)
			return s, ok
		default:
			return "", false
		}
	}
}

func (r *Resolver) lookupBracket(e *ast.BracketExpression) (string, bool) {
	return r.lookupChain(e)
}

// PropertyKeyName extracts a static key name from an object literal key node.
func PropertyKeyName(key ast.Expression) string {
	switch k := key.(type) {
	case *ast.Identifier:
		return k.Name.String()
	case *ast.StringLiteral:
		return k.Value.String()
	case *ast.NumberLiteral:
		return k.Literal
	default:
		return ""
	}
}
