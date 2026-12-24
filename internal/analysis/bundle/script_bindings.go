package bundle

import (
	"errors"
	"slices"

	"github.com/skarm/scout/internal/syntax/scriptsyntax"
)

func (b *bundleAnalysis) scriptParameter(p *bundleProgram, fn *bundleFunction, c, name *scriptsyntax.Node, depth int) bool {
	if name == nil {
		b.gap = errors.New("missing parameter binding")
		return false
	}

	index := len(fn.params)
	if value := c.Child(scriptsyntax.FieldValue); value != nil {
		if fn.defaults == nil {
			fn.defaults = map[int]*bundleNode{}
		}

		fn.defaults[index] = b.scriptNode(p, value, depth+1, false)
	}

	switch name.Kind {
	case scriptsyntax.KindIdentifier:
		fn.params = append(fn.params, scriptText(p, name))
		fn.locals[scriptText(p, name)] = true
	case scriptsyntax.KindRestPattern:
		fn.rest = true
		b.scriptBindingNames(p, name, fn.locals, depth+1)

		for _, c := range name.Children {
			if c.Kind == scriptsyntax.KindIdentifier {
				fn.params = append(fn.params, scriptText(p, c))
				return true
			}
		}

		b.gap = errors.New("unresolved variadic binding")
	case scriptsyntax.KindArrayPattern, scriptsyntax.KindObjectPattern:
		if fn.patterns == nil {
			fn.patterns = map[int]*scriptsyntax.Node{}
		}

		fn.patterns[index] = name
		fn.params = append(fn.params, "")
		b.scriptBindingNames(p, name, fn.locals, depth+1)
	default:
		b.gap = errors.New("unsupported parameter binding")
		return false
	}

	return true
}

func (b *bundleAnalysis) scriptClass(p *bundleProgram, n *scriptsyntax.Node, out *bundleNode, depth int, exported bool) *bundleNode {
	name := scriptText(p, n.Child(scriptsyntax.FieldName))
	fields := &bundleNode{kind: nodeFields, name: "this"}
	class := &bundleNode{kind: nodeFunction, name: name, methods: &classMembers{instance: map[string]*bundleFunction{}, static: map[string]*bundleFunction{}}}

	for _, part := range n.Children {
		if part.Kind == "class_heritage" && !builtinErrorBase(p, part) {
			b.gap = errors.New("class inheritance is unresolved")
		}
	}

	if body := n.Child(scriptsyntax.FieldBody); body != nil {
		for _, part := range body.Children {
			if !b.step() {
				return nil
			}

			if part.Kind == scriptsyntax.KindMethodDefinition {
				b.registerMethod(class.methods, p, part, depth)
			} else if part.Kind == "class_static_block" {
				block := b.scriptNode(p, part.Child(scriptsyntax.FieldBody), depth+1, false)
				if block == nil {
					b.gap = errors.New("unresolved class static block")
					continue
				}

				class.children = append(class.children, block)
			} else if value := part.Child(scriptsyntax.FieldValue); value != nil {
				field := b.scriptField(p, part, value, depth)
				if staticMember(part) {
					class.children = append(class.children, field)
				} else {
					fields.children = append(fields.children, field)
				}
			}
		}
	}

	if len(fields.children) > 0 {
		class.initializer = &bundleFunction{program: p, body: []*bundleNode{{kind: nodeReturn, children: []*bundleNode{fields}}}}
	}

	if name == "" {
		return class
	}

	if exported {
		p.exports[name] = name
	}

	out.kind, out.name = nodeAssign, name
	out.children = []*bundleNode{class}

	return out
}

func (b *bundleAnalysis) bindScriptPattern(p *bundleProgram, n *scriptsyntax.Node, v bundleValue, env map[string]bundleValue, depth int) {
	if n == nil || !b.step() {
		return
	}

	if depth > maxBundleProjectionDepth {
		b.gap = errors.New("destructuring depth limit")
		return
	}

	switch n.Kind {
	case scriptsyntax.KindIdentifier, scriptsyntax.KindShorthandPropertyIdentifierPattern:
		if previous := env[scriptText(p, n)]; previous.resolver != nil {
			b.gap = errors.New("destructuring overwrites resolver")
		}

		b.bindValue(env, scriptText(p, n), v)
	case scriptsyntax.KindObjectPattern, scriptsyntax.KindArrayPattern:
		index := 0

		for _, c := range n.Children {
			if !b.step() {
				return
			}

			switch c.Kind {
			case scriptsyntax.KindComma:
				index++
				continue
			case "[", "]", "{", "}", scriptsyntax.KindComment:
				continue
			}

			target, key := c, c
			if c.Kind == scriptsyntax.KindPairPattern {
				key, target = c.Child(scriptsyntax.FieldKey), c.Child(scriptsyntax.FieldValue)
			}

			if c.Kind == scriptsyntax.KindObjectAssignmentPattern {
				key = c.Child(scriptsyntax.FieldLeft)
			}

			item := b.patternValue(p, n, key, v, index)

			b.bindScriptPattern(p, target, item, env, depth+1)
		}
	case scriptsyntax.KindAssignmentPattern, scriptsyntax.KindObjectAssignmentPattern:
		fallback := b.eval(p, b.scriptNode(p, n.Child(scriptsyntax.FieldRight), depth+1, false), env, depth+1)
		b.bindScriptPattern(p, n.Child(scriptsyntax.FieldLeft), b.joinReturn(v, fallback), env, depth+1)
	default:
		b.gap = errors.New("unsupported script binding pattern")
	}
}

func (b *bundleAnalysis) patternValue(p *bundleProgram, n, key *scriptsyntax.Node, v bundleValue, index int) bundleValue {
	item := bundleValue{secret: v.secret, remote: v.remote, remoteKind: v.remoteKind, refs: v.refs}
	switch {
	case n.Kind == scriptsyntax.KindArrayPattern && index < len(v.items):
		item = v.items[index]
	case n.Kind == scriptsyntax.KindObjectPattern && key != nil && (v.fields != nil || v.methods != nil || v.module != nil || v.name != ""):
		member := b.newNode(p, key.Start, key.End)
		if member == nil {
			b.gap = errors.New("unresolved destructured property")
			return bundleValue{projected: true}
		}

		item = b.memberValue(p, member, v, b.propertyKey(p, key))
	case v.hasCallableIdentity():
		b.gap = errors.New("destructured callable is unresolved")
		item.uncertainFunction = true
	}

	return item
}

type exceptionHandler struct {
	exception string
	parent    *exceptionHandler
	value     bundleValue
}

func (b *bundleAnalysis) propertyKey(p *bundleProgram, n *scriptsyntax.Node) string {
	raw := scriptText(p, n)
	if n != nil && n.Kind == scriptsyntax.KindString {
		if key, ok := bundleScriptLiteral(raw); ok {
			return key
		}
	} else if raw != "" && n.Kind != "computed_property_name" {
		return raw
	}

	b.gap = errors.New("unresolved property key")

	return ""
}

type classMembers struct {
	static, instance map[string]*bundleFunction
	setters          map[memberKey]*bundleFunction
}

type memberKey struct {
	static bool
	name   string
}

func builtinErrorBase(p *bundleProgram, n *scriptsyntax.Node) bool {
	if p.declared["Error"] {
		return false
	}

	if _, ok := p.imports["Error"]; ok {
		return false
	}

	for _, locals := range p.scriptScopes {
		if locals["Error"] {
			return false
		}
	}

	if len(n.Children) == 1 && n.Children[0].Kind == "extends_clause" {
		n = n.Children[0]
	}

	var base *scriptsyntax.Node

	for _, part := range n.Children {
		if part.Kind == "extends" || part.Kind == scriptsyntax.KindComment {
			continue
		}

		if base != nil {
			return false
		}

		base = part
	}

	return base != nil && base.Kind == scriptsyntax.KindIdentifier && scriptText(p, base) == "Error"
}

func staticMember(n *scriptsyntax.Node) bool { return hasToken(n, "static") }

func hasToken(n *scriptsyntax.Node, kind string) bool {
	for _, part := range n.Children {
		if part.Kind == kind {
			return true
		}
	}

	return false
}

func (b *bundleAnalysis) scriptField(p *bundleProgram, part, value *scriptsyntax.Node, depth int) *bundleNode {
	key := part.Child(scriptsyntax.FieldProperty)
	if key == nil {
		key = part.Child(scriptsyntax.FieldName)
	}

	return &bundleNode{kind: nodePair, name: b.propertyKey(p, key), children: []*bundleNode{b.scriptNode(p, value, depth+1, false)}}
}

// Initializers run in declaration order. Each initializer sees earlier
// fields on the current receiver, independently of other constructions.
func (b *bundleAnalysis) initializeFields(p *bundleProgram, n *bundleNode, env map[string]bundleValue, receiver bundleValue, depth int) bundleValue {
	local := make(map[string]bundleValue, len(env))
	if !copyBundleEntries(b, local, env) {
		return bundleValue{}
	}

	receiver.fields = map[string]bundleValue{}
	b.bindValue(local, "this", receiver)

	if n.kind == nodeFunction && n.name != "" {
		b.bindValue(local, n.name, receiver)
	}

	for _, field := range n.children {
		value := b.eval(p, field, local, depth+1)
		if b.err != nil {
			return bundleValue{}
		}

		if field.kind == nodePair {
			receiver.fields[field.name] = value
		}
	}

	return receiver
}

// A strict equality guard refines the binding on the matching path.
// Grouping and braced statements do not change the comparison.
func (b *bundleAnalysis) scriptIf(p *bundleProgram, n *scriptsyntax.Node, out *bundleNode, depth int) *bundleNode {
	c := n.Child(scriptsyntax.FieldCondition)
	for c != nil && c.Kind == scriptsyntax.KindParenthesizedExpression {
		var inner *scriptsyntax.Node

		for _, part := range c.Children {
			if part.Kind != "(" && part.Kind != ")" && part.Kind != scriptsyntax.KindComment {
				inner = part
				break
			}
		}

		c = inner
	}

	if c != nil && c.Kind == scriptsyntax.KindBinaryExpression && scriptText(p, c.Child(scriptsyntax.FieldOperator)) == scriptsyntax.OpStrictEqual {
		left, right := c.Child(scriptsyntax.FieldLeft), c.Child(scriptsyntax.FieldRight)
		if left != nil && right != nil && left.Kind == scriptsyntax.KindIdentifier && right.Kind == scriptsyntax.KindString {
			if text, ok := bundleScriptLiteral(scriptText(p, right)); ok {
				out.kind, out.name, out.text = nodeGuard, scriptText(p, left), text
				out.children = []*bundleNode{b.scriptNode(p, n.Child(scriptsyntax.FieldConsequence), depth+1, false), b.scriptNode(p, n.Child(scriptsyntax.FieldAlternative), depth+1, false)}

				return out
			}
		}
	}

	out.kind = nodeBranch
	out.children = b.scriptNodes(p, n.Children, depth+1)

	return out
}

func (b *bundleAnalysis) classMember(v bundleValue, property string) bundleValue {
	methods := v.methods.static
	if v.instance {
		methods = v.methods.instance
	}

	if method := methods[property]; method != nil {
		closure := map[string]bundleValue{"this": v}
		if method.getter {
			result := b.callClosure(method, nil, closure, len(b.active)+1)
			if len(method.body) > 0 && (result.secret != nil || result.remote != nil) && len(result.refs) < maxBundleRelatedRefs {
				result.refs = append(slices.Clone(result.refs), b.refNode(method.program, method.body[0]))
			}

			return result
		}

		return bundleValue{function: method, closure: closure}
	}

	return bundleValue{}
}

func (b *bundleAnalysis) registerMethod(methods *classMembers, p *bundleProgram, part *scriptsyntax.Node, depth int) {
	method := b.propertyKey(p, part.Child(scriptsyntax.FieldName))

	fn := b.scriptFunction(p, part, depth+1)
	if fn != nil {
		fn.getter = hasToken(part, "get")
	}

	key := memberKey{staticMember(part), method}

	group := methods.instance
	if key.static {
		group = methods.static
	}

	if hasToken(part, "set") {
		if methods.setters == nil {
			methods.setters = map[memberKey]*bundleFunction{}
		}

		methods.setters[key] = fn

		if old := group[method]; old != nil && !old.getter {
			delete(group, method)
		}

		return
	}

	if fn != nil && !fn.getter {
		delete(methods.setters, key)
	}

	group[method] = fn
}
