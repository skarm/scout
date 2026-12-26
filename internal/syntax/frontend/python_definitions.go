package frontend

type pythonParameters struct {
	args, defaults, kwonly, kwdefaults, posonly []*Node
	keyword                                     bool
}

func (b *pythonNormalizer) nodeFunctionDefinition(n *pythonSyntax, depth int, typ NodeKind) *Node {
	out := b.make(n, typ)
	b.set(out, FieldName, StringValue(b.textOf(n.field(pyFieldName))))
	b.set(out, Body, nodesValue(b.list(n.field(pyFieldBody), depth)))
	b.set(out, DecoratorList, nodesValue([]*Node{}))

	if typ == FunctionDef || typ == AsyncFunctionDef {
		b.set(out, Args, childValue(b.parameters(n.field(pyFieldParameters), depth+1)))
		b.set(out, Returns, childValue(b.node(n.field(pyFieldReturnType), depth+1)))
	} else {
		var (
			bases    []*Node
			keywords []*Node
		)

		for _, x := range n.field(pyFieldSuperclasses).named() {
			if x.Kind == pyKindKeywordArgument || x.Kind == pyKindDictionarySplat {
				k := b.make(x, Keyword)
				if x.Kind == pyKindKeywordArgument {
					b.set(k, FieldArg, StringValue(b.textOf(x.field(pyFieldName))))
					b.set(k, FieldValue, childValue(b.node(x.field(pyFieldValue), depth+1)))
				} else {
					b.set(k, FieldArg, NullValue())
					b.set(k, FieldValue, childValue(b.node(x.first(), depth+1)))
				}

				keywords = append(keywords, k)
			} else {
				bases = append(bases, b.node(x, depth+1))
			}
		}

		b.set(out, Bases, nodesValue(bases))
		b.set(out, Keywords, nodesValue(keywords))
	}
	// PEP-695 type parameters require scope semantics not implemented here.
	// Retain expressions for independent observations; never silently omit them.
	if n.field(pyFieldTypeParameters) != nil {
		b.partial = true
		b.set(out, TypeParams, nodesValue(b.list(n.field(pyFieldTypeParameters), depth+1)))
	}

	return out
}

func (b *pythonNormalizer) parameters(n *pythonSyntax, depth int) *Node {
	if n == nil {
		return nil
	}

	out := b.make(n, Arguments)

	params := pythonParameters{
		args:       []*Node{},
		defaults:   []*Node{},
		kwonly:     []*Node{},
		kwdefaults: []*Node{},
		posonly:    []*Node{},
	}
	for _, x := range n.named() {
		params.append(b, out, x, depth)
	}

	b.set(out, Args, nodesValue(params.args))
	b.set(out, Posonlyargs, nodesValue(params.posonly))
	b.set(out, KWOnlyargs, nodesValue(params.kwonly))
	b.set(out, Defaults, nodesValue(params.defaults))
	b.set(out, KWDefaults, nodesValue(params.kwdefaults))

	return out
}

func (b *pythonNormalizer) parameterName(item *pythonSyntax) string {
	switch item.Kind {
	case pyKindDefaultParameter, pyKindTypedDefaultParameter:
		return b.textOf(item.field(pyFieldName))
	case pyKindListSplatPattern, pyKindDictionarySplatPattern:
		return b.textOf(item.first())
	default:
		return b.textOf(item)
	}
}

func (p *pythonParameters) append(b *pythonNormalizer, out *Node, x *pythonSyntax, depth int) {
	switch x.Kind {
	case pyKindPositionalSeparator:
		p.posonly, p.args = p.args, []*Node{}
		return
	case pyKindKeywordSeparator:
		p.keyword = true
		return
	}

	item := x
	if item.Kind == pyKindTypedParameter {
		item = item.first()
	}

	if item == nil {
		return
	}

	a := b.make(x, Arg)
	b.set(a, FieldArg, StringValue(b.parameterName(item)))
	b.set(a, Annotation, childValue(b.node(x.field(pyFieldType), depth+1)))

	switch item.Kind {
	case pyKindListSplatPattern:
		b.set(out, Vararg, childValue(a))

		p.keyword = true
	case pyKindDictionarySplatPattern:
		b.set(out, Kwarg, childValue(a))
	case pyKindIdentifier, pyKindDefaultParameter, pyKindTypedDefaultParameter:
		p.regular(a, b.node(item.field(pyFieldValue), depth+1))
	default:
		b.partial = true
	}
}

func (p *pythonParameters) regular(arg, def *Node) {
	if p.keyword {
		p.kwonly = append(p.kwonly, arg)
		p.kwdefaults = append(p.kwdefaults, def)

		return
	}

	p.args = append(p.args, arg)
	if def != nil {
		p.defaults = append(p.defaults, def)
	}
}
