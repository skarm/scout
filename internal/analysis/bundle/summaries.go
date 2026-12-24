package bundle

import (
	"errors"
	"strings"
)

// Only an explicit path delimiter before the first interpolation proves
// that the dynamic suffix cannot change the URL authority.
func templateOrigin(raw string) string {
	if len(raw) < 4 || (raw[0] != 'f' && raw[0] != 'F') || (raw[1] != '\'' && raw[1] != '"') {
		return ""
	}

	prefix, _, ok := strings.Cut(raw[2:], "{")
	if !ok || strings.ContainsAny(prefix, "\\\n\r\t ") {
		return ""
	}

	scheme, rest, ok := strings.Cut(prefix, "://")
	if !ok {
		return ""
	}

	authority, _, ok := strings.Cut(rest, "/")
	if !ok || strings.ContainsAny(authority, "@?#") {
		return ""
	}

	origin := scheme + "://" + authority + "/"
	if canonicalHost(origin) == "" {
		return ""
	}

	return origin
}

func plainArguments(args []bundleValue) bool {
	for _, v := range args {
		if v.containsRegexBinding || v.regex.kind != regexUnknown || v.record != nil || v.py != nil || v.promise != nil || v.request != nil || v.projected || v.known || v.name != "" || v.secret != nil || v.remote != nil || v.hasCallableIdentity() || v.items != nil || v.argvPrefix != nil || v.listID != nil || v.fields != nil || v.methods != nil || v.literalPrefix != "" || v.joinSeparator != nil || v.origin != "" || v.optional || v.parameter {
			return false
		}
	}

	return true
}

type callFrame struct {
	fn      *bundleFunction
	args    []bundleValue
	exit    bundleValue
	hasExit bool
	cyclic  bool
}

// Reuse a recursive exit only for the same abstract arguments. A changed
// string can select a different property, even without any incoming taint.
func (b *bundleAnalysis) sameInputs(left, right []bundleValue) bool {
	if len(left) != len(right) || !b.spend(len(left)) {
		return false
	}

	for i, v := range left {
		w := right[i]
		if v.argvPrefix != nil || w.argvPrefix != nil || v.listID != nil || w.listID != nil || len(v.items) != len(w.items) || len(v.items) > 0 && !b.sameInputs(v.items, w.items) || v.fields != nil || w.fields != nil || v.hasCallableIdentity() || w.hasCallableIdentity() || !sameScalar(v, w) {
			return false
		}
	}

	return true
}

func sameScalar(v, w bundleValue) bool {
	return v.containsRegexBinding == w.containsRegexBinding && v.regex == w.regex && v.record == w.record && v.py == w.py && v.promise == w.promise && v.known == w.known && v.text == w.text && v.name == w.name && v.literalPrefix == w.literalPrefix && v.joinSeparator == w.joinSeparator && v.origin == w.origin && v.parameter == w.parameter && v.optional == w.optional && v.secret == w.secret && v.remote == w.remote && v.remoteKind == w.remoteKind && v.methods == w.methods && v.request == w.request
}

// An argument-independent result can only be reused in an initialized
// module, without captured state, defaults, or positional projections.
func (fn *bundleFunction) cacheable(args []bundleValue, closure map[string]bundleValue) bool {
	return args != nil && fn.program.initialized && !fn.program.failed && !fn.nested && closure == nil && !fn.rest && len(fn.patterns) == 0 && len(fn.defaults) == 0 && fn.python == nil && plainArguments(args)
}

// Collect reads and writes once. Branches copy only the relevant bindings
// instead of cloning every export of a large module on each call.
func (b *bundleAnalysis) referencesIn(nodes []*bundleNode, names map[string]bool, depth int) {
	if depth > maxBundleProjectionDepth {
		b.err = errors.New("binding projection depth exceeded")
		return
	}

	for _, n := range nodes {
		if !b.step() {
			return
		}

		if n == nil {
			continue
		}

		if n.name != "" {
			names[n.name] = true
		}

		if n.function != nil && n.function.nested {
			b.referencesIn(n.function.body, names, depth+1)

			for _, v := range n.function.defaults {
				b.referencesIn([]*bundleNode{v}, names, depth+1)
			}
		}

		if len(n.children) > 0 {
			b.referencesIn(n.children, names, depth+1)
		}
	}
}

func (b *bundleAnalysis) loadBindings(fn *bundleFunction, env, closure map[string]bundleValue) bool {
	if fn.references == nil {
		names := map[string]bool{}
		b.referencesIn(fn.body, names, 0)

		for _, v := range fn.defaults {
			b.referencesIn([]*bundleNode{v}, names, 0)
		}

		if b.err != nil {
			return false
		}

		fn.references = names
	}

	if !b.spend(len(fn.references)) {
		return false
	}

	for name := range fn.references {
		if v, ok := closure[name]; ok {
			env[name] = v
		} else if v, ok := fn.program.globals[name]; ok {
			env[name] = v
		}
	}

	return true
}

func (b *bundleAnalysis) recursiveResult(fn *bundleFunction, args []bundleValue) (bundleValue, bool) {
	for i := len(b.recursion) - 1; i >= 0; i-- {
		frame := b.recursion[i]
		if frame.fn == fn && b.sameInputs(frame.args, args) {
			if frame.hasExit {
				return frame.exit, true
			}

			b.recursion[i].cyclic = true

			return bundleValue{pending: true}, true
		}
	}

	return bundleValue{}, false
}
