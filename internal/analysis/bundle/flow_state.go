package bundle

import (
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/skarm/scout/report"
)

// A concrete call discharges only the parameterized paths it traverses.
// Intern suffixes so unrelated callers of the same sink remain independent.
type callPath struct {
	site *bundleNode
	tail int
}
type endpointContext struct {
	sink report.SourceRef
	path int
}

func (b *bundleAnalysis) recordEndpoint(ref report.SourceRef, resolved bool) {
	if b.paths == nil {
		b.paths = map[callPath]int{}
	}

	key := endpointContext{sink: ref}

	for _, v := range slices.Backward(b.callers) {
		if !b.step() {
			return
		}

		if resolved {
			b.pendingEndpoints[key] = true
		}

		edge := callPath{v, key.path}
		if b.paths[edge] == 0 {
			b.paths[edge] = len(b.paths) + 1
		}

		key.path = b.paths[edge]
	}

	b.pendingEndpoints[key] = resolved || b.pendingEndpoints[key]
}

func joinBranchValue(a, c bundleValue) bundleValue {
	v := mergeBundleValue(a, c)

	v.regex = a.regex.join(c.regex)
	if a.listID != c.listID || a.listVersion != c.listVersion {
		v.items, v.argvPrefix, v.listID, v.variants = nil, nil, nil, nil
	}

	if a.origin != c.origin {
		v.origin = ""
	}

	if a.parameter != c.parameter {
		v.parameter = false
	}

	return v
}

type requestState struct{ url, data, headers, unredirected bundleValue }

// Header methods replace a single case-insensitive name. Keep the two
// urllib header collections separate, including across conditional writes.
func (b *bundleAnalysis) requestHeaders(v bundleValue) bundleValue {
	if v.fields == nil || !b.spend(len(v.fields)) {
		return v
	}

	fields := make(map[string]bundleValue, len(v.fields))
	for k, item := range v.fields {
		name := strings.ToLower(k)
		if _, duplicate := fields[name]; duplicate {
			b.gap = errors.New("ambiguous request header names")
			v.fields = nil

			return v
		}

		fields[name] = item
	}

	v.fields = fields

	return v
}

func (r *requestState) addHeader(b *bundleAnalysis, unredirected bool, key, value bundleValue) {
	headers := &r.headers
	if unredirected {
		headers = &r.unredirected
	}

	if b.requests != nil {
		b.requests.remember(r)
	}

	if !key.known || headers.fields == nil && (headers.secret != nil || headers.remote != nil) {
		*headers = mergeBundleValue(*headers, value)
		headers.fields = nil

		return
	}

	if !b.spend(len(headers.fields) + 1) {
		return
	}

	fields := maps.Clone(headers.fields)
	if fields == nil {
		fields = map[string]bundleValue{}
	}

	fields[strings.ToLower(key.text)] = value

	*headers = bundleValue{fields: fields}
	for _, k := range slices.Sorted(maps.Keys(fields)) {
		*headers = mergeBundleValue(*headers, fields[k])
	}
}

func (b *bundleAnalysis) joinHeaders(a, c bundleValue) bundleValue {
	merged := joinBranchValue(a, c)

	merged.fields = nil
	if a.fields == nil && c.fields == nil || !b.spend(len(a.fields)+len(c.fields)) {
		return merged
	}

	// Do not lose an unattributed origin when one branch used a dynamic name.
	if a.fields == nil && (a.secret != nil || a.remote != nil) || c.fields == nil && (c.secret != nil || c.remote != nil) {
		return merged
	}

	merged.fields = make(map[string]bundleValue, len(a.fields)+len(c.fields))
	maps.Copy(merged.fields, a.fields)

	for name, v := range c.fields {
		merged.fields[name] = joinBranchValue(merged.fields[name], v)
	}

	return merged
}

// Snapshot only requests mutated on a path. Aliases share the same
// receiver, including writes made by a function called inside a branch.
type requestBranch struct {
	parent        *requestBranch
	before, first map[*requestState]requestState
}

func (branch *requestBranch) remember(r *requestState) {
	if branch.before == nil {
		branch.before = map[*requestState]requestState{}
	}

	if _, exists := branch.before[r]; !exists {
		branch.before[r] = *r
	}
}

func (branch *requestBranch) alternative(b *bundleAnalysis) {
	if len(branch.before) == 0 || !b.spend(len(branch.before)) {
		return
	}

	branch.first = make(map[*requestState]requestState, len(branch.before))
	for r, old := range branch.before {
		branch.first[r] = *r
		*r = old
	}
}

func (branch *requestBranch) finish(b *bundleAnalysis) {
	if len(branch.before) == 0 || !b.spend(len(branch.before)) {
		return
	}

	for r, old := range branch.before {
		other := old
		if first, ok := branch.first[r]; ok {
			other = first
		}

		final := requestState{url: joinBranchValue(other.url, r.url), data: joinBranchValue(other.data, r.data), headers: b.joinHeaders(other.headers, r.headers), unredirected: b.joinHeaders(other.unredirected, r.unredirected)}
		if branch.parent != nil {
			*r = old
			branch.parent.remember(r)
		}

		*r = final
	}
}

func (r *requestState) write(b *bundleAnalysis, key string, value bundleValue) {
	if b.requests != nil {
		b.requests.remember(r)
	}

	switch key {
	case "data":
		r.data = value
	case "headers":
		r.headers = b.requestHeaders(value)
	case "unredirected_hdrs":
		r.unredirected = b.requestHeaders(value)
	case "full_url":
		r.url = value
	default:
		b.gap = errors.New("unresolved request mutation")
	}
}

func (r *requestState) sent() bundleValue {
	v := mergeBundleValue(r.url, mergeBundleValue(r.data, mergeBundleValue(r.headers, r.unredirected)))
	v.known, v.text = r.url.known, r.url.text

	return v
}

// Iterate the loop head until joining the back edge contributes no
// further data origins. Every pass consumes the ordinary analysis quota.
func (b *bundleAnalysis) evalLoop(p *bundleProgram, n *bundleNode, env map[string]bundleValue, depth int) bundleValue {
	for b.err == nil {
		before := make(map[string]bundleValue, len(env))
		if !copyBundleEntries(b, before, env) {
			break
		}

		v := b.evalBranch(p, n, env, depth)
		if !b.spend(len(env)) {
			break
		}

		changed := false

		for name, after := range env {
			if name == "*conditional-return*" {
				continue
			}

			prev := before[name]
			if !sameScalar(prev, after) {
				changed = true
				break
			}
		}

		if !changed {
			return v
		}
	}

	return bundleValue{}
}

func (b *bundleAnalysis) evalGuard(p *bundleProgram, n *bundleNode, env map[string]bundleValue, depth int) bundleValue {
	value := b.name(p, n.name, env)
	if value.known {
		if value.text == n.text {
			return b.eval(p, n.children[0], env, depth+1)
		}

		return b.eval(p, n.children[1], env, depth+1)
	}

	return b.evalBranch(p, n, env, depth)
}

// Follow known built-in bases. A user-defined hierarchy can match a
// differently named class, so an unknown ancestry requires both paths.
func exceptionBase(name string) string {
	switch name {
	case "PermissionError", "FileNotFoundError", "FileExistsError", "NotADirectoryError", "IsADirectoryError", "TimeoutError", "ConnectionError", "InterruptedError", "BlockingIOError", "ChildProcessError", "ProcessLookupError":
		return "OSError"
	case "KeyError", "IndexError":
		return "LookupError"
	case "UnicodeDecodeError", "UnicodeEncodeError", "UnicodeTranslateError":
		return "UnicodeError"
	case "UnicodeError":
		return "ValueError"
	case "NotImplementedError", "RecursionError":
		return "RuntimeError"
	case "OverflowError", "FloatingPointError", "ZeroDivisionError":
		return "ArithmeticError"
	case "ArithmeticError", "AssertionError", "AttributeError", "EOFError", "ImportError", "LookupError", "NameError", "OSError", "RuntimeError", "StopIteration", "SyntaxError", "TypeError", "ValueError":
		return "Exception"
	case "Exception", "KeyboardInterrupt", "SystemExit", "GeneratorExit":
		return "BaseException"
	}

	return ""
}

func exceptionMatch(raised string, test *bundleNode) (match, known bool) {
	if test == nil {
		return true, true
	}

	if test.kind == nodeArray {
		known = true

		for _, item := range test.children {
			matches, resolved := exceptionMatch(raised, item)
			if matches {
				return true, true
			}

			known = known && resolved
		}

		return false, known
	}

	if test.kind != nodeName {
		return false, false
	}

	for name := raised; name != ""; name = exceptionBase(name) {
		if name == test.name {
			return true, true
		}

		if name == "BaseException" {
			return false, exceptionBase(test.name) != ""
		}
	}

	return false, false
}

func (b *bundleAnalysis) pythonTry(p *bundleProgram, n *bundleNode, env map[string]bundleValue, depth int) bundleValue {
	outer := b.handler
	handler := &exceptionHandler{parent: outer}
	b.handler = handler
	v := b.eval(p, n.children[0], env, depth+1)

	handlers := n.children[1]
	if v.thrown {
		for _, clause := range handlers.children {
			match, known := exceptionMatch(handler.exception, clause.children[0])
			if match {
				v = b.eval(p, clause, env, depth+1)
				break
			}

			if known {
				continue
			}

			// A subclass can match a differently named base. Retain the
			// possible handler exit as well as the unhandled path.
			if result := b.eval(p, clause, env, depth+1); result.returned {
				b.recordExit(env, result)
			} else {
				b.gap = errors.New("exception handler match is unresolved")
			}
		}
	} else {
		b.eval(p, handlers, env, depth+1)

		if !v.thrown && !v.returned {
			v = b.eval(p, n.children[2], env, depth+1)
		}
	}

	b.handler = outer

	final := b.eval(p, n.children[3], env, depth+1)
	if final.returned || final.thrown {
		return final
	}

	if v.thrown && outer != nil {
		outer.value = mergeBundleValue(outer.value, handler.value)
		outer.exception = handler.exception
	}

	return v
}

func (b *bundleAnalysis) recordExit(local map[string]bundleValue, x bundleValue) {
	x.returned = false
	if earlier, ok := local["*conditional-return*"]; ok {
		x = b.joinReturn(earlier, x)
	}

	local["*conditional-return*"] = x

	if len(b.recursion) > 0 {
		frame := &b.recursion[len(b.recursion)-1]
		frame.exit, frame.hasExit = x, true
	}
}
