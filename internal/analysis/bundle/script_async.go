package bundle

import (
	"errors"
	"strings"

	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/report"
)

func (b *bundleAnalysis) forwardExports(p *bundleProgram, n *scriptsyntax.Node) {
	module := b.scriptModuleSpecifier(p, n)
	for _, c := range n.Children {
		if c.Kind != scriptsyntax.KindExportClause {
			continue
		}

		if p.forwarding == nil {
			p.forwarding = map[string]bundleImport{}
		}

		for _, spec := range c.Children {
			if !b.step() {
				return
			}

			if spec.Kind != scriptsyntax.KindExportSpecifier {
				continue
			}

			name := scriptText(p, spec.Child(scriptsyntax.FieldName))

			alias := scriptText(p, spec.Child(scriptsyntax.FieldAlias))
			if alias == "" {
				alias = name
			}

			p.forwarding[alias] = bundleImport{module: module, symbol: name, local: strings.HasPrefix(module, ".")}
		}

		return
	}

	b.gap = errors.New("unresolved wildcard re-export")
}

func (b *bundleAnalysis) forwardValue(p *bundleProgram, imp bundleImport) bundleValue {
	if b.forwardDepth >= maxBundleCallDepth || p.forwardingActive[imp] || !b.step() {
		b.gap = errors.New("cyclic re-export")
		return bundleValue{}
	}

	b.forwardDepth++
	defer func() { b.forwardDepth-- }()

	if p.forwardingActive == nil {
		p.forwardingActive = map[bundleImport]bool{}
	}

	p.forwardingActive[imp] = true
	defer delete(p.forwardingActive, imp)

	return b.importValue(p, imp)
}

func (b *bundleAnalysis) commonWrite(p *bundleProgram, name, key string, value bundleValue, known, conditional bool) bool {
	if name == "module" && key != "exports" {
		return false
	}

	if conditional || !known || !p.initializing {
		b.gap = errors.New("dynamic module export")
		return true
	}

	if name == "module" {
		p.commonReplaced = true
		p.common = &value

		return true
	}

	if name == "exports" && p.commonReplaced {
		return true
	}

	if p.common == nil {
		p.common = &bundleValue{fields: map[string]bundleValue{}}
	}

	if p.common.fields == nil || len(p.common.fields) >= maxBundleBindings {
		b.gap = errors.New("unresolved module mutation")
		return true
	}

	p.common.fields[key] = value

	return true
}

func promiseMethod(name string) bool { return name == "then" || name == "catch" || name == "finally" }

func scriptAsync(n *scriptsyntax.Node) bool {
	for _, c := range n.Children {
		if c.Kind == "async" {
			return true
		}
	}

	return false
}

type promiseValue struct {
	failure  *bundleValue
	payload  bundleValue
	rejected bool
}

func mixedPromise(success, failure bundleValue) bundleValue {
	v := promised(success, false)
	v.promise = &promiseValue{payload: success, failure: &failure}

	return v
}

func promised(v bundleValue, rejected bool) bundleValue {
	if v.promise != nil && !rejected {
		return v
	}

	return bundleValue{promise: &promiseValue{payload: v, rejected: rejected}, secret: v.secret, remote: v.remote, remoteKind: v.remoteKind, refs: v.refs}
}

func (b *bundleAnalysis) promiseCall(callee bundleValue, args []bundleValue, depth int, ref report.SourceRef) (bundleValue, bool) {
	if callee.promise != nil && (callee.name == "then" || callee.name == "catch" || callee.name == "finally") {
		return b.continuation(callee, args, depth, ref), true
	}

	var input bundleValue
	if len(args) > 0 {
		input = args[0]
	}

	switch callee.name {
	case "Promise.resolve", "Promise.reject":
		return promised(input, callee.name == "Promise.reject"), true
	case "Promise.all", "Promise.allSettled", "Promise.race", "Promise.any":
		if input.items == nil {
			if input.trackedBinding() {
				b.gap = errors.New("unresolved promise iterable")
			}

			return promised(input, false), true
		}

		return b.promiseGroup(callee.name, input.items), true
	}

	return bundleValue{}, false
}

func (b *bundleAnalysis) promiseGroup(kind string, items []bundleValue) bundleValue {
	var result bundleValue
	if !b.spend(len(items)) {
		return result
	}

	all := kind == "Promise.all" || kind == "Promise.allSettled"
	if all {
		result.items = make([]bundleValue, 0, len(items))
	}

	var failedValues bundleValue

	failures, possible := 0, 0

	for _, item := range items {
		var alternative *bundleValue

		failed := item.promise != nil && item.promise.rejected
		if item.promise != nil {
			alternative = item.promise.failure
			if alternative != nil {
				possible++
				failedValues = mergeBundleValue(failedValues, *alternative)
			}

			item = item.promise.payload
		}

		if kind != "Promise.allSettled" && failed {
			failedValues = mergeBundleValue(failedValues, item)
			failures++

			continue
		}

		if kind == "Promise.allSettled" {
			item = settled(item, failed, alternative)
		}

		if all {
			result.items = append(result.items, item)
		}

		result = mergeBundleValue(result, item)
	}

	if possible > 0 && ((kind == "Promise.all" && failures == 0) || kind == "Promise.race" || kind == "Promise.any" && possible+failures == len(items)) {
		return mixedPromise(result, failedValues)
	}

	if failures > 0 {
		if kind == "Promise.all" || failures == len(items) {
			return promised(failedValues, true)
		}

		if kind == "Promise.race" {
			b.gap = errors.New("promise outcome is ambiguous")
			return mixedPromise(result, failedValues)
		}
	}

	return promised(result, false)
}

func (b *bundleAnalysis) continuation(callee bundleValue, args []bundleValue, depth int, ref report.SourceRef) bundleValue {
	state := callee.promise
	if state.failure != nil {
		callee.promise = &promiseValue{payload: state.payload}
		ok := b.continuation(callee, args, depth, ref)
		callee.promise = &promiseValue{payload: *state.failure, rejected: true}

		bad := b.continuation(callee, args, depth, ref)
		if ok.promise == nil || bad.promise == nil {
			return mergeBundleValue(ok, bad)
		}

		if ok.promise.rejected == bad.promise.rejected {
			return promised(mergeBundleValue(ok.promise.payload, bad.promise.payload), ok.promise.rejected)
		}

		if ok.promise.rejected {
			ok, bad = bad, ok
		}

		return mixedPromise(ok.promise.payload, bad.promise.payload)
	}

	index := 0

	if callee.name == "catch" && !state.rejected {
		return promised(state.payload, false)
	}

	if callee.name == "then" && state.rejected {
		index = 1
	}

	if index >= len(args) {
		return promised(state.payload, state.rejected)
	}

	cb := args[index]
	if cb.function == nil {
		if state.payload.trackedBinding() {
			b.gap = errors.New("unresolved promise callback")
		}

		return promised(state.payload, state.rejected)
	}

	params := []bundleValue{state.payload}
	if callee.name == "finally" {
		params = []bundleValue{}
	}

	v := b.callClosure(cb.function, params, cb.closure, depth+1)
	if callee.name == "finally" && !v.thrown && (v.promise == nil || !v.promise.rejected) {
		return promised(state.payload, state.rejected)
	}

	if (v.secret != nil || v.remote != nil) && len(v.refs) < maxBundleRelatedRefs {
		v.refs = append(append([]report.SourceRef{}, v.refs...), ref)
	}

	return promised(v, v.thrown)
}

func settled(item bundleValue, failed bool, alternative *bundleValue) bundleValue {
	key, status := "value", "fulfilled"
	if failed {
		key, status = "reason", "rejected"
	}

	item = bundleValue{fields: map[string]bundleValue{key: item, "status": {known: true, text: status}}, secret: item.secret, remote: item.remote, remoteKind: item.remoteKind, refs: item.refs}
	if alternative != nil {
		item.fields["reason"] = *alternative
		item.fields["status"] = bundleValue{}
		item = mergeBundleValue(item, *alternative)
	}

	return item
}
