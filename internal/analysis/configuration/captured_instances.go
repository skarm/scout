package configuration

import (
	"slices"

	"github.com/skarm/scout/report"
)

// Resolve allocations in the caller's module, but evaluate method arguments
// in the handler. A captured default is still evaluated by frame.object.
func (f *frame) factoryReceiver(call *jsNode, site factorySite, slot int, method string, values []string) string {
	route := *f
	route.via = slices.Concat(f.via, []report.SourceRef{site.caller.ref(site.node)})
	owner := &frame{s: site.caller, x: f.x, vars: map[string]string{}, callbacks: map[callbackBinding]callback{}, instances: f.instances, via: route.via}

	args := directArguments(jsArgs(site.node.Child("arguments")))
	if slot >= len(args) {
		return route.forward(call, callback{unknown: true}, values, explicitArguments(call))
	}

	choices := site.caller.choices(args[slot])
	cb := callback{unknown: choices.unknown}

	var result string

	for _, candidate := range choices.nodes {
		if f.x.left <= 0 {
			break
		}

		f.x.left--

		switch candidate.Kind {
		case "new_expression":
			kind := owner.s.builtinType(candidate)
			if (kind == "set" || kind == "map") && standardMethod(kind, method) && !owner.s.methodChanged(candidate, kind, method) {
				switch method {
				case "add", "set", "delete", "clear":
					// The allocation belongs to the caller, the operation to the handler.
					allocation := owner.s.ref(candidate)
					route.effectAt(call, call.Child("function").Child("object"), "collection", "instance", method, values, &allocation)
				}

				result = f.x.combine(result, f.x.combine(values...))

				continue
			}

			obj := owner.construct(candidate)
			if obj == nil {
				route.cause(call, "method_target")

				result = f.x.combine(result, f.x.combine(values...))

				continue
			}

			result = f.x.combine(result, route.method(obj, call, method, values))
		case "object":
			cb = cb.merge(owner.objectArgument(candidate).field(method))
		default:
			cb.unknown = true
		}
	}

	return f.x.combine(result, route.forward(call, cb, values, explicitArguments(call)))
}
