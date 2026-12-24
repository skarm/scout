package configuration

// A race can pass through a known fulfillment type only if every other
// participant provably cannot fulfill. The resolver must never be read,
// including by aliases, nested closures or direct eval.
func (s *script) raceResult(expr, fn, call *jsNode) string {
	if expr == nil || expr.Kind != "await_expression" {
		return ""
	}

	var race *jsNode

	for _, c := range expr.Children {
		if c.Kind == "call_expression" {
			race = c
		}
	}

	if race == nil {
		return ""
	}

	callee := race.Child("function")
	if callee == nil || s.text(callee.Child("property")) != "race" {
		return ""
	}

	obj := callee.Child("object")
	if s.builtinGlobal(obj) != "Promise" || s.overridden(obj, "race") || s.overridden(obj, "resolve") || s.mutations["then"] || s.mutations["*"] || s.mutations["prototype:*"] || s.mutations["prototype:then"] {
		return ""
	}

	args := jsArgs(race.Child("arguments"))
	if len(args) != 1 || args[0].Kind != "array" {
		return ""
	}

	source := s.raceSource(fn, call, expr, args[0])
	if source == nil {
		return ""
	}

	module, _ := s.readBinding(source.Child("function"))
	if module != "fs/promises" {
		return ""
	}

	return s.fileReadType(source, true)
}

func (s *script) rejectOnly(v *jsNode) bool {
	if s.builtinGlobal(v.Child("constructor")) != "Promise" {
		return false
	}

	a := jsArgs(v.Child("arguments"))
	if len(a) != 1 || a[0].Kind != "arrow_function" {
		return false
	}

	p := s.readParameters(a[0])
	if p == nil {
		return false
	}

	name := s.text(p[0])

	stack := []*jsNode{a[0].Child("body")}
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		if n == nil || !s.step() || n.Kind == "ERROR" {
			return false
		}

		if n.Kind == "identifier" || n.Kind == "shorthand_property_identifier" {
			if text := s.text(n); text == name || text == "eval" {
				return false
			}
		}

		stack = append(stack, n.Children...)
	}

	return true
}

func (s *script) raceSource(fn, call, expr, array *jsNode) *jsNode {
	params := jsArgs(fn.Child("parameters"))
	actual := directArguments(jsArgs(call.Child("arguments")))
	slot := -1
	needItem := true

	for _, item := range array.Children {
		switch item.Kind {
		case "[", "]", "comment":
			continue
		case ",":
			if needItem {
				return nil
			}

			needItem = true

			continue
		}

		needItem = false

		if item == nil || item.Kind != "identifier" {
			return nil
		}

		owner := s.owner(item)
		if owner == nil || len(owner.changed[s.text(item)]) != 0 {
			return nil
		}

		v := owner.values[s.text(item)]
		if v == nil || s.overridden(item, "then") || s.overridden(item, "constructor") {
			return nil
		}

		if v.Kind == "new_expression" && v.End < expr.Start && s.rejectOnly(v) {
			continue
		}

		i := 0
		for i < len(params) && params[i] != v {
			i++
		}

		if i >= len(params) || i >= len(actual) || slot >= 0 || v.Child("value") != nil || v.Child("pattern") == nil || v.Child("pattern").Kind != "identifier" {
			return nil
		}

		slot = i
	}

	if slot < 0 || actual[slot].Kind != "call_expression" {
		return nil
	}

	return actual[slot]
}
