package configuration

import (
	"slices"

	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/report"
)

func runtimeFacts(op report.FileAccess) []string {
	facts := []string{"os_permissions", "filesystem_state"}

	if len(op.PriorClose) > 0 {
		facts = append(facts, "prior_close_outcome")
	}

	if op.Descriptor != nil {
		return append(facts, "descriptor_lifetime")
	}

	if op.WholeSource || op.WholeDestination || len(op.Sources)+len(op.Destinations) > 0 {
		facts = append(facts, "input_values")
	}

	facts = append(facts, "path_resolution", "process_cwd")
	if len(op.DirectoryChanges) > 0 {
		facts = append(facts, "cwd_transition")
	}

	if op.Operation == "open" && op.OpenAccess == "" {
		facts = append(facts, "open_flags")
	}

	return facts
}

func (f *frame) invalidate(n *jsNode) {
	if n == nil || n.Kind != "identifier" {
		f.guards = nil
		return
	}

	for _, check := range f.guards {
		if f.s.text(n) == check.name {
			f.guards = nil
			return
		}
	}
}

func (f *frame) guardSubjects(test *jsNode) {
	todo := []*jsNode{test}

	seen := map[*jsNode]bool{}
	for len(todo) > 0 && len(seen) < 32 && len(f.guards) < 32 {
		n := todo[len(todo)-1]
		todo = todo[:len(todo)-1]

		if n == nil || seen[n] {
			continue
		}

		seen[n] = true
		switch n.Kind {
		case "parenthesized_expression", "unary_expression", "binary_expression":
			todo = append(todo, n.Children...)
		case "call_expression":
			todo = append(todo, jsArgs(n.Child("arguments"))...)
		case "identifier":
			name := f.s.text(n)

			f.guards = append(f.guards, pathGuard{test: test, subject: n, name: name, value: f.vars[name], ref: f.s.ref(test)})
			if sc := f.s.owner(n); sc != nil && len(sc.changed[name]) == 0 {
				todo = append(todo, sc.values[name])
			}
		}
	}
}

func (f *frame) validateCheck(op *report.FileAccess, n, arg *jsNode, check pathGuard, value string, index int) {
	s := f.s
	if check.name != s.text(arg) || check.value != value || s.owner(arg) != s.owner(check.subject) {
		return
	}

	if s.flow == nil {
		s.flow = scriptsyntax.NewFlow(s.root, s.step)
		s.resolving = map[*jsNode]bool{}
	}

	relation := "derived"
	if check.subject.Start >= check.test.Start && check.subject.End <= check.test.End {
		relation = "direct"
	}

	if relation == "derived" {
		if sc := s.owner(arg); sc == nil || len(sc.changed[check.name]) > 0 {
			return
		}
	}

	proof := report.PathCheck{Test: check.ref, Argument: index, Relation: relation, Dominates: s.flow.Dominates(check.test, n) && s.flow.Dominates(check.subject, n)}
	if !slices.Contains(op.Validations, proof) {
		op.Validations = append(op.Validations, proof)
	}

	if proof.Dominates && relation == "direct" && !slices.Contains(op.Guards, check.ref) {
		op.Guards = append(op.Guards, check.ref)
	}
}
