package report

import (
	"errors"
	"slices"
)

// SharedRepositoryTargets preserves graph order and counts distinct
// declarations, even if a command refers to one file more than once.
func SharedRepositoryTargets(g ComponentGraph) []RepositoryGroup {
	incoming := map[string][]string{}
	seen := map[[2]string]bool{}

	for _, edge := range g.Edges {
		k := [2]string{edge.From, edge.To}
		if !seen[k] {
			incoming[edge.To] = append(incoming[edge.To], edge.From)
			seen[k] = true
		}
	}

	var out []RepositoryGroup

	for _, n := range g.Components {
		if parents := incoming[n.ID]; n.Kind == "local_file" && len(parents) > 1 {
			out = append(out, RepositoryGroup{n.ID, parents})
		}
	}

	return out
}

func validateRepositoryBindings(a Analysis, files map[string]File) error {
	r := a.Repository
	if !slices.EqualFunc(r.Groups, SharedRepositoryTargets(a.Components), func(x, y RepositoryGroup) bool { return x.TargetID == y.TargetID && slices.Equal(x.Sources, y.Sources) }) {
		return errors.New("shared target binding mismatch")
	}

	p := a.Inspection.Repository
	if p.Pack == "" {
		if len(r.Matches) > 0 || p.PackExpires != 0 || p.Publisher != "" || p.PackVersion != 0 || p.KeySHA256 != "" {
			return errors.New("unbound repository policy")
		}
	} else if len(p.Pack) != 64 || p.Publisher == "" || p.PackVersion <= 0 || p.PackExpires <= 0 || len(p.KeySHA256) != 64 {
		return errors.New("invalid policy identity")
	}

	nodes := map[string]Component{}
	for _, n := range a.Components.Components {
		nodes[n.ID] = n
	}

	for _, m := range r.Matches {
		if m.ID == "" || files[m.Path].Path == "" || m.ComponentID != "" && nodes[m.ComponentID].Path != m.Path || m.ExceptionID != "" && (p.Project == "" || m.ExceptionUntil <= 0) {
			return errors.New("unbound indicator match")
		}
	}

	for _, e := range a.Components.Edges {
		if n := nodes[e.From]; n.Source == nil || e.Source == nil || *n.Source != *e.Source || e.Basis == "" || n.Activation != e.Activation {
			return errors.New("inconsistent repository source")
		}
	}

	if err := validateReferenceTasks(a, nodes); err != nil {
		return err
	}

	return validateStaticDeclarations(a, nodes)
}

// Resolution is one-to-one in both directions. Dropping an edge together
// with its reference must not turn a completed obligation into a no-op.
func validateReferenceTasks(a Analysis, nodes map[string]Component) error {
	pending := map[string]ComponentReference{}
	targets := map[string]bool{}

	for _, ref := range a.Components.References {
		from, to := nodes[ref.ComponentID], nodes[ref.TargetID]
		if from.Kind == "local_file" || ref.Kind == "depends_on" && to.Kind != "task" || ref.Kind != "depends_on" && to.Kind != "local_file" {
			return errors.New("invalid repository reference endpoints")
		}

		pending[ref.ID] = ref
		targets[ref.TargetID] = true
	}

	for _, task := range a.Validation.Tasks {
		if task.Kind != "reference_resolution" {
			continue
		}

		ref, ok := pending[task.ReferenceID]
		if !ok || !task.Required || task.Version != "1" || ref.Source == nil || task.ComponentID != ref.ComponentID || task.Path != ref.Source.Path || task.InputSHA256 != ref.Source.SHA256 {
			return errors.New("unbound repository resolution task")
		}

		delete(pending, ref.ID)
	}

	if len(pending) > 0 {
		return errors.New("missing repository resolution task")
	}

	for _, n := range nodes {
		if n.Kind == "local_file" && !targets[n.ID] {
			return errors.New("unreferenced repository file node")
		}
	}

	return nil
}

func validateStaticDeclarations(a Analysis, nodes map[string]Component) error {
	versions := map[string]AnalysisTask{}

	for _, t := range a.Validation.Tasks {
		switch t.Kind {
		case "repository_inventory", "repository_correlation", "static_declaration":
			if t.Version != RepositoryVersion || !t.Required {
				return errors.New("invalid static task")
			}

			if t.Kind == "repository_inventory" && t.InputSHA256 != a.Repository.IndexSHA256 {
				return errors.New("inconsistent inventory task")
			}

			if t.Kind == "static_declaration" {
				versions[t.ComponentID] = t
			}
		}
	}

	keys := map[string]bool{}

	for _, e := range a.Repository.Entries {
		n, t := nodes[e.ID], versions[e.ID]
		if n.Kind == "local_file" || t.Path != n.Path || n.Source == nil || t.InputSHA256 != n.Source.SHA256 || e.Condition != n.Activation || keys[e.Key] || e.Event == "" {
			return errors.New("inconsistent static declaration")
		}

		keys[e.Key] = true
	}

	if len(versions) != len(keys) {
		return errors.New("unaccounted static task")
	}

	return nil
}
