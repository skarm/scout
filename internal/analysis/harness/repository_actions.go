package harness

import (
	"encoding/hex"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/skarm/scout/internal/analysis/metadata"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
)

func (f *repoFile) actions(root *jsonconfig.Node) {
	if f.host == "github-action" {
		// Composite steps use the caller workspace. Metadata entry points
		// and github.action_path use the directory containing this file.
		f.root = f.worktree(f.name)
		if before, _, ok := strings.Cut("/"+f.name, "/.github/"); ok && before != "" {
			f.root = strings.TrimPrefix(before, "/")
		}

		runs := root.Get("runs")
		if runs == nil {
			f.invalid("missing_action_runs")
			return
		}

		for _, key := range []string{"main", "pre", "post", "image"} {
			if n := runs.Get(key); n != nil {
				i := f.entry(n, componentActionImplementation, key, "requires_caller", false)
				if i < 0 {
					return
				}

				if strings.HasPrefix(n.String, "docker://") {
					f.report.Entries[i].External = true
					continue
				}

				f.local(i, path.Dir(f.name), n.String, "implementation", "action_metadata")
			}
		}

		if runs.Get("main") == nil && runs.Get("image") == nil && runs.Get("steps") == nil {
			f.invalid("unsupported_action")
		}

		f.steps(runs.Get("steps"), "requires_caller", nil)

		return
	}

	if root.Get("on") == nil || len(root.GetOrEmpty("jobs").Members) == 0 {
		f.invalid("missing_events_or_jobs")
	}

	f.workflowEvents(root.Get("on"))

	f.workflowGlobals(root)

	for _, job := range root.GetOrEmpty("jobs").Members {
		v := job.Value
		f.selector = job.Key
		f.job(v)

		if u := v.Get("uses"); u != nil {
			f.uses(u, "reusable_workflow")
			continue
		}

		cwd := v.Get("defaults").Get("run").Get("working-directory")
		if cwd == nil {
			cwd = root.Get("defaults").Get("run").Get("working-directory")
		}

		f.steps(v.Get("steps"), "job_conditions", cwd)
	}

	f.selector = ""
	if n := root.Get("permissions"); n != nil {
		f.entry(n, componentPermissions, "workflow", "declared", true)
	}
}

func (f *repoFile) steps(n *jsonconfig.Node, condition string, cwd *jsonconfig.Node) {
	if n == nil && f.host == "github-action" {
		return
	}

	if n == nil || n.Kind != jsonconfig.KindArray {
		f.invalid("invalid_steps")
		return
	}

	job := f.selector
	for pos, s := range n.Elements {
		f.selector = identity(job, strconv.Itoa(pos))

		before := len(f.report.Entries)
		if u := s.Get("uses"); u != nil {
			f.uses(u, condition)
			f.stepFacts(before, s)

			continue
		}

		if r := s.Get("run"); r != nil {
			i := f.entry(r, componentStep, "run", condition, f.host != "github-action")

			dir := s.Get("working-directory")
			if dir == nil {
				dir = cwd
			}

			f.stepFacts(before, s)
			f.command(i, f.cwd(i, f.root, dir), r.String, nil)
		} else {
			f.invalid("unknown_step")
		}
	}

	f.selector = job
}

func (f *repoFile) uses(n *jsonconfig.Node, condition string) {
	name := n.String
	if strings.HasPrefix(name, "./") {
		i := f.entry(n, componentStep, "uses_local", condition, f.host != "github-action")
		if condition != "reusable_workflow" {
			name = path.Join(name, "action.yml")
		}

		f.local(i, f.root, name, "uses", "local_action")

		return
	}

	event := "external_revision_unknown"
	if _, rev, ok := strings.Cut(name, "@"); ok {
		event = "external_symbolic_revision"

		switch {
		case strings.HasPrefix(rev, "refs/heads/"):
			event = "external_branch"
		case strings.HasPrefix(rev, "refs/tags/"):
			event = "external_tag"
		}

		const fullCommitHexLength = 40

		if _, err := hex.DecodeString(rev); err == nil && len(rev) == fullCommitHexLength {
			event = "external_commit"
		}
	}

	i := f.entry(n, componentStep, event, condition, f.host != "github-action")
	if name == "" || strings.Contains(name, "${{") {
		f.gap(i, "invalid_action")
	}

	if i >= 0 {
		f.report.Entries[i].External = true
	}
}

func (f *repoFile) workflowEvents(n *jsonconfig.Node) {
	i := f.entry(n, componentWorkflow, "events", "workflow_filters", true)
	if i < 0 || n == nil {
		return
	}

	seen := map[string]bool{}
	event := func(name string) {
		switch name {
		case "workflow_dispatch", "workflow_call", "pull_request", "pull_request_target", "push", "schedule", "workflow_run", "release", "issue_comment", "merge_group":
		default:
			name = "other_event"
		}

		if !seen[name] {
			f.signal(i, name)
			seen[name] = true
		}
	}

	if n.Kind == jsonconfig.KindObject {
		for _, m := range n.Members {
			event(m.Key)

			for _, key := range []string{"paths", "paths-ignore", "branches", "branches-ignore", "tags", "tags-ignore", "types"} {
				if m.Value.Get(key) != nil && !seen[key] {
					f.signal(i, key)
					seen[key] = true
				}
			}
		}
	} else {
		for _, item := range repoList(n) {
			if item.Kind != jsonconfig.KindString || item.String == "" {
				f.gap(i, "invalid_workflow_event")
				return
			}

			event(item.String)
		}
	}

	if len(seen) == 0 {
		f.gap(i, "invalid_workflow_event")
	}
}

func (f *repoFile) signal(i int, value string) {
	if i >= 0 {
		e := &f.report.Entries[i]
		e.Signals = append(e.Signals, value)
	}
}

func (f *repoFile) job(v *jsonconfig.Node) {
	i := f.entry(v, componentJob, "job", "workflow_conditions", false)
	if i < 0 {
		return
	}

	for _, key := range []string{"needs", "environment", "runs-on", "strategy", "container", "services", "secrets", "defaults"} {
		if v.Get(key) != nil {
			f.signal(i, key)
		}
	}

	if n := v.Get("permissions"); n != nil {
		f.entry(n, componentPermissions, "job", "declared", true)
	}

	f.actionFacts(i, v)
}

func (f *repoFile) stepFacts(i int, n *jsonconfig.Node) {
	if i >= len(f.report.Entries) {
		return
	}

	f.report.Entries[i].Fingerprint = metadata.CanonicalHash(n)
	f.actionFacts(i, n)

	if n.Get("uses") != nil && n.Get("run") != nil {
		f.gap(i, "ambiguous_step")
	}
}

func (f *repoFile) actionFacts(i int, n *jsonconfig.Node) {
	if cond := n.Get("if"); cond != nil {
		f.signal(i, "conditional")

		if cond.Kind != jsonconfig.KindBool && (cond.Kind != jsonconfig.KindString || !supportedCondition(cond.String)) {
			f.gap(i, "unknown_workflow_condition")
		}
	}

	for _, key := range []string{"with", "env", "secrets", "run", "if"} {
		if hasSecretReference(n.Get(key)) {
			f.signal(i, "secret_reference")
			break
		}
	}
}

// Recognize a small condition grammar without expanding expressions or
// storing identifiers and literal operands.
func supportedCondition(s string) bool {
	const maxConditionBytes = 2 << 10

	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "${{") {
		if !strings.HasSuffix(s, "}}") {
			return false
		}

		s = strings.TrimSpace(s[3 : len(s)-2])
	}

	if s == "" || len(s) > maxConditionBytes {
		return false
	}

	for term := range strings.SplitSeq(s, "&&") {
		term = strings.TrimSpace(term)
		switch term {
		case "success()", "failure()", "always()", "cancelled()", "!cancelled()", "true", "false":
			continue
		}

		left, right, ok := strings.Cut(term, "==")
		if !ok {
			left, right, ok = strings.Cut(term, "!=")
		}

		if !ok {
			return false
		}

		switch strings.TrimSpace(left) {
		case "github.event_name", "github.ref", "github.ref_name", "github.actor", "github.repository", "runner.os":
		default:
			return false
		}

		right = strings.TrimSpace(right)
		if len(right) < 2 || right[0] != '\'' || right[len(right)-1] != '\'' || strings.ContainsAny(right[1:len(right)-1], "'\n\r") {
			return false
		}
	}

	return true
}

func hasSecretReference(n *jsonconfig.Node) bool {
	if n == nil {
		return false
	}

	s := strings.ToLower(n.String)
	if strings.Contains(s, "secrets.") || strings.Contains(s, "secrets[") {
		return true
	}

	for _, m := range n.Members {
		if hasSecretReference(m.Value) {
			return true
		}
	}

	return slices.ContainsFunc(n.Elements, hasSecretReference)
}

func (f *repoFile) workflowGlobals(root *jsonconfig.Node) {
	for _, key := range []string{"env", "defaults", "concurrency", "run-name"} {
		if n := root.Get(key); n != nil {
			i := f.entry(n, componentWorkflow, key, "declared", true)
			if hasSecretReference(n) {
				f.signal(i, "secret_reference")
			}
		}
	}
}
