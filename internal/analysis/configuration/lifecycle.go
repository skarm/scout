package configuration

import (
	"slices"
	"strings"

	"github.com/skarm/scout/report"
)

func (x *fsTrace) directoryOrigin() string {
	x.cwdReads++
	return x.cwd
}

func (f *frame) lifecycle(n *jsNode, op *report.FileAccess, values []string) {
	op.Recovery = f.recovery
	op.Cleanup = f.cleanup
	op.Conditions = slices.Clone(f.conditions)
	op.Negated = slices.Clone(f.negated)

	x := f.x
	if op.Descriptor == nil {
		op.DirectoryChanges = slices.Clone(x.directories)
	}

	if op.Operation == "chdir" {
		x.cwd = x.combine(x.cwd, strings.Join(op.Sources, ","))
	}

	if op.Operation == "chdir" && !slices.Contains(x.directories, op.Location) {
		x.directories = append(x.directories, op.Location)
	}

	if op.Operation == "open" {
		args := jsArgs(n.Child("arguments"))
		if len(args) > 1 && args[1].Kind == "string" {
			op.OpenAccess = openFlags(f.s.key(args[1]))
		}
	}

	if len(values) == 0 {
		return
	}

	for id := range strings.SplitSeq(values[0], ",") {
		id = strings.TrimPrefix(id, "?")
		if _, ok := x.opened[id]; !ok {
			continue
		}

		op.PriorClose = append(op.PriorClose, x.closed[id]...)
		if op.Operation == "close" {
			if x.closed == nil {
				x.closed = map[string][]report.SourceRef{}
			}

			if !slices.Contains(x.closed[id], op.Location) {
				x.closed[id] = append(x.closed[id], op.Location)
			}
		}
	}
}

func openFlags(flags string) string {
	switch flags {
	case "r", "rs", "sr":
		return "read"
	case "w", "wx", "xw", "a", "ax", "xa", "as", "sa":
		return "write"
	case "r+", "rs+", "sr+", "w+", "wx+", "xw+", "a+", "ax+", "xa+", "as+", "sa+":
		return "read_write"
	}

	return ""
}

func (f *frame) processOrHandle(n, receiver *jsNode, method string, values []string) (string, bool) {
	s := f.s
	if s.builtinGlobal(receiver) == "process" {
		if (method == "chdir" || method == "cwd") && (s.overridden(receiver, method) || method == "cwd" && s.sharedMutations().cwd) {
			f.cause(n, "possible_process_override")
		}

		if method == "chdir" {
			return f.access(n, method, values), true
		}

		if method == "cwd" {
			return f.x.directoryOrigin(), true
		}
	}

	if receiver.Kind == "identifier" && isHandleOperation(method) && f.x.handle(f.vars[s.text(receiver)]) {
		return f.recordAccess(n, method, []string{f.vars[s.text(receiver)]}, receiver), true
	}

	return "", false
}

type lifecycle struct {
	closed map[string][]report.SourceRef
	dirs   []report.SourceRef
	cwd    string
}

func (x *fsTrace) forkLifecycle() lifecycle {
	state := lifecycle{map[string][]report.SourceRef{}, slices.Clone(x.directories), x.cwd}
	for id, v := range x.closed {
		state.closed[id] = slices.Clone(v)
	}

	return state
}

func (x *fsTrace) restoreLifecycle(s lifecycle) {
	x.closed, x.directories, x.cwd = s.closed, s.dirs, s.cwd
}

func (x *fsTrace) joinLifecycle(s lifecycle) {
	x.cwd = x.combine(x.cwd, s.cwd)
	for _, d := range s.dirs {
		if !slices.Contains(x.directories, d) {
			x.directories = append(x.directories, d)
		}
	}

	if len(s.closed) != 0 && x.closed == nil {
		x.closed = map[string][]report.SourceRef{}
	}

	for id, refs := range s.closed {
		for _, r := range refs {
			if !slices.Contains(x.closed[id], r) {
				x.closed[id] = append(x.closed[id], r)
			}
		}
	}
}
