package configuration

import (
	"maps"
	"slices"
	"strings"

	"github.com/skarm/scout/report"
)

type pathGuard struct {
	name  string
	value string
	ref   report.SourceRef
}

func (x *fsTrace) combine(values ...string) string {
	var out []string

	for _, value := range values {
		for _, part := range strings.Split(value, ",") {
			if part == "" || slices.Contains(out, part) {
				continue
			}

			if len(out) == 32 {
				x.frame.cause(x.site, "origin_limit")
				break
			}

			out = append(out, part)
		}
	}

	slices.Sort(out)

	return strings.Join(out, ",")
}

func (x *fsTrace) sources(value string) ([]string, string, *report.SourceRef) {
	var (
		ids    []string
		handle *report.SourceRef
	)

	count := 0

	for _, id := range strings.Split(value, ",") {
		if id == "" || id == "*" {
			continue
		}

		if ref, ok := x.opened[id]; ok {
			count++
			handle = &ref

			continue
		}

		ids = append(ids, id)
	}

	if count > 1 {
		x.frame.cause(x.site, "multiple_descriptors")

		handle = nil
	}

	if len(ids) == 1 {
		return ids, ids[0], handle
	}

	return ids, "", handle
}
func (x *fsTrace) handle(v string) bool { return strings.Contains(v, "@") }
func isHandleOperation(m string) bool {
	switch m {
	case "readv", "writev", "close", "utimes", "chown", "sync", "datasync", "createReadStream", "createWriteStream", "read", "write", "readFile", "writeFile", "stat", "truncate", "chmod", "appendFile":
		return true
	}

	return false
}

func preservesText(m string) bool {
	switch m {
	case "normalize", "trim", "replace", "replaceAll", "toLowerCase", "toUpperCase", "slice", "substring", "split", "join":
		return true
	}

	return false
}

func accessMode(m string) string {
	switch m {
	case "readv", "read", "readFile", "readdir", "readlink", "createReadStream", "opendir":
		return "read"
	case "writev", "write", "writeFile", "appendFile", "truncate", "ftruncate", "createWriteStream", "mkdir":
		return "write"
	case "rename", "link", "symlink", "cp", "copyFile":
		return "transfer"
	case "unlink", "rmdir", "rm":
		return "delete"
	case "open":
		return "flags_dependent"
	case "close":
		return "release"
	case "chdir":
		return "working_directory"
	case "utimes", "futimes":
		return "metadata_write"
	case "chmod", "chown", "fchmod", "fchown":
		return "permissions"
	default:
		return "metadata"
	}
}

func (f *frame) branch(n *jsNode) string {
	f.condition(n)
	test := n.Child("condition")
	v := f.eval(test)
	before := maps.Clone(f.vars)
	guards := f.guards

	var fields map[string]string
	if f.instance != nil {
		fields = maps.Clone(f.instance.fields)
	}

	conditions := f.conditions

	negated := f.negated
	if test != nil && len(conditions) < 12 {
		f.conditions = append(f.conditions, f.s.ref(test))
		f.negated = append(f.negated, false)
	}

	saved := f.x.forkLifecycle()
	f.eval(n.Child("consequence"))
	yesLife := f.x.forkLifecycle()
	f.x.restoreLifecycle(saved)

	var yesFields map[string]string
	if f.instance != nil {
		yesFields = f.instance.fields
		f.instance.fields = fields
	}

	yes := f.vars
	f.vars = before

	f.guards = guards
	if len(f.negated) > len(negated) {
		f.negated[len(negated)] = true
	}

	f.eval(n.Child("alternative"))
	f.x.joinLifecycle(yesLife)
	f.negated = negated
	f.conditions = conditions

	if f.instance != nil {
		for k, val := range yesFields {
			f.instance.fields[k] = f.x.combine(f.instance.fields[k], val)
		}
	}

	f.guards = nil
	for k, val := range yes {
		f.vars[k] = f.x.combine(f.vars[k], val)
	}

	if test != nil && containsThrow(n.Child("consequence")) && v != "" && len(f.guards) < 32 {
		expr := test
		for expr != nil && expr.Kind == "parenthesized_expression" {
			expr = firstJS(expr)
		}

		if expr != nil && expr.Kind == "unary_expression" {
			expr = expr.Child("argument")
		}

		if expr != nil && expr.Kind == "identifier" && n.Child("alternative") == nil {
			f.guards = append(f.guards, pathGuard{f.s.text(expr), v, f.s.ref(test)})
		}
	}

	return ""
}

func (f *frame) checks(op *report.FileAccess, value string, n *jsNode, index int) {
	args := jsArgs(n.Child("arguments"))
	if index >= len(args) || args[index].Kind != "identifier" {
		return
	}

	for _, check := range f.guards {
		if check.name == f.s.text(args[index]) && check.value == value && !slices.Contains(op.Guards, check.ref) {
			op.Guards = append(op.Guards, check.ref)
		}
	}
}

func (f *frame) openCallback(n *jsNode, args []*jsNode, values []string) string {
	cb := f.s.resolve(args[len(args)-1])
	if cb == nil || cb.Child("body") == nil {
		f.cause(n, "open_callback")
		return f.access(n, "open", values)
	}

	fd := f.access(n, "open", values)
	f.follow(n, f.s, cb, []string{"", fd})

	return ""
}
