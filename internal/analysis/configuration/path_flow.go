package configuration

import (
	"maps"
	"slices"
	"strings"

	"github.com/skarm/scout/report"
)

type pathGuard struct {
	test, subject *jsNode
	name          string
	value         string
	ref           report.SourceRef
}

func (x *fsTrace) combine(values ...string) string {
	var out []string

	for _, value := range values {
		for part := range strings.SplitSeq(value, ",") {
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

	if strings.Contains(value, "#") {
		value = x.combine(unprojected(value))
	}

	for id := range strings.SplitSeq(value, ",") {
		if id == "" || id == "*" || strings.HasPrefix(id, "?@") {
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

func (x *fsTrace) handle(v string) bool {
	return strings.HasPrefix(v, "@") || strings.Contains(v, ",@") || strings.Contains(v, "?@")
}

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
	f.observeParse(n)
	f.condition(n)
	test := n.Child("condition")
	f.eval(test)

	if take, known := f.strictCondition(test); known {
		f.knownBranch(n, test, take)
		return ""
	}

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

	if test != nil && containsThrow(n.Child("consequence")) && n.Child("alternative") == nil {
		f.guards = guards
		f.guardSubjects(test)
	}

	return ""
}

func (f *frame) checks(op *report.FileAccess, value string, n *jsNode, index int) {
	args := jsArgs(n.Child("arguments"))
	if index >= len(args) || args[index].Kind != "identifier" {
		return
	}

	for _, check := range f.guards {
		f.validateCheck(op, n, args[index], check, value, index)
	}
}

func (f *frame) openCallback(n *jsNode, args []*jsNode, values []string) string {
	cb := f.s.resolve(args[len(args)-1])
	if cb == nil || cb.Child("body") == nil {
		f.cause(n, "open_callback")
		return f.access(n, "open", values)
	}

	fd := f.access(n, "open", values)
	f.callbackCall(n, f.s, cb, []string{"", fd})

	return ""
}

// Only use exact string literals passed at this call. Never specialize a
// synthetic callback, a spread position, or a binding with any writes.
func (f *frame) literalArgument(n *jsNode) (string, bool) {
	if n == nil || n.Kind != "string" || n.Invalid || n.End-n.Start > 256 {
		return "", false
	}

	raw := f.s.text(n)
	if len(raw) < 2 || strings.Contains(raw, "\\") {
		return "", false
	}

	return raw[1 : len(raw)-1], true
}

func (f *frame) strictOperand(n *jsNode) (string, bool) {
	if n == nil || n.Kind != "identifier" {
		return f.literalArgument(n)
	}

	sc := f.s.owner(n)
	if sc == nil || sc.boundary != f.function || f.caller == nil || len(sc.changed[f.s.text(n)]) > 0 {
		return "", false
	}

	param := sc.values[f.s.text(n)]
	if param == nil || param.Kind != "required_parameter" || param.Child("pattern") == nil || param.Child("pattern").Kind != "identifier" {
		return "", false
	}

	for i, raw := range jsArgs(f.function.Child("parameters")) {
		if i >= f.explicitCount {
			break
		}

		if raw == param {
			return f.caller.literalArgument(f.direct[i])
		}
	}

	return "", false
}

func (f *frame) strictCondition(n *jsNode) (bool, bool) {
	if n != nil && n.Kind == "parenthesized_expression" {
		n = firstJS(n)
	}

	if f.s.indirectBindings || n == nil || n.Kind != "binary_expression" || n.Invalid {
		return false, false
	}

	op := f.s.text(n.Child("operator"))
	if op != "===" && op != "!==" {
		return false, false
	}

	a, ok := f.strictOperand(n.Child("left"))
	b, other := f.strictOperand(n.Child("right"))

	return (a == b) == (op == "==="), ok && other
}

func (f *frame) knownBranch(n, test *jsNode, take bool) {
	conditions, negated := f.conditions, f.negated
	if len(conditions) < 12 {
		f.conditions = append(f.conditions, f.s.ref(test))
		f.negated = append(f.negated, !take)
	}

	branch := n.Child("consequence")
	if !take {
		branch = n.Child("alternative")
	}

	f.eval(branch)
	f.conditions, f.negated = conditions, negated
}
