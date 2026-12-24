package skillworkflow

import (
	"path"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/internal/syntax/source"
	"github.com/skarm/scout/report"
)

// Only carry literal assignments and a captured configuration through straight-line
// setup. Unknown calls, rebinding and control flow end the proof.
func (a WriteCheck) pythonWrite(module *frontend.Node, text, root string, refs []Reference) (source.Span, *report.SourceRef) {
	body := module.List(frontend.Body)
	if pythonCodingCookie(text) || !pythonConsumerLayout(text, body) {
		return source.Span{}, nil
	}

	imports := map[string]bool{}

	var (
		configName string
		config     document.File
		unit       document.Unit
	)

	for _, stmt := range body {
		switch stmt.Kind() {
		case frontend.ImportFrom, frontend.Import:
			if !writeImport(stmt, imports) {
				return source.Span{}, nil
			}
		case frontend.Assign:
			targets := stmt.List(frontend.Targets)
			if len(targets) != 1 || targets[0].Kind() != frontend.Name {
				return source.Span{}, nil
			}

			name := targets[0].String(frontend.ID)
			if name == "Path" || name == "json" || name == "tomllib" || name == configName {
				return source.Span{}, nil
			}

			value := stmt.Child(frontend.FieldValue)
			if value.Kind() == frontend.Constant {
				continue
			}

			var ok bool

			config, unit, ok = a.readConfig(root, refs, imports, value)
			if !ok {
				return source.Span{}, nil
			}

			configName = name
		case frontend.If:
			return guardedWrite(stmt, configName, config, unit)
		default:
			return pathWrite(stmt, imports["Path"]), nil
		}
	}

	return source.Span{}, nil
}

func guardedWrite(stmt *frontend.Node, name string, config document.File, unit document.Unit) (source.Span, *report.SourceRef) {
	branch := stmt.List(frontend.Body)

	tree, ok := unit.Tree.(parse.JSONTree)
	if !ok || name == "" || len(branch) != 1 || len(stmt.List(frontend.Orelse)) != 0 {
		return source.Span{}, nil
	}

	condition := enabledValue(tree.Root, name, stmt.Child(frontend.Test))
	if condition == nil {
		return source.Span{}, nil
	}

	evidence := writeRef(config, unit, condition.Span)
	if evidence == nil {
		return source.Span{}, nil
	}

	return pathWrite(branch[0], true), evidence
}

func writeImport(stmt *frontend.Node, imports map[string]bool) bool {
	for _, item := range stmt.List(frontend.Names) {
		name := item.String(frontend.FieldName)
		if item.String(frontend.Asname) != "" {
			return false
		}

		if stmt.Kind() == frontend.ImportFrom {
			level, _ := stmt.Field(frontend.Level).Integer()
			if level != 0 || stmt.String(frontend.FieldModule) != "pathlib" || name != "Path" {
				return false
			}
		} else if name != "json" && name != "tomllib" {
			return false
		}

		imports[name] = true
	}

	return true
}

func pathCall(call *frontend.Node, method string) string {
	member := call.Child(frontend.Func)
	receiver := member.Child(frontend.FieldValue)

	ctor := receiver.Child(frontend.Func)
	if call.Kind() != frontend.Call || member.Kind() != frontend.Attribute || member.String(frontend.Attr) != method ||
		ctor.Kind() != frontend.Name || ctor.String(frontend.ID) != "Path" {
		return ""
	}

	arg := pythonArgument(receiver)
	if arg.Kind() != frontend.Constant {
		return ""
	}

	return arg.String(frontend.FieldValue)
}

func pathWrite(stmt *frontend.Node, imported bool) source.Span {
	call := stmt.Child(frontend.FieldValue)
	if !imported || stmt.Kind() != frontend.Expr || len(call.List(frontend.Args)) != 1 {
		return source.Span{}
	}

	if pathCall(call, "write_text") == "" && pathCall(call, "write_bytes") == "" {
		return source.Span{}
	}

	return source.Span{Start: call.Start, End: call.End}
}

func (a WriteCheck) readConfig(root string, refs []Reference, imports map[string]bool, load *frontend.Node) (document.File, document.Unit, bool) {
	name := strings.TrimPrefix(pathCall(pythonArgument(load), "read_text"), "./")

	var lang, pkg string

	switch path.Ext(name) {
	case ".json":
		lang, pkg = language.JSON, "json"
	case ".toml":
		lang, pkg = language.TOML, "tomllib"
	default:
		return document.File{}, document.Unit{}, false
	}

	if !imports["Path"] || !imports[pkg] || !pythonMember(load.Child(frontend.Func), pkg, "loads") {
		return document.File{}, document.Unit{}, false
	}

	for _, ref := range refs {
		if ref.Path == name {
			d, ok := a.linked(root, name)
			if !ok {
				break
			}

			unit, _ := d.UnitAt(lang, "file", source.Span{})
			_, parsed := unit.Tree.(parse.JSONTree)

			return d, unit, parsed && unit.Status == report.UnitParsedLimited
		}
	}

	return document.File{}, document.Unit{}, false
}

// Evaluate only a boolean key or an exact string comparison, never generic truthiness.
func enabledValue(root *jsonconfig.Node, binding string, test *frontend.Node) *jsonconfig.Node {
	expr := test
	if test.Kind() == frontend.Compare {
		expr = test.Child(frontend.Left)
	}

	var keys []string

	for expr.Kind() == frontend.Subscript {
		key, ok := expr.Child(frontend.Slice).Field(frontend.FieldValue).Text()
		if !ok {
			return nil
		}

		keys = append(keys, key)
		expr = expr.Child(frontend.FieldValue)
	}

	if len(keys) == 0 || expr.Kind() != frontend.Name || expr.String(frontend.ID) != binding {
		return nil
	}

	for _, key := range slices.Backward(keys) {
		root = root.Get(key)
	}

	if root == nil {
		return nil
	}

	if test.Kind() == frontend.Compare {
		want, ok := test.Child(frontend.Right).Field(frontend.FieldValue).Text()
		if !ok || test.String(frontend.Op) != "==" || root.Kind != jsonconfig.KindString || root.String != want {
			return nil
		}
	} else if root.Kind != jsonconfig.KindBool || !root.Bool {
		return nil
	}

	return root
}
