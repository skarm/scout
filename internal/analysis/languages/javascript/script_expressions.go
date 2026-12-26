package javascript

import (
	"encoding/base64"
	"path"
	"strings"

	"github.com/skarm/scout/internal/analysis/check"
	"github.com/skarm/scout/internal/analysis/languages/literals"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/internal/syntax/sqlsyntax"
)

func scriptLiteral(text string) (string, bool) {
	if len(text) > maxStringBytes {
		return "", false
	}

	return scriptsyntax.Literal(text)
}

func (w *scriptWalk) expr(n *scriptsyntax.Node, s *scriptScope, depth int) scriptValue {
	return w.expression(n, s, depth, false)
}

// An object spread contributes options to its enclosing object. Defer
// reporting until that object has applied all subsequent properties.
func (w *scriptWalk) expression(n *scriptsyntax.Node, s *scriptScope, depth int, spread bool) scriptValue {
	if n == nil || !w.charge(depth) {
		return scriptValue{}
	}

	switch n.Kind {
	case scriptsyntax.KindClassDeclaration, scriptsyntax.KindClass:
		return w.classExpression(n, s, depth)
	case scriptsyntax.KindIdentifier, scriptsyntax.KindShorthandPropertyIdentifier:
		if v, ok := s.get(w.text(n)); ok {
			return v
		}

		return scriptValue{name: w.text(n), unresolvedSource: true}
	case scriptsyntax.KindString:
		text, ok := scriptLiteral(w.text(n))
		return scriptValue{text: text, known: ok, stringValue: true}
	case scriptsyntax.KindNumber, scriptsyntax.KindTrue, scriptsyntax.KindFalse, scriptsyntax.KindNull:
		return scriptValue{text: w.text(n), known: true, valueType: scriptNonString, primitive: true}
	case scriptsyntax.KindAwaitExpression:
		return w.await(n, s, depth)
	case scriptsyntax.KindAsExpression, scriptsyntax.KindSatisfiesExpression, scriptsyntax.KindNonNullExpression, scriptsyntax.KindParenthesizedExpression:
		return w.expression(scriptInnerExpression(n), s, depth+1, spread)
	case scriptsyntax.KindMemberExpression, scriptsyntax.KindSubscriptExpression:
		return w.member(n, s, depth)
	case scriptsyntax.KindCallExpression, scriptsyntax.KindNewExpression:
		return w.call(n, s, depth)
	case scriptsyntax.KindAssignmentExpression, scriptsyntax.KindAugmentedAssignmentExpression, scriptsyntax.KindUpdateExpression, scriptsyntax.KindUnaryExpression:
		return w.scalarExpression(n, s, depth)

	case scriptsyntax.KindSequenceExpression:
		return w.sequence(n, s, depth, spread)
	case scriptsyntax.KindBinaryExpression:
		return w.binary(n, s, depth)
	case scriptsyntax.KindTemplateString:
		return w.template(n, s, depth)
	case scriptsyntax.KindArrowFunction, scriptsyntax.KindFunctionExpression, scriptsyntax.KindGeneratorFunction:
		w.function(n, s, depth+1)
		return scriptValue{}
	case scriptsyntax.KindStatementBlock:
		w.statement(n, s, depth+1)
		return scriptValue{}
	case scriptsyntax.KindForStatement, scriptsyntax.KindForInStatement, scriptsyntax.KindWhileStatement, scriptsyntax.KindDoStatement, scriptsyntax.KindSwitchStatement, scriptsyntax.KindTryStatement:
		w.control(n, s, depth)
		return scriptValue{}
	case scriptsyntax.KindWithStatement:
		w.limited = true
	case scriptsyntax.KindPair:
		return w.expr(n.Child(scriptsyntax.FieldValue), s, depth+1)
	}

	return w.composite(n, s, depth, spread)
}

// Evaluate every operand for effects. Only the last value is returned
// and only that value can supply properties to an enclosing spread.
func (w *scriptWalk) sequence(n *scriptsyntax.Node, s *scriptScope, depth int, spread bool) scriptValue {
	var last *scriptsyntax.Node

	for _, c := range n.Children {
		if c.Kind == scriptsyntax.KindComma || c.Kind == scriptsyntax.KindComment {
			continue
		}

		if last != nil {
			w.expr(last, s, depth+1)
		}

		last = c
	}

	return w.expression(last, s, depth+1, spread)
}

func (w *scriptWalk) composite(n *scriptsyntax.Node, s *scriptScope, depth int, spread bool) scriptValue {
	out := scriptValue{shellAbsent: n.Kind == scriptsyntax.KindObject, tlsAbsent: n.Kind == scriptsyntax.KindObject}

	for _, c := range n.Children {
		var v scriptValue

		if n.Kind == scriptsyntax.KindObject && c.Kind == scriptsyntax.KindSpreadElement {
			for _, child := range c.Children {
				if child.Kind != scriptsyntax.KindComment && child.Kind != "..." {
					v = w.expression(child, s, depth+2, true)
				}
			}
		} else {
			v = w.expr(c, s, depth+1)
		}

		if out.secret == nil {
			out.secret = v.secret
		}

		out.dynamic = out.dynamic || v.dynamic

		if n.Kind == scriptsyntax.KindObject {
			w.updateObjectOptions(&out, c, v)
		}

		if v.text != "" && out.text == "" {
			out.text = v.text
		}
	}

	switch n.Kind {
	case scriptsyntax.KindArray:
		out.valueType = scriptArray
	case scriptsyntax.KindObject:
		out.valueType = scriptNonString
		if !spread && out.tlsDisabled != nil {
			w.emit(ruleJS006, out.tlsDisabled, nil)
		}
	}

	return out
}

func (w *scriptWalk) member(n *scriptsyntax.Node, s *scriptScope, depth int) scriptValue {
	if n == nil {
		return scriptValue{}
	}

	object := w.expr(n.Child(scriptsyntax.FieldObject), s, depth+1)

	property := w.text(n.Child(scriptsyntax.FieldProperty))
	if index := n.Child(scriptsyntax.FieldIndex); index != nil {
		v := w.expr(index, s, depth+1)
		if !v.known {
			return scriptValue{}
		}

		property = v.text
	}

	if n.Child(scriptsyntax.FieldObject) != nil && n.Child(scriptsyntax.FieldObject).Kind == "this" && w.arrays[property] {
		return scriptValue{valueType: scriptSequence}
	}

	if (object.valueType == scriptSequence || object.valueType == scriptArray) && property != "" {
		return scriptValue{name: "Array.prototype." + property, secret: object.secret}
	}

	if object.name == "" || property == "" {
		if object.valueType == scriptResponse && property == "text" {
			return scriptValue{name: "Response.text"}
		}

		return scriptValue{secret: object.secret}
	}

	out := scriptValue{name: object.name + "." + property, secret: object.secret, projected: object.projected && (property == "call" || property == "apply" || property == "bind")}
	if object.name == "process.env" && literals.SensitiveName(property) {
		out.secret = n
	}

	return out
}

func combineScript(a, b scriptValue, concatenate bool) scriptValue {
	out := scriptValue{secret: a.secret, dynamic: a.dynamic || b.dynamic}
	if out.secret == nil {
		out.secret = b.secret
	}

	if concatenate {
		out.stringValue = a.stringValue || b.stringValue
		fits := len(a.text)+len(b.text) <= maxStringBytes
		out.known = a.known && b.known && fits

		out.dynamic = out.dynamic || !out.known
		if fits {
			out.text = a.text + b.text
		}
	}

	return out
}

func (w *scriptWalk) template(n *scriptsyntax.Node, s *scriptScope, depth int) scriptValue {
	// Decode whole static templates with the same escape rules as strings.
	// Interpolated templates still need a walk for provenance and effects.
	if n.End-n.Start <= maxStringBytes+2 {
		if text, ok := scriptsyntax.Literal(w.text(n)); ok {
			return scriptValue{text: text, known: true, stringValue: true}
		}
	}

	out := scriptValue{known: true, stringValue: true}
	textLimited := false

	for _, c := range n.Children {
		switch c.Kind {
		case scriptsyntax.KindBacktick:
		case scriptsyntax.KindStringFragment:
			if textLimited {
				continue
			}

			fragment := w.text(c)
			if len(out.text)+len(fragment) <= maxStringBytes {
				out.text += fragment
			} else {
				textLimited = true
				out.text, out.known, out.dynamic = "", false, true
			}
		case scriptsyntax.KindTemplateSubstitution:
			out.known = false
			out.dynamic = true

			for _, e := range c.Children {
				v := w.expr(e, s, depth+1)
				if out.secret == nil {
					out.secret = v.secret
				}
			}
		default:
			// An unresolved escape cannot be used as literal text.
			textLimited = true
			out.text, out.known, out.dynamic = "", false, true
		}
	}

	return out
}

func (w *scriptWalk) call(n *scriptsyntax.Node, s *scriptScope, depth int) scriptValue {
	fun := n.Child(scriptsyntax.FieldFunction)
	if fun == nil {
		fun = n.Child(scriptsyntax.FieldConstructor)
	}

	callable := w.expr(fun, s, depth+1)

	name := callable.name
	if callable.projected {
		w.limited = true
	}

	args := w.callArguments(n.Child(scriptsyntax.FieldArguments), s, depth)

	switch name {
	case "Array.prototype.splice", "Array.prototype.slice", "Array.prototype.filter", "Array.prototype.reverse":
		return scriptValue{valueType: scriptSequence, secret: callable.secret}
	}

	if name == "Promise.all" && len(args) == 1 && (args[0].valueType == scriptSequence || args[0].valueType == scriptArray) {
		value := args[0]
		value.valueType = scriptSequence

		return value
	}

	if moduleCall(fun, name, args) {
		return scriptValue{name: strings.TrimPrefix(args[0].text, "node:")}
	}

	if name == "os.homedir" {
		return scriptValue{text: "~", known: true, stringValue: true}
	}

	if name == "path.join" || name == "path.posix.join" || name == "path/posix.join" {
		return scriptJoin(args)
	}

	if scriptShellCall(name, args) {
		if scriptExecCommandText(name, args) {
			w.emit(ruleJS001, n, nil, check.ShellCommandText)
		} else {
			w.emit(ruleJS001, n, nil)
		}
	}

	if scriptCodeCall(name, args) {
		w.emit(ruleJS002, n, nil)
	}

	if scriptFileRead(name, args) {
		w.emit(ruleJS005, n, nil)
		return scriptValue{secret: n}
	}

	if value, network := w.networkCall(name, args, n); network {
		return value
	}

	if scriptQueryMethod(name) && len(args) > 0 && args[0].dynamic && sqlsyntax.QueryPrefix(args[0].text) {
		w.emit(ruleJS004, n, args[0].secret)
	}

	switch name {
	case "Response.text":
		return scriptValue{valueType: scriptPromiseText}
	case "JSON.stringify", "String", "Buffer.from", "encodeURIComponent", "encodeURI", "btoa":
		if len(args) > 0 {
			return scriptConversion(name, args)
		}
	}

	return scriptValue{unresolvedSource: true}
}

// A conversion retains provenance but not the input's identity or literal.
func scriptConversion(name string, args []scriptValue) scriptValue {
	input := args[0]

	out := scriptValue{secret: input.secret, dynamic: input.dynamic, stringValue: true}
	if name == "Buffer.from" {
		out.stringValue = false
		out.valueType = scriptNonString

		// UTF-8 round trips through the default Buffer encoding. This
		// is its string coercion (e.g. process.env), not a JS string.
		utf8Encoding := len(args) == 1 || args[1].known && args[1].stringValue &&
			(strings.EqualFold(args[1].text, "utf8") || strings.EqualFold(args[1].text, "utf-8"))
		if utf8Encoding && input.stringValue && input.known {
			out.text, out.known = input.text, true
		}

		return out
	}

	if !input.known {
		return out
	}

	// Only these primitive spellings are already their JS string values.
	if input.primitive && input.text != "0" && input.text != "false" && input.text != "true" && input.text != "null" && input.text != "undefined" {
		return out
	}

	switch name {
	case "String":
		out.text, out.known = input.text, true
	case "JSON.stringify":
		if len(args) == 1 && input.primitive && input.text != "undefined" {
			out.text, out.known = input.text, true
		}
	case "btoa":
		data := make([]byte, 0, len(input.text))
		for _, r := range input.text {
			if r < 0 || r > 255 {
				return out
			}

			data = append(data, byte(r))
		}

		if base64.StdEncoding.EncodedLen(len(data)) <= maxStringBytes {
			out.text, out.known = base64.StdEncoding.EncodeToString(data), true
		}
	case "encodeURI", "encodeURIComponent":
		out.text, out.known = scriptURI(input.text, name == "encodeURI")
	}

	return out
}

func scriptURI(text string, whole bool) (string, bool) {
	const hex = "0123456789ABCDEF"

	var out strings.Builder

	for i := 0; i < len(text); i++ {
		b := text[i]
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.IndexByte("-_.!~*'()", b) >= 0 || whole && strings.IndexByte(";/?:@&=+$,#", b) >= 0 {
			out.WriteByte(b)
		} else {
			out.WriteByte('%')
			out.WriteByte(hex[b>>4])
			out.WriteByte(hex[b&15])
		}

		if out.Len() > maxStringBytes {
			return "", false
		}
	}

	return out.String(), true
}

func moduleCall(fun *scriptsyntax.Node, name string, args []scriptValue) bool {
	return (name == "require" || fun != nil && fun.Kind == "import") && len(args) == 1 && args[0].known && args[0].stringValue
}

func scriptExecCommandText(name string, args []scriptValue) bool {
	if len(args) == 0 || args[0].known && strings.TrimSpace(args[0].text) == "" || args[0].valueType == scriptNonString {
		return false
	}

	switch name {
	case "child_process.exec", "child_process.execSync":
		return true
	case "child_process.spawn", "child_process.spawnSync", "child_process.execFile", "child_process.execFileSync":
		return len(args) >= 2 && args[1].shell || len(args) >= 3 && args[2].shell
	default:
		return false
	}
}

func scriptShellCall(name string, args []scriptValue) bool {
	method, ok := strings.CutPrefix(name, "child_process.")
	if !ok {
		return false
	}

	if method == "exec" || method == "execSync" {
		return true
	}

	switch method {
	case "spawn", "spawnSync", "execFile", "execFileSync":
		for _, v := range args {
			if v.shell {
				return true
			}
		}

		if len(args) > 0 && args[0].known && literals.IsShell(args[0].text) {
			return true
		}
	}

	return false
}

func scriptCodeCall(name string, args []scriptValue) bool {
	switch name {
	case "eval", "globalThis.eval":
		return len(args) > 0 && args[0].valueType == scriptUnknown
	case "Function", "globalThis.Function", "vm.runInContext", "vm.runInNewContext", "vm.runInThisContext", "vm.Script", "vm.compileFunction":
		return true
	case "setTimeout", "setInterval":
		return len(args) > 0 && args[0].stringValue
	}

	return false
}

func (w *scriptWalk) await(n *scriptsyntax.Node, s *scriptScope, depth int) scriptValue {
	value := w.expr(scriptInnerExpression(n), s, depth+1)

	switch value.valueType {
	case scriptPromiseResponse:
		value.valueType = scriptResponse
	case scriptPromiseText:
		value.valueType = scriptUnknown
		value.stringValue = true
	default:
		return value
	}

	return value
}

func scriptNetwork(name string) bool {
	if method, ok := strings.CutPrefix(name, "axios.default."); ok {
		name = "axios." + method
	}

	switch name {
	case "fetch", "globalThis.fetch", "http.request", "http.get", "https.request", "https.get",
		"axios", "axios.request", "axios.get", "axios.post", "axios.put", "axios.patch", "axios.delete", "axios.head", "axios.options", "axios.postForm", "axios.putForm", "axios.patchForm",
		"undici.fetch", "undici.request", "undici.stream", "undici.pipeline", "undici.connect", "undici.upgrade", "undici.dispatch":
		return true
	}

	return false
}

func scriptQueryMethod(name string) bool {
	_, method, ok := strings.Cut(name, ".")
	if !ok {
		return false
	}

	switch method {
	case "query", "execute", "raw", "$queryRawUnsafe", "$executeRawUnsafe":
		return true
	}

	return false
}

func (w *scriptWalk) assignment(n *scriptsyntax.Node, s *scriptScope, depth int) scriptValue {
	left := w.scalarTarget(n.Child(scriptsyntax.FieldLeft), depth)

	var previous scriptValue

	if n.Kind == scriptsyntax.KindAugmentedAssignmentExpression || left != nil && (left.Kind == scriptsyntax.KindMemberExpression || left.Kind == scriptsyntax.KindSubscriptExpression) {
		previous = w.expr(left, s, depth+1)
	}

	operator := w.text(n.Child(scriptsyntax.FieldOperator))

	logical := operator == scriptsyntax.OpOrAssign || operator == scriptsyntax.OpAndAssign || operator == scriptsyntax.OpNullishAssign
	if logical {
		assign, known := scriptAssignmentCondition(previous, operator)
		if !known {
			return w.conditionalAssignment(n, s, previous, depth)
		}

		if !assign {
			return previous
		}
	}

	value := w.expr(n.Child(scriptsyntax.FieldRight), s, depth+1)
	if n.Kind == scriptsyntax.KindAugmentedAssignmentExpression && !logical {
		value = scriptCompound(previous, value, operator)
	}

	w.bind(left, value, s, false)

	if previous.name == "process.env.NODE_TLS_REJECT_UNAUTHORIZED" && value.known && value.text == "0" {
		w.emit(ruleJS006, n, nil)
	}

	return value
}

func (w *scriptWalk) updateObjectOptions(out *scriptValue, field *scriptsyntax.Node, value scriptValue) {
	var key string

	switch field.Kind {
	case scriptsyntax.KindPair:
		key = w.text(field.Child(scriptsyntax.FieldKey))
	case scriptsyntax.KindMethodDefinition:
		key = w.text(field.Child(scriptsyntax.FieldName))
		value = scriptValue{}
	case scriptsyntax.KindShorthandPropertyIdentifier:
		key = w.text(field)
	case scriptsyntax.KindSpreadElement:
		if !value.shellAbsent && !value.primitive && !value.stringValue {
			out.shellAbsent, out.shell = false, value.shell
		}

		if !value.tlsAbsent && !value.primitive && !value.stringValue {
			out.tlsAbsent, out.tlsDisabled = false, value.tlsDisabled
		}

		return
	default:
		return
	}

	if strings.HasPrefix(key, "[") && strings.HasSuffix(key, "]") {
		decoded, ok := scriptLiteral(strings.TrimSpace(key[1 : len(key)-1]))
		if !ok {
			out.shellAbsent, out.shell, out.tlsAbsent, out.tlsDisabled = false, false, false, nil
			return
		}

		key = decoded
	} else if decoded, ok := scriptLiteral(key); ok {
		key = decoded
	}

	switch key {
	case "shell":
		out.shellAbsent = false
		out.shell = value.platformCondition || value.known && value.primitive && value.text == "true"
	case "rejectUnauthorized":
		out.tlsAbsent, out.tlsDisabled = false, nil
		if value.known && value.primitive && value.text == "false" {
			out.tlsDisabled = field
		}
	}
}

func (w *scriptWalk) callArguments(arguments *scriptsyntax.Node, s *scriptScope, depth int) []scriptValue {
	if arguments == nil {
		return nil
	}

	var values []scriptValue

	for _, child := range arguments.Children {
		if child.Kind != scriptsyntax.KindOpenParen && child.Kind != scriptsyntax.KindCloseParen && child.Kind != scriptsyntax.KindComma && child.Kind != scriptsyntax.KindComment {
			values = append(values, w.expr(child, s, depth+1))
		}
	}

	return values
}

func scriptFileRead(name string, args []scriptValue) bool {
	if !strings.HasPrefix(name, "fs.") && !strings.HasPrefix(name, "fs/promises.") {
		return false
	}

	_, method, _ := strings.Cut(name, ".")
	switch method {
	case "readFile", "readFileSync", "createReadStream", "promises.readFile":
		return len(args) > 0 && args[0].known && literals.SensitivePath(args[0].text)
	}

	return false
}

func scriptJoin(args []scriptValue) scriptValue {
	var joined strings.Builder

	for _, value := range args {
		if !value.known || !value.stringValue {
			return scriptValue{}
		}

		if value.text == "" {
			continue
		}

		if joined.Len() > 0 {
			joined.WriteByte('/')
		}

		if joined.Len()+len(value.text) > maxStringBytes {
			return scriptValue{}
		}

		joined.WriteString(value.text)
	}

	raw := joined.String()

	text := path.Clean(raw)
	if text != "/" && strings.HasSuffix(raw, "/") {
		text += "/"
	}

	return scriptValue{text: text, known: true, stringValue: true}
}

func (w *scriptWalk) networkCall(name string, args []scriptValue, n *scriptsyntax.Node) (scriptValue, bool) {
	if !scriptNetwork(name) {
		return scriptValue{}, false
	}

	for _, value := range args {
		if value.secret != nil {
			w.emit(ruleJS003, n, value.secret)
			break
		}
	}

	if name == "fetch" || name == "globalThis.fetch" {
		return scriptValue{valueType: scriptPromiseResponse}, true
	}

	return scriptValue{valueType: scriptNonString}, true
}
