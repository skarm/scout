package bundle

import (
	"slices"
	"strings"

	"github.com/skarm/scout/internal/syntax/frontend"

	"github.com/skarm/scout/report"
)

type pySite struct {
	ref  report.SourceRef
	kind string
}
type PythonEffects struct {
	unknownEffects map[pySite]bool
	archives       *archiveIndex
	preflight      map[report.SourceRef]*report.ArchivePreflight
	fileOrigins    map[pySite][]report.SourceRef
	checks         map[report.SourceRef]report.SourceRef
	ops            []report.PythonOperation
	bySite         map[pySite]int
	limited        bool
	disabled       bool
}

func (p *PythonEffects) Report(a *report.Assessment) {
	if p.disabled {
		a.Disabled = append(a.Disabled, "python_effects")
		return
	}

	p.connectArchives()

	a.Python = p.ops
	for _, op := range p.ops {
		a.Observe("python_effects", true)

		switch op.Kind {
		case "archive.extract", "archive.extractall", "shutil.unpack_archive", "tarfile.extractall":
			a.Missing(report.AnalysisGap{Area: "python_effects", Check: op.Kind, Path: op.Location.Path, Start: op.Location.ByteStart, End: op.Location.ByteEnd, Reason: "archive_members_unknown", Review: true})
		case "subprocess.getoutput", "subprocess.run", "subprocess.Popen", "subprocess.check_output", "subprocess.check_call", "subprocess.call", "os.system":
			a.Missing(report.AnalysisGap{Area: "python_effects", Check: op.Kind, Path: op.Location.Path, Start: op.Location.ByteStart, End: op.Location.ByteEnd, Reason: p.processGap(op), Review: true})
		}
	}

	if p.limited {
		a.Missing(report.AnalysisGap{Area: "python_effects", Reason: "operation_limit", Review: true})
	}
}

type pyOrigin struct {
	kind, attr     string
	stdout, stderr bool
	ref            report.SourceRef
}

func (o *pyOrigin) member(name string) *pyOrigin {
	if o.kind == "process" && !(o.stdout && name == "stdout" || o.stderr && name == "stderr") {
		return nil
	}

	v := *o
	if v.attr != "" {
		v.kind = ""
	}

	v.attr = name

	return &v
}

func (p *PythonEffects) call(fn bundleValue, args []bundleValue, n *bundleNode, ref report.SourceRef, out *bundleValue, standalone bool, caller *report.SourceRef) {
	kind, returns := effectKind(fn)
	if kind == "" {
		if fn.py != nil && slices.Contains([]string{"strip", "split", "decode", "encode", "rstrip", "lstrip", "splitlines"}, fn.py.attr) {
			out.py = &pyOrigin{ref: fn.py.ref}
		}

		return
	}

	if p.bySite == nil {
		p.bySite = map[pySite]int{}
	}

	site := pySite{ref, kind}

	idx, exists := p.bySite[site]
	if !exists {
		if len(p.ops) >= 1024 {
			p.limited = true
			return
		}

		idx = len(p.ops)
		p.bySite[site] = idx
		p.ops = append(p.ops, report.PythonOperation{Kind: kind, Location: ref})
	}

	op := &p.ops[idx]
	if op.Kind != kind {
		p.limited = true
		return
	}

	if strings.HasPrefix(kind, "subprocess.") || kind == "os.system" {
		p.command(op, n, args, standalone, caller)
	}

	p.matchArchive(op, n, args)
	p.fileOrigin(site, fn, args, n)
	p.add(op, fn)

	for _, arg := range args {
		p.add(op, arg)
	}

	if returns != "" {
		out.py = &pyOrigin{kind: returns, ref: ref}
		if returns == "process" {
			out.py.capture(n, args)
		}
	}
}

func (o *pyOrigin) capture(n *bundleNode, args []bundleValue) {
	for i, k := range n.argumentNames {
		if i >= len(args) || i+1 >= len(n.children) {
			break
		}

		switch k {
		case "capture_output":
			if n.children[i+1] != nil && n.children[i+1].trueLiteral {
				o.stdout = true
				o.stderr = true
			}
		case "stdout":
			o.stdout = args[i].name == "subprocess.PIPE"
		case "stderr":
			o.stderr = args[i].name == "subprocess.PIPE"
		}
	}
}

func (p *PythonEffects) add(op *report.PythonOperation, v bundleValue) {
	if v.py != nil && v.py.kind != "process" {
		p.input(op, v.py.ref)
	}

	if v.py != nil && v.py.kind == "process" && v.py.attr != "" {
		p.input(op, v.py.ref)
	}

	if v.remote != nil {
		p.input(op, *v.remote)
	}

	if v.secret != nil {
		p.input(op, *v.secret)
	}
}

func (p *PythonEffects) input(op *report.PythonOperation, origin report.SourceRef) {
	if origin != op.Location && !slices.Contains(op.Inputs, origin) {
		if len(op.Inputs) >= 16 {
			p.limited = true
			return
		}

		op.Inputs = append(op.Inputs, origin)
	}
}

func effectKind(fn bundleValue) (string, string) {
	switch fn.name {
	case "pathlib.Path", "pathlib.PosixPath":
		return fn.name, "path"
	case "os.path.join", "os.path.abspath", "os.path.realpath":
		return fn.name, "data"
	case "subprocess.run", "subprocess.Popen":
		return fn.name, "process"
	case "subprocess.check_output", "subprocess.getoutput", "json.loads", "json.load":
		return fn.name, "data"
	case "subprocess.call", "subprocess.check_call", "os.system", "os.chmod", "shutil.copy", "shutil.copyfile", "shutil.copytree", "shutil.move", "shutil.unpack_archive", "shutil.rmtree", "os.makedirs", "os.mkdir", "os.rename", "os.replace", "os.remove":
		return fn.name, ""
	case "zipfile.ZipFile", "tarfile.open":
		return fn.name, "archive"
	case "open", "io.open":
		return "open", "file"
	case "urllib.request.urlopen", "requests.get", "httpx.get":
		return fn.name, "response"
	}

	if fn.py == nil {
		return "", ""
	}

	kind, attr := fn.py.kind, fn.py.attr

	name := strings.Join([]string{kind, attr}, ".")
	switch name {
	case "path.resolve", "path.expanduser", "path.joinpath", "path.with_name", "path.absolute":
		return name, "path"
	case "path.open":
		return name, "file"
	case "file.read", "response.read", "path.read_text", "path.read_bytes", "archive.read":
		return name, "data"
	case "path.write_text", "path.write_bytes", "path.mkdir", "path.rename", "path.chmod", "path.unlink", "file.write", "file.writelines", "archive.extractall", "archive.extract":
		return name, ""
	}

	return "", ""
}

type pyRecord struct {
	params []string
	fields map[string]int
}

// Only plain constructors made entirely of direct parameter assignments.
// Decorators, inheritance and descriptors may change attribute lookup.
func pythonRecord(n *frontend.Node) *pyRecord {
	if len(n.List(frontend.Bases))+len(n.List(frontend.DecoratorList))+len(n.List(frontend.Keywords)) != 0 || len(n.List(frontend.Body)) != 1 {
		return nil
	}

	fn := n.List(frontend.Body)[0]
	if fn.Kind() != frontend.FunctionDef || fn.String(frontend.FieldName) != "__init__" || len(fn.List(frontend.DecoratorList)) > 0 {
		return nil
	}

	args := fn.Child(frontend.Args)
	if args == nil || len(args.List(frontend.Posonlyargs))+len(args.List(frontend.KWOnlyargs))+len(args.List(frontend.Defaults)) != 0 || args.Child(frontend.Vararg) != nil || args.Child(frontend.Kwarg) != nil {
		return nil
	}

	params := args.List(frontend.Args)
	if len(params) < 2 || len(params) > maxBundleParameters {
		return nil
	}

	r := &pyRecord{fields: map[string]int{}}
	for _, p := range params[1:] {
		r.params = append(r.params, p.String(frontend.FieldArg))
	}

	for _, stmt := range fn.List(frontend.Body) {
		if stmt.Kind() != frontend.Assign || len(stmt.List(frontend.Targets)) != 1 {
			return nil
		}

		lhs, rhs := stmt.List(frontend.Targets)[0], stmt.Child(frontend.FieldValue)
		if lhs.Kind() != frontend.Attribute || lhs.Child(frontend.FieldValue).String(frontend.ID) != params[0].String(frontend.FieldArg) || rhs.Kind() != frontend.Name {
			return nil
		}

		i := slices.Index(r.params, rhs.String(frontend.ID))
		if i < 0 {
			return nil
		}

		r.fields[lhs.String(frontend.Attr)] = i
	}

	return r
}

func (r *pyRecord) instance(args []bundleValue, names []string) bundleValue {
	if len(args) != len(r.params) || len(names) != len(args) {
		return bundleValue{}
	}

	v := bundleValue{fields: map[string]bundleValue{}}
	for field, i := range r.fields {
		if names[i] != "" {
			i = slices.Index(names, r.params[i])
			if i < 0 {
				return bundleValue{}
			}
		}

		v.fields[field] = args[i]
	}

	return v
}
