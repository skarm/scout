package bundle

import (
	"path"
	"slices"
	"strings"

	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/report"
)

func (p *PythonEffects) command(op *report.PythonOperation, n *bundleNode, args []bundleValue, standalone bool, caller *report.SourceRef) {
	for i, k := range n.argumentNames {
		if i >= len(args) || !(k == "args" || k == "" && i == 0) {
			continue
		}

		v := args[i].currentList()
		if v.listID != nil && v.variants != nil && v.items == nil {
			actual := slices.Clone(args)

			for _, row := range v.variants.rows {
				v.items = row.words
				actual[i] = v
				p.recordCommand(op, n, actual, standalone, caller, true)
			}

			return
		}
	}

	p.recordCommand(op, n, args, standalone, caller, false)
}

func (p *PythonEffects) recordCommand(op *report.PythonOperation, n *bundleNode, args []bundleValue, standalone bool, caller *report.SourceRef, conditional bool) {
	cmd := commandShape(op, n, args)
	if cmd.Action == "" || cmd.Dynamic && !cmd.DynamicOperands {
		if p.unknownEffects == nil {
			p.unknownEffects = map[pySite]bool{}
		}

		p.unknownEffects[pySite{op.Location, op.Kind}] = true
	}
	// The argument vector is selected at runtime even when each alternative is literal.
	cmd.Dynamic = cmd.Dynamic || conditional
	cmd.Standalone = standalone

	cmd.Caller = caller
	for _, old := range op.Invocations {
		if !sameCommandRef(old.InputLiteral, cmd.InputLiteral) || old.Standalone != cmd.Standalone || !sameCommandRef(old.Caller, cmd.Caller) || !slices.Equal(old.PossibleOptions, cmd.PossibleOptions) || old.DynamicOperands != cmd.DynamicOperands {
			continue
		}

		if old.ArgumentCount == cmd.ArgumentCount && old.OpenTail == cmd.OpenTail && slices.Equal(old.UnknownPositions, cmd.UnknownPositions) && old.Program == cmd.Program && old.Action == cmd.Action && old.Dynamic == cmd.Dynamic && slices.Equal(old.Options, cmd.Options) {
			return
		}
	}

	if len(op.Invocations) >= 64 {
		p.limited = true
		return
	}

	op.Invocations = append(op.Invocations, cmd)
}

func sameCommandRef(a, b *report.SourceRef) bool { return a == b || a != nil && b != nil && *a == *b }

func commandShape(op *report.PythonOperation, n *bundleNode, args []bundleValue) report.ProcessInvocation {
	var (
		cmd  report.ProcessInvocation
		argv []bundleValue
	)

	if op.Kind == "os.system" || op.Kind == "subprocess.getoutput" {
		cmd.Options = append(cmd.Options, "shell")
	}

	argv = commandArguments(&cmd, n, args)

	if len(argv) == 0 {
		cmd.Dynamic = true
	}

	unknownLaunch := cmd.Dynamic

	if !slices.Contains(n.argumentNames, "*") && !slices.Contains(cmd.Options, "shell_unknown") && len(argv) > 0 && argv[0].known && !slices.Contains(cmd.Options, "shell") && !slices.Contains(cmd.Options, "executable") {
		classifyCommand(&cmd, argv)
	}

	commandOptions(&cmd, argv)
	cmd.DynamicOperands = !unknownLaunch && cmd.Action != "" && len(cmd.UnknownPositions) > 0 && !cmd.PositionsTruncated && len(cmd.PossibleOptions) == 0
	commandRuntime(&cmd)

	return cmd
}

func classifyCommand(c *report.ProcessInvocation, v []bundleValue) {
	word := func(i int) string {
		if i >= len(v) || !v[i].known {
			return ""
		}

		return v[i].text
	}
	switch path.Base(word(0)) {
	case "gh":
		c.Program = "gh"

		switch action := word(1) + " " + word(2); action {
		case "auth status":
			c.Action = action
			c.Effects = []string{"auth_status"}
		case "repo view", "issue view", "release view", "workflow view", "pr view", "pr checks", "run view", "api graphql":
			c.Action = action
			c.Effects = []string{"network"}
		default:
			if word(1) == "api" {
				c.Action = "api"
				c.Effects = []string{"network"}
			}
		}
	case "git":
		c.Program = "git"

		i := 1
		for word(i) == "-C" {
			i += 2
		}

		switch action := word(i); action {
		case "clone", "fetch", "pull":
			c.Action = action
			c.Effects = []string{"possible_network", "repository_write"}
		case "checkout", "sparse-checkout", "switch":
			c.Action = action
			c.Effects = []string{"possible_worktree_write"}
		case "rev-parse", "status", "log":
			c.Action = action
			c.Effects = []string{"repository_read"}
		}
	}
}

func (p *PythonEffects) connectArchives() {
	writes := p.fileWrites()
	p.archiveWrites(writes)
}

func (p *PythonEffects) fileWrites() map[report.SourceRef][]report.SourceRef {
	writes := map[report.SourceRef][]report.SourceRef{}

	for _, op := range p.ops {
		if op.Kind != "file.write" && op.Kind != "file.writelines" {
			continue
		}

		for _, in := range p.fileOrigins[pySite{op.Location, op.Kind}] {
			{
				for _, file := range p.fileOrigins[pySite{in, "open"}] {
					writes[file] = append(writes[file], op.Location)
				}
			}
		}
	}

	return writes
}

func (p *PythonEffects) archiveWrites(writes map[report.SourceRef][]report.SourceRef) {
	for i := range p.ops {
		op := &p.ops[i]
		if check, ok := p.checks[op.Location]; ok && op.Kind == "archive.extractall" {
			op.MemberChecks = []report.SourceRef{check}
			op.Preflight = p.preflight[op.Location]
		}

		if op.Kind != "zipfile.ZipFile" && op.Kind != "tarfile.open" {
			continue
		}

		for _, in := range p.fileOrigins[pySite{op.Location, op.Kind}] {
			for _, w := range writes[in] {
				if len(op.PossibleWrites) >= 16 {
					p.limited = true
					break
				}

				if !slices.Contains(op.PossibleWrites, w) {
					op.PossibleWrites = append(op.PossibleWrites, w)
				}
			}
		}
	}
}

// Record preceding member comparisons, without treating them as proof of containment.
func (b *bundleAnalysis) archiveLoops(p *bundleProgram, fn *bundleFunction, body []*frontend.Node) {
	if b.python == nil || fn.locals["os"] || slices.Contains(fn.params, "os") {
		return
	}

	for i, loop := range body {
		if loop.Kind() != frontend.For || i+1 == len(body) {
			continue
		}

		iter := loop.Child(frontend.Iter).Child(frontend.Func)
		call := body[i+1].Child(frontend.FieldValue)

		fn := call.Child(frontend.Func)
		if fn.String(frontend.Attr) != "extractall" || !slices.Contains([]string{"infolist", "getmembers"}, iter.String(frontend.Attr)) {
			continue
		}

		archive := iter.Child(frontend.FieldValue).String(frontend.ID)
		member := loop.Child(frontend.Target).String(frontend.ID)

		args := call.List(frontend.Args)
		if archive == "" || member == "" || fn.Child(frontend.FieldValue).String(frontend.ID) != archive || len(args) == 0 {
			continue
		}

		dest := args[0].String(frontend.ID)
		if dest == "" || !memberCompared(loop, member, dest) {
			continue
		}

		a, c := b.newNode(p, loop.Start, loop.End), b.newNode(p, call.Start, call.End)
		if a != nil && c != nil {
			if b.python.checks == nil {
				b.python.checks = map[report.SourceRef]report.SourceRef{}
			}

			location := b.refNode(p, c)

			b.python.checks[location] = b.refNode(p, a)
			if i > 0 && len(call.List(frontend.Keywords)) == 0 && len(args) == 1 {
				b.archivePreflight(p, location, body[i-1], loop, archive, dest, member)
			}
		}
	}
}

func memberCompared(loop *frontend.Node, member, dest string) bool {
	names := map[string]bool{}

	for _, s := range loop.List(frontend.Body) {
		if s.Kind() == frontend.Assign && len(s.List(frontend.Targets)) == 1 {
			id := s.List(frontend.Targets)[0].String(frontend.ID)
			if id == "" || id == member || id == dest {
				return false
			}

			delete(names, id)

			rhs := s.Child(frontend.FieldValue)
			if usesNode(rhs, func(x *frontend.Node) bool { return x.String(frontend.ID) == dest }) && usesNode(rhs, func(x *frontend.Node) bool {
				return x.Kind() == frontend.Attribute && x.Child(frontend.FieldValue).String(frontend.ID) == member && slices.Contains([]string{"filename", "name"}, x.String(frontend.Attr))
			}) {
				names[s.List(frontend.Targets)[0].String(frontend.ID)] = true
			}
		}

		if s.Kind() == frontend.If {
			return usesNode(s.Child(frontend.Test), func(x *frontend.Node) bool {
				if x.Kind() == frontend.Compare {
					return names[x.Child(frontend.Left).String(frontend.ID)] || names[x.Child(frontend.Right).String(frontend.ID)]
				}

				return x.Kind() == frontend.Attribute && x.String(frontend.Attr) == "startswith" && names[x.Child(frontend.FieldValue).String(frontend.ID)]
			})
		}

		if s.Kind() != frontend.Assign || len(s.List(frontend.Targets)) != 1 {
			return false
		}
	}

	return false
}

func usesNode(n *frontend.Node, match func(*frontend.Node) bool) bool {
	if n == nil {
		return false
	}

	if match(n) {
		return true
	}

	for _, x := range n.Children() {
		if usesNode(x, match) {
			return true
		}
	}

	return false
}

func commandOptions(cmd *report.ProcessInvocation, argv []bundleValue) {
	cmd.ArgumentCount = len(argv)

	operands, uncertain := gitOptionValues(cmd, argv)
	for i, v := range argv {
		if !v.known {
			if len(cmd.UnknownPositions) < 64 {
				cmd.UnknownPositions = append(cmd.UnknownPositions, i)
				if !operands[i] && v.regex.kind != regexDigits && (v.literalPrefix == "" || strings.HasPrefix(v.literalPrefix, "-")) {
					cmd.PossibleOptions = append(cmd.PossibleOptions, i)
				}
			} else {
				cmd.PositionsTruncated = true
			}

			cmd.Dynamic = true

			continue
		}

		if operands[i] || i >= uncertain {
			continue
		}

		switch v.text {
		case "--json", "--jq", "--show-toplevel", "--filter=blob:none", "--depth", "--sparse", "--branch", "--single-branch", "--log", "--log-failed", "-C", "-f", "-F", "--method", "-X":
			if !slices.Contains(cmd.Options, v.text) {
				cmd.Options = append(cmd.Options, v.text)
			}
		}
	}
}

func (p *PythonEffects) fileOrigin(site pySite, fn bundleValue, args []bundleValue, n *bundleNode) {
	var origin *pyOrigin

	switch site.kind {
	case "file.write", "file.writelines":
		origin = fn.py
	case "open", "zipfile.ZipFile", "tarfile.open":
		if len(args) > 0 && len(n.argumentNames) > 0 && n.argumentNames[0] == "" {
			origin = args[0].py
		}
	}

	if origin == nil {
		return
	}

	if p.fileOrigins == nil {
		p.fileOrigins = map[pySite][]report.SourceRef{}
	}

	refs := p.fileOrigins[site]
	if !slices.Contains(refs, origin.ref) {
		if len(refs) >= 16 {
			p.limited = true
			return
		}

		p.fileOrigins[site] = append(refs, origin.ref)
	}
}

func (p *PythonEffects) processGap(op report.PythonOperation) string {
	if p.unknownEffects[pySite{op.Location, op.Kind}] {
		return "process_effects_unknown"
	}

	return "process_runtime_unknown"
}

func (b *bundleAnalysis) updateList(n *bundleNode, env map[string]bundleValue, args []bundleValue) {
	fn := n.children[0]
	if fn == nil || fn.kind != nodeMember || len(fn.children) == 0 || fn.children[0] == nil || fn.children[0].kind != nodeName {
		return
	}

	v := env[fn.children[0].name].currentList()
	if v.listID == nil {
		return
	}

	openTail := v.items == nil

	var extra []bundleValue

	switch fn.name {
	case "append":
		if len(args) == 1 {
			extra = args
		}
	case "extend":
		if len(args) == 1 {
			b.extendList(env, v, args[0].currentList())
			return
		}
	case "clear":
		openTail = false
		v.argvPrefix = nil
		v.items = []bundleValue{}
		extra = []bundleValue{}
	case "insert", "remove", "reverse", "pop", "sort":
		v.items = nil
	default:
		return
	}

	if fn.name == "append" && extra != nil {
		v.variants = b.extendVariants(v, bundleValue{items: extra})
	} else {
		v.variants = nil
	}

	v.invalidateList()

	v.listVersion = v.listID.version()
	if openTail {
		if fn.name != "append" && fn.name != "extend" {
			v.argvPrefix = nil
		}
	} else if extra == nil {
		v.argvPrefix, v.items = v.items, nil
	} else if len(extra) > 0 && b.spend(len(v.items)+len(extra)) {
		v.items = slices.Concat(v.items, extra)
	}

	for _, arg := range args {
		v = mergeBundleValue(v, arg)
	}

	b.publishList(env, v)
}

func (b *bundleAnalysis) publishList(env map[string]bundleValue, v bundleValue) {
	if !b.spend(len(env)) {
		return
	}

	for name, old := range env {
		if old.listID == v.listID {
			env[name] = v
		}
	}
}

func commandRuntime(cmd *report.ProcessInvocation) {
	cmd.Runtime = []string{"executable_identity", "environment", "exit_status"}
	if slices.Contains(cmd.Effects, "network") || slices.Contains(cmd.Effects, "possible_network") {
		cmd.Runtime = append(cmd.Runtime, "remote_response")
	}

	if cmd.Action == "auth status" {
		cmd.Runtime = append(cmd.Runtime, "credentials_state")
	}
}

func (v bundleValue) currentList() bundleValue {
	if v.listID != nil && v.listID.version() != v.listVersion {
		v.items, v.argvPrefix, v.variants = nil, nil, nil
	}

	return v
}

func (v *bundleValue) invalidateCompound(previous bundleValue) {
	previous.invalidateList()

	v.items, v.argvPrefix, v.listID = nil, nil, nil
}

func (v bundleValue) invalidateList() {
	if v.listID != nil {
		v.listID.root().writes++
	}
}

func commandArguments(cmd *report.ProcessInvocation, n *bundleNode, args []bundleValue) []bundleValue {
	var argv []bundleValue

	for i, k := range n.argumentNames {
		if i >= len(args) || i+1 >= len(n.children) {
			cmd.Dynamic = true
			break
		}

		v := args[i].currentList()

		switch k {
		case "", "args":
			if i == 0 || k == "args" {
				argv = v.items
				if argv == nil {
					argv = v.argvPrefix
					cmd.OpenTail = true
					cmd.Dynamic = true
				}
			} else {
				cmd.Dynamic = true
			}
		case "shell", "capture_output", "text":
			node := n.children[i+1]
			if node == nil || !node.boolLiteral {
				cmd.Dynamic = true
				cmd.Options = append(cmd.Options, k+"_unknown")
			} else if node.trueLiteral {
				cmd.Options = append(cmd.Options, k)
			}
		case "cwd", "env", "input", "executable", "stdin", "stderr", "stdout":
			if k == "input" && v.known && !v.optional {
				cmd.InputLiteral = v.literalSource
			}

			if v.name == "subprocess.PIPE" {
				k += "_pipe"
			}

			cmd.Options = append(cmd.Options, k)
		case "*":
			cmd.Dynamic = true
		}
	}

	return argv
}

// A required option consumes its next word, even if it starts with a dash.
// The second result bounds confirmed flags. After an unknown option or a
// dynamic word, later arguments may be values, operands or flags.
func gitOptionValues(cmd *report.ProcessInvocation, argv []bundleValue) (map[int]bool, int) {
	if cmd.Program != "git" {
		return nil, len(argv)
	}

	values := map[int]bool{}
	action := ""

	for i := 1; i < len(argv); i++ {
		if !argv[i].known {
			return values, i
		}

		word := argv[i].text
		if word == "--" && action != "" {
			for j := i + 1; j < len(argv); j++ {
				values[j] = true
			}

			return values, i
		}

		if action == "" {
			switch word {
			case "-C":
				i++
				values[i] = true
			case "clone", "status", "log", "checkout", "switch", "fetch", "pull", "rev-parse", "sparse-checkout":
				action = word
			default:
				return values, i
			}

			continue
		}

		if !strings.HasPrefix(word, "-") {
			continue
		}

		switch {
		case action == "clone" && (word == "--branch" || word == "-b" || word == "--origin" || word == "-o"),
			(action == "clone" || action == "fetch" || action == "pull") && (word == "--depth" || word == "--filter"):
			i++
			values[i] = true
		case gitStandaloneOption(action, word):
		default:
			return values, i
		}
	}

	return values, len(argv)
}

func gitStandaloneOption(action, word string) bool {
	switch action {
	case "status":
		switch word {
		case "--branch", "-b", "-s", "--short", "--porcelain":
			return true
		}
	case "rev-parse":
		return word == "--show-toplevel"
	case "clone":
		switch word {
		case "--sparse", "--single-branch", "--no-checkout", "--bare", "--mirror", "--quiet", "--verbose", "--recurse-submodules":
			return true
		}

		fallthrough
	case "fetch", "pull":
		return strings.HasPrefix(word, "--filter=") || strings.HasPrefix(word, "--depth=")
	}

	return false
}
