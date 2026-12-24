package bundle

import (
	"slices"

	"github.com/skarm/scout/internal/syntax/language"
)

// Exact aliases share an identity and receive updates through publishList.
// Possible aliases share only invalidation. Joining groups preserves the
// current version of each identity, even if their write counts differ.
type listIdentity struct {
	parent *listIdentity
	writes int // Absolute at a root, relative to the parent otherwise.
	rank   int
}

func (v *bundleValue) freshList() {
	v.listID = new(listIdentity)
	v.listVersion = 0
}

func (id *listIdentity) root() *listIdentity {
	if id.parent == nil {
		return id
	}

	parent := id.parent

	id.parent = parent.root()
	if parent != id.parent {
		id.writes += parent.writes
	}

	return id.parent
}

func (id *listIdentity) version() int {
	root := id.root()
	if root == id {
		return id.writes
	}

	return root.writes + id.writes
}

func (id *listIdentity) shareWrites(other *listIdentity) {
	a, c := id.root(), other.root()
	if a == c {
		return
	}

	if a.rank < c.rank {
		a, c = c, a
	}

	if a.rank == c.rank {
		a.rank++
	}

	c.parent = a
	c.writes -= a.writes
}

func (b *bundleAnalysis) extendList(env map[string]bundleValue, v, extra bundleValue) bundleValue {
	variants := b.extendVariants(v, extra)
	if v.items != nil {
		if !b.spend(len(v.items) + len(extra.items) + len(extra.argvPrefix)) {
			return bundleValue{}
		}

		if extra.items == nil {
			v.argvPrefix, v.items = slices.Concat(v.items, extra.argvPrefix), nil
		} else {
			v.items = append(slices.Clone(v.items), extra.items...)
		}
	}

	v = mergeBundleValue(v, extra)
	v.invalidateList()
	v.listVersion = v.listID.version()
	v.variants = variants
	b.publishList(env, v)

	return v
}

// Keep the same list identity across alternatives. The version counter still
// invalidates aliases outside the current frame on either path.
type pythonListBranch struct {
	before, first map[string]bundleValue
}

// Both alternatives start after the predicate, including its mutations.
func listBranchStart(n *bundleNode) int {
	if n.alternatives {
		return 1
	}

	return 0
}

func (b *bundleAnalysis) captureLists(p *bundleProgram, env map[string]bundleValue) pythonListBranch {
	if p.language != language.Python || !b.spend(len(env)) {
		return pythonListBranch{}
	}

	l := pythonListBranch{before: make(map[string]bundleValue)}

	for name, v := range env {
		if v.listID != nil {
			l.before[name] = v.currentList()
		}
	}

	return l
}

func (l *pythonListBranch) alternative(b *bundleAnalysis, env, entry map[string]bundleValue) {
	if l.before == nil || !b.spend(len(env)) {
		return
	}

	l.first = make(map[string]bundleValue, len(l.before))
	for name, current := range env {
		old, tracked := l.before[name]
		if !tracked {
			if current.listID == nil {
				continue
			}

			old = entry[name]
			l.before[name] = old
		}

		l.first[name] = current.currentList()

		if old.listID != nil {
			old.listVersion = old.listID.version()
		}

		env[name] = old
	}
}

func (l *pythonListBranch) handled(name string) bool {
	_, exists := l.before[name]
	return exists
}

func (l *pythonListBranch) finish(b *bundleAnalysis, local, env map[string]bundleValue) {
	if len(l.before) == 0 || !b.spend(len(l.before)) {
		return
	}

	var ambiguous []bundleValue

	decision := new(byte)

	for name, entry := range l.before {
		a := entry
		if l.first != nil {
			a = l.first[name]
		}

		c := local[name].currentList()
		switch {
		case a.unbound:
			env[name] = c
		case c.unbound:
			env[name] = a
		case a.listID != c.listID:
			joined := joinBranchValue(a, c)
			if l.first != nil && a.listID != nil && c.listID != nil {
				joined.freshList()
				joined.listID.shareWrites(a.listID)
				joined.listID.shareWrites(c.listID)
				joined.variants = b.branchVariants(a, c, decision)
				joined.argvPrefix = b.commonListPrefix(a, c)
			} else {
				// An untracked alternative can mutate either object.
				ambiguous = append(ambiguous, a, c)
			}

			env[name] = joined
		default:
			joined := b.joinPythonList(a, c, entry)
			if branch := local["*conditional*"].branch; branch != nil && (!branch.loop || a.variants == c.variants && a.listVersion == c.listVersion && entry.listVersion == joined.listVersion) && joined.listID != nil && joined.items == nil {
				joined.variants = b.branchVariants(a, c, decision)
			} else {
				joined.variants = nil
			}

			env[name] = joined
		}
	}

	for _, v := range ambiguous {
		v.invalidateList()
	}
}

func (b *bundleAnalysis) joinPythonList(a, c, entry bundleValue) bundleValue {
	v := joinBranchValue(a, c)
	if a.listID == nil {
		return v
	}

	v.listID, v.listVersion = a.listID, a.listID.version()
	if entry.listVersion == a.listID.version() && a.listVersion == c.listVersion && a.items != nil && c.items != nil {
		return v
	}

	prefix := b.commonListPrefix(a, c)
	if a.items != nil && c.items != nil && len(a.items) == len(c.items) && !slices.ContainsFunc(prefix, func(x bundleValue) bool { return !x.known }) {
		v.items, v.argvPrefix = prefix, nil
	} else {
		v.items, v.argvPrefix = nil, prefix
	}

	return v
}

func (b *bundleAnalysis) commonListPrefix(a, c bundleValue) []bundleValue {
	x, y := a.items, c.items
	if x == nil {
		x = a.argvPrefix
	}

	if y == nil {
		y = c.argvPrefix
	}

	n := min(len(x), len(y))
	if !b.spend(n) {
		return nil
	}

	prefix := make([]bundleValue, 0, n)
	for i := range n {
		item := mergeBundleValue(x[i], y[i])
		if !item.known {
			item = mergeBundleValue(bundleValue{literalPrefix: item.literalPrefix}, item)
		}

		prefix = append(prefix, item)
	}

	return prefix
}

// Only expand positional splats. A **mapping has no positional interpretation.
func (b *bundleAnalysis) expandPythonArguments(n *bundleNode, args []bundleValue) ([]string, []bundleValue) {
	names := make([]string, 0, len(args))

	values := make([]bundleValue, 0, len(args))
	for i, x := range args {
		if i >= len(n.argumentNames) || i+1 >= len(n.children) {
			return n.argumentNames, args
		}

		name := n.argumentNames[i]
		if name != "*" {
			names = append(names, name)
			values = append(values, x)

			continue
		}

		x = x.currentList()
		if !n.children[i+1].spread || x.items == nil || !b.spend(len(x.items)) {
			return n.argumentNames, args
		}

		names = append(names, make([]string, len(x.items))...)
		values = append(values, x.items...)
	}

	return names, values
}

func (b *bundleAnalysis) mergeBranchLists(lists pythonListBranch, local, env map[string]bundleValue) {
	lists.finish(b, local, env)

	for name, value := range local {
		switch name {
		case "*conditional-return*":
			env[name] = value
		case "*conditional*":
		default:
			if lists.handled(name) {
				continue
			}

			if env[name].unbound && !value.unbound {
				// Only the assigned path can reach a subsequent successful read.
				env[name] = value
			} else {
				env[name] = joinBranchValue(env[name], value)
			}
		}
	}
}

func (b *bundleAnalysis) compoundPythonValue(n *bundleNode, env map[string]bundleValue, previous, v bundleValue) bundleValue {
	if n.text == "+=" && previous.listID != nil {
		return b.extendList(env, previous.currentList(), v.currentList())
	}

	v.invalidateCompound(previous)

	return v
}

func (b *bundleAnalysis) bindCallArguments(fn *bundleFunction, n *bundleNode, args []bundleValue) ([]bundleValue, bool) {
	names := n.argumentNames
	if fn.python != nil && slices.Contains(names, "*") {
		names, args = b.expandPythonArguments(n, args)
	}

	return b.functionArguments(fn, names, args)
}

// Rows are immutable snapshots. Keep the common prefix as a fallback for
// unbounded spreads, loops and products larger than the evidence budget.
type (
	argvVariants struct{ rows []argvRow }
	argvRow      struct {
		words []bundleValue
		path  []argvChoice
	}
)

// Each evaluation of a branch has a distinct identity shared by every
// affected list. Copies and spreads must agree on shared decisions.
type argvChoice struct {
	branch      *byte
	alternative bool
}

func (r argvRow) compatible(other argvRow) bool {
	for _, a := range r.path {
		for _, b := range other.path {
			if a.branch == b.branch && a.alternative != b.alternative {
				return false
			}
		}
	}

	return true
}

const maxArgvVariants = 16

func argvRows(v bundleValue) []argvRow {
	if v.items != nil {
		return []argvRow{{words: v.items}}
	}

	if v.listID != nil && v.variants != nil {
		return v.variants.rows
	}

	return nil
}

func (b *bundleAnalysis) branchVariants(a, c bundleValue, decision *byte) *argvVariants {
	if a.variants != nil && a.variants == c.variants {
		return a.variants
	}

	x, y := argvRows(a), argvRows(c)
	if len(x) == 0 || len(y) == 0 || len(x)+len(y) > maxArgvVariants {
		return nil
	}

	rows := slices.Concat(x, y)

	total := 0
	for _, row := range rows {
		total += len(row.words) + len(row.path) + 1
	}

	if total > maxBundleBindings || !b.spend(total) {
		return nil
	}

	for i := range rows {
		rows[i].path = append(slices.Clip(rows[i].path), argvChoice{decision, i >= len(x)})
	}

	return &argvVariants{rows}
}

func (b *bundleAnalysis) extendVariants(a, c bundleValue) *argvVariants {
	if a.variants == nil && c.variants == nil {
		return nil
	}

	x, y := argvRows(a), argvRows(c)

	if len(x) == 0 || len(y) == 0 {
		return nil
	}

	var rows []argvRow

	total := 0

	for _, prefix := range x {
		for _, suffix := range y {
			if !b.spend(len(prefix.path) * len(suffix.path)) {
				return nil
			}

			if !prefix.compatible(suffix) {
				continue
			}

			size := len(prefix.words) + len(suffix.words) + len(prefix.path) + len(suffix.path)

			total += size
			if len(rows) >= maxArgvVariants || total > maxBundleBindings || !b.spend(size) {
				return nil
			}

			row := argvRow{words: make([]bundleValue, 0, len(prefix.words)+len(suffix.words)), path: slices.Clone(prefix.path)}

			row.words = append(append(row.words, prefix.words...), suffix.words...)
			for _, choice := range suffix.path {
				if !slices.Contains(prefix.path, choice) {
					row.path = append(row.path, choice)
				}
			}

			rows = append(rows, row)
		}
	}

	if len(rows) == 0 {
		return nil
	}

	return &argvVariants{rows}
}
