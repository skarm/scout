package python

import (
	"sort"
)

const (
	maxStateForkDepth  = 32
	maxValueMergeDepth = 16
	maxContentsDepth   = 16
)

type pyValuePair struct {
	xm, ym *pyMapping
	xi, yi *pyInstance
	xs, ys *pySequence
}

// An alias may be reached through a shorter path after a deeper visit
// exhausted the depth limit. Refill the same container on strict decreases
// only, so cycles terminate and other aliases keep their identity.
type visitDepths[K comparable] map[K]int

func (d *visitDepths[K]) admit(container K, depth int) bool {
	if previous, ok := (*d)[container]; ok && previous <= depth {
		return false
	}

	if *d == nil {
		*d = make(visitDepths[K])
	}

	(*d)[container] = depth

	return true
}

type pyFork struct {
	depths                   visitDepths[pyMeaning]
	defaultDepths            visitDepths[*pyFunction]
	states                   map[*pyState]*pyState
	seen                     map[*pyInstance]*pyInstance
	sequences                map[*pySequence]*pySequence
	mappings                 map[*pyMapping]*pyMapping
	originalObjects, objects *pyObjectStore
	work                     *pyStateWork
}

// Branch/definition exploration must not mutate shared instance fields. Keep
// aliases inside a fork, then conservatively join both possible field states.
func (s *pyState) fork() *pyState { return s.forkWithin(nil) }

func (s *pyState) forkWithin(work *pyStateWork) *pyState {
	c := pyFork{
		work:            work,
		states:          map[*pyState]*pyState{},
		seen:            map[*pyInstance]*pyInstance{},
		sequences:       map[*pySequence]*pySequence{},
		mappings:        map[*pyMapping]*pyMapping{},
		originalObjects: s.objects,
		objects: &pyObjectStore{
			classes:  map[*pyClass]map[string]pyValue{},
			defaults: map[*pyFunction]map[string]pyValue{},
		},
	}

	state := c.state(s, 0)
	for function := range s.objects.defaults {
		if !work.step() {
			break
		}

		c.functionDefaults(function, 0)
	}

	return state
}

func (c *pyFork) value(v pyValue, depth int) pyValue {
	if !c.work.step() || depth > maxStateForkDepth {
		return pyValue{origins: v.origins}
	}

	switch meaning := v.meaning.(type) {
	case *pySequence:
		v.meaning = c.sequence(meaning, depth)
	case *pyInstance:
		v.meaning = c.instance(meaning, depth)
	case *pyMapping:
		v.meaning = c.mapping(meaning, depth)
	case *pyClass:
		c.classAttributes(meaning, depth)
	case *pySuper:
		v.meaning = &pySuper{owner: meaning.owner, receiver: c.value(meaning.receiver, depth+1)}
	case *pyCallable:
		c.functionDefaults(meaning.function, depth)

		if meaning.receiver != nil {
			receiver := c.value(*meaning.receiver, depth+1)
			v.meaning = &pyCallable{
				function:       meaning.function,
				receiver:       &receiver,
				bindingUnknown: meaning.bindingUnknown,
			}
		}
	}

	return v
}

func (c *pyFork) sequence(original *pySequence, depth int) *pySequence {
	sequence := c.sequences[original]
	if sequence == nil {
		sequence = &pySequence{items: make([]pyValue, len(original.items))}
		c.sequences[original] = sequence
	}

	if !c.depths.admit(sequence, depth) {
		return sequence
	}

	for i, item := range original.items {
		if !c.work.step() {
			return sequence
		}

		sequence.items[i] = c.value(item, depth+1)
	}

	return sequence
}

func (c *pyFork) instance(original *pyInstance, depth int) *pyInstance {
	instance := c.seen[original]
	if instance == nil {
		instance = &pyInstance{typ: original.typ, fields: map[string]pyValue{}}
		c.seen[original] = instance
	}

	if !c.depths.admit(instance, depth) {
		return instance
	}

	c.classAttributes(original.typ, depth)

	for _, key := range sortedPyKeys(original.fields, c.work) {
		if c.work.failed() {
			return instance
		}

		instance.fields[key] = c.value(original.fields[key], depth+1)
	}

	return instance
}

func (c *pyFork) mapping(original *pyMapping, depth int) *pyMapping {
	mapping := c.mappings[original]
	if mapping == nil {
		mapping = &pyMapping{entries: map[string]pyValue{}}
		c.mappings[original] = mapping
	}

	if !c.depths.admit(mapping, depth) {
		return mapping
	}

	for _, key := range sortedPyKeys(original.entries, c.work) {
		if c.work.failed() {
			return mapping
		}

		mapping.entries[key] = c.value(original.entries[key], depth+1)
	}

	return mapping
}

func (c *pyFork) classAttributes(class *pyClass, depth int) {
	if class == nil {
		return
	}

	for _, base := range class.mro {
		if !c.work.step() {
			return
		}

		if !c.depths.admit(base, depth) {
			continue
		}

		attrs := base.attrs
		if changed := c.originalObjects.classes[base]; changed != nil {
			attrs = changed
		}

		cloned := map[string]pyValue{}

		c.objects.classes[base] = cloned
		for _, name := range sortedPyKeys(attrs, c.work) {
			if c.work.failed() {
				return
			}

			cloned[name] = c.value(attrs[name], depth+1)
		}
	}
}

func (c *pyFork) functionDefaults(function *pyFunction, depth int) {
	if function == nil {
		return
	}

	defaults := c.originalObjects.defaults[function]
	if defaults == nil {
		defaults = function.defaults
	}

	// An empty original needs no isolated mutable values. Keep an explicit
	// empty override of populated originals, which must not fall back to them.
	if len(defaults) == 0 && len(function.defaults) == 0 {
		return
	}

	if !c.defaultDepths.admit(function, depth) {
		return
	}

	cloned := map[string]pyValue{}

	c.objects.defaults[function] = cloned
	for _, name := range sortedPyKeys(defaults, c.work) {
		if c.work.failed() {
			return
		}

		cloned[name] = c.value(defaults[name], depth+1)
	}
}

func (c *pyFork) state(old *pyState, depth int) *pyState {
	if old == nil {
		return nil
	}

	if existing := c.states[old]; existing != nil {
		return existing
	}

	r := old.cloneWithin(c.work)
	r.objects = c.objects

	c.states[old] = r
	if c.work.failed() {
		return r
	}

	if depth > maxStateForkDepth {
		clear(r.names)
		r.blockedBuiltins = true
		r.parent = nil
		r.global = r

		return r
	}

	r.parent, r.global = c.state(old.parent, depth+1), c.state(old.global, depth+1)
	for _, k := range sortedPyKeys(r.names, c.work) {
		if c.work.failed() {
			return r
		}

		r.names[k] = c.value(r.names[k], 0)
	}

	for original, mapped := range old.forks {
		if !c.work.step() {
			return r
		}

		if c.states[original] == nil {
			c.states[original] = c.state(mapped, depth+1)
		}
	}

	r.forks = c.states

	return r
}

// Containers can be aliased and changed after binding. Refresh their taint
// from current contents, with a depth cap for cyclic mappings.
func pyContents(v pyValue) pyValue {
	return pyContentsWithin(v, nil)
}

func pyContentsWithin(v pyValue, work *pyStateWork) pyValue {
	var seen visitDepths[*pyMapping]

	var collect func(pyValue, int) pyValue

	collect = func(item pyValue, depth int) pyValue {
		if item.mapping() == nil {
			return item
		}

		if depth > maxContentsDepth {
			return joinPy(item)
		}

		// The first traversal already contributes the current contents to
		// the result. A repeated alias may carry a stale pre-write snapshot.
		if !seen.admit(item.mapping(), depth) {
			return pyValue{}
		}

		out := pyValue{}
		for _, key := range sortedPyKeys(item.mapping().entries, work) {
			out = joinPy(out, collect(item.mapping().entries[key], depth+1))

			if work.failed() {
				return pyValue{}
			}
		}

		return out
	}
	if v.mapping() != nil {
		v.origins = collect(v, 0).origins
	}

	if work.failed() {
		return pyValue{}
	}

	return v
}

// Join branch effects in the current namespace and in explicitly reachable
// global/nonlocal owners. Forks redirect function closures without cloning
// function identities or allowing hypothetical definition scans to write back.
func mergePyBranches(s, a, b *pyState) {
	mergePyBranchesWithin(s, a, b, &pyMerge{values: map[pyValuePair]pyValue{}})
}

func mergePyBranchesWithin(s, a, b *pyState, memo *pyMerge) {
	r := mergePyWithin(a, b, memo)

	type ownerUpdate struct{ owner, merged *pyState }

	var updates []ownerUpdate

	visited := map[*pyState]bool{s: true}
	for _, root := range []*pyState{s.parent, s.global} {
		for owner := root; owner != nil && !visited[owner]; owner = owner.parent {
			if !memo.work.step() {
				return
			}

			visited[owner] = true

			x, y := a.forks[owner], b.forks[owner]
			if x == nil {
				x = owner
			}

			if y == nil {
				y = owner
			}

			merged := mergePyWithin(x, y, memo)
			updates = append(updates, ownerUpdate{owner: owner, merged: merged})
		}
	}

	if memo.work.failed() {
		return
	}

	for _, update := range updates {
		update.owner.names, update.owner.blockedBuiltins = update.merged.names, update.merged.blockedBuiltins
	}

	r.parent, r.global, r.forks = s.parent, s.global, s.forks
	s.objects.classes = r.objects.classes
	s.objects.defaults = r.objects.defaults
	s.objects.revision++
	r.objects = s.objects
	*s = *r
}

func mergeObjectStores(a, b *pyObjectStore, memo *pyMerge) *pyObjectStore {
	return &pyObjectStore{
		classes:  mergeObjectFields(a.classes, b.classes, func(class *pyClass) map[string]pyValue { return class.attrs }, memo),
		defaults: mergeObjectFields(a.defaults, b.defaults, func(function *pyFunction) map[string]pyValue { return function.defaults }, memo),
	}
}

func mergeObjectFields[K comparable](a, b map[K]map[string]pyValue, initial func(K) map[string]pyValue, memo *pyMerge) map[K]map[string]pyValue {
	merged := map[K]map[string]pyValue{}

	for object := range a {
		if !memo.work.step() {
			return merged
		}

		merged[object] = map[string]pyValue{}
	}

	for object := range b {
		if !memo.work.step() {
			return merged
		}

		merged[object] = map[string]pyValue{}
	}

	for object, attrs := range merged {
		if !memo.work.step() {
			return merged
		}

		x, y := a[object], b[object]
		if x == nil {
			x = initial(object)
		}

		if y == nil {
			y = initial(object)
		}

		mergePyFields(attrs, x, y, 0, memo)
	}

	return merged
}

func sortedPyKeys(entries map[string]pyValue, work *pyStateWork) []string {
	// Admit the complete index before allocating or sorting. A nested graph
	// can grow even when each individual mapping has a fixed entry limit.
	for range len(entries) {
		if !work.step() {
			return nil
		}
	}

	keys := make([]string, 0, len(entries))
	for key := range entries {
		keys = append(keys, key)
	}

	sort.Strings(keys)

	return keys
}

func mergePyValue(x, y pyValue) pyValue {
	return mergePyValueMemo(x, y, 0, &pyMerge{values: map[pyValuePair]pyValue{}})
}

func mergePyValueMemo(x, y pyValue, depth int, memo *pyMerge) pyValue {
	if !memo.work.step() {
		return pyValue{}
	}

	xs, _ := x.meaning.(*pySequence)
	ys, _ := y.meaning.(*pySequence)
	key := pyValuePair{xm: x.mapping(), ym: y.mapping(), xi: x.instance(), yi: y.instance(), xs: xs, ys: ys}

	z := mergePyScalars(x, y, depth, memo)

	if key == (pyValuePair{}) || depth >= maxValueMergeDepth {
		return z
	}

	// Aliases share a container, but each binding has its own trace and truth.
	if old, ok := memo.values[key]; ok {
		z.meaning = old.meaning
	} else {
		z.meaning = mergedContainerShape(x, y)
		memo.values[key] = pyValue{meaning: z.meaning}
	}

	if z.meaning != nil && memo.depths.admit(z.meaning, depth) {
		fillMergedContainer(x, y, z, depth, memo)
	}

	return z
}

func mergePyScalars(x, y pyValue, depth int, memo *pyMerge) pyValue {
	z := joinPy(x, y)
	if x.truth == y.truth {
		z.truth = x.truth
	}

	switch meaning := x.meaning.(type) {
	case pySymbol, pyLiteral, *pyClass:
		if x.meaning == y.meaning {
			z.meaning = meaning
		}
	case *pyCallable:
		z.meaning = mergeCallable(meaning, y.callable(), depth, memo)
	case *pySuper:
		other := y.super()
		if other != nil && other.owner == meaning.owner && depth < maxValueMergeDepth {
			z.meaning = &pySuper{
				owner:    meaning.owner,
				receiver: mergePyValueMemo(meaning.receiver, other.receiver, depth+1, memo),
			}
		}
	}

	return z
}

func mergeCallable(x, y *pyCallable, depth int, memo *pyMerge) pyMeaning {
	if y == nil || x.function != y.function {
		return nil
	}

	callable := &pyCallable{function: x.function, bindingUnknown: x.bindingUnknown || y.bindingUnknown}
	if x.receiver == y.receiver {
		callable.receiver = x.receiver
	} else if x.receiver != nil && y.receiver != nil {
		receiver := mergePyValueMemo(*x.receiver, *y.receiver, depth+1, memo)
		callable.receiver = &receiver
	} else {
		callable.bindingUnknown = true
	}

	return callable
}

func mergedContainerShape(x, y pyValue) pyMeaning {
	switch meaning := x.meaning.(type) {
	case *pyMapping:
		if y.mapping() != nil {
			return &pyMapping{entries: map[string]pyValue{}}
		}
	case *pySequence:
		if len(meaning.items) > 0 && len(meaning.items) == len(y.elements()) {
			return &pySequence{items: make([]pyValue, len(meaning.items))}
		}
	case *pyInstance:
		return mergedInstanceShape(meaning, y.instance())
	}

	return nil
}

func mergedInstanceShape(x, y *pyInstance) pyMeaning {
	if x == y {
		return x
	}

	if y != nil && x.typ == y.typ {
		return &pyInstance{typ: x.typ, fields: map[string]pyValue{}}
	}

	return nil
}

func fillMergedContainer(x, y, z pyValue, depth int, memo *pyMerge) {
	switch meaning := z.meaning.(type) {
	case *pyMapping:
		mergePyFields(meaning.entries, x.mapping().entries, y.mapping().entries, depth, memo)
	case *pySequence:
		for i, item := range x.elements() {
			if !memo.work.step() {
				return
			}

			meaning.items[i] = mergePyValueMemo(item, y.elements()[i], depth+1, memo)
		}
	case *pyInstance:
		if x.instance() != y.instance() {
			mergePyFields(meaning.fields, x.instance().fields, y.instance().fields, depth, memo)
		}
	}
}

func mergePyFields(out, x, y map[string]pyValue, depth int, memo *pyMerge) {
	for _, k := range sortedPyKeys(x, memo.work) {
		if memo.work.failed() {
			return
		}

		out[k] = mergePyValueMemo(x[k], y[k], depth+1, memo)
	}

	for _, k := range sortedPyKeys(y, memo.work) {
		if memo.work.failed() {
			return
		}

		if _, ok := x[k]; !ok {
			out[k] = mergePyValueMemo(pyValue{}, y[k], depth+1, memo)
		}
	}
}
