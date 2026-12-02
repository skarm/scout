package skillworkflow

import (
	"iter"
	"path"
	"strings"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/syntax/language"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/report"
)

type configSearch struct {
	dir, file, lang string
}

func runtimeConfig(root string, model launch) (configSearch, bool) {
	switch model.language {
	case language.JavaScript, language.TypeScript:
		dir := root
		if model.helper != "" {
			dir = path.Dir(path.Join(root, model.helper))
		}

		return configSearch{dir: dir, file: "package.json", lang: language.JSON}, true
	case language.Go:
		// The Go command finds module and workspace files relative to the
		// working directory, independently of the explicit source argument.
		return configSearch{dir: root, file: "go.mod", lang: language.GoMod}, true
	default:
		return configSearch{}, false
	}
}

func (s configSearch) paths() iter.Seq[string] {
	return func(yield func(string) bool) {
		for dir := s.dir; s.lang != language.JSON || path.Base(dir) != "node_modules"; dir = path.Dir(dir) {
			if !yield(path.Join(dir, s.file)) || dir == "." {
				return
			}
		}
	}
}

func (b *Batch) retainRuntimeConfig(docs map[string]document.File, search configSearch, bytes *int) {
	for name := range search.paths() {
		if _, found := docs[name]; found {
			b.retain(docs, name, search.lang, bytes)
			return
		}
	}
}

func (b *Batch) checkRuntime(files []report.File, spellings *pathSpellings, root string, model launch) report.SkillWorkflowReason {
	if model.language == language.TypeScript && strings.Contains("/"+path.Join(root, model.helper)+"/", "/node_modules/") {
		return report.WorkflowRuntime
	}

	search, needsConfig := runtimeConfig(root, model)
	if !needsConfig {
		return ""
	}

	if model.language == language.Go {
		for name := range (configSearch{dir: root, file: "go.work"}).paths() {
			if spellings.has(name) {
				return report.WorkflowRuntime
			}
		}
	}

	for name := range search.paths() {
		if !spellings.exact(name) {
			return report.WorkflowRuntime
		}

		if meta, found := entry(files, name); found {
			config := b.helpers[name]
			if config.limited {
				return report.WorkflowLimit
			}

			if meta.Status != report.CaptureCaptured || !validRuntimeConfig(config.unit, search.lang, model.commonJS) ||
				model.language == language.Go && spellings.has(path.Join(path.Dir(name), "vendor")) {
				return report.WorkflowRuntime
			}

			break
		}

		if spellings.has(name) {
			return report.WorkflowRuntime
		}
	}

	return ""
}

func (s consumerSpec) nodeRuntime() (launch, bool) {
	if s.tool != language.JavaScript || s.isolated {
		return launch{}, false
	}

	return launch{language: s.tool, helper: s.helper, commonJS: path.Ext(s.helper) != ".cjs"}, true
}

func (b *Batch) consumerRuntime(inventory report.Artifact, spellings *pathSpellings, root string, spec consumerSpec) report.SkillWorkflowReason {
	if model, ok := spec.nodeRuntime(); ok {
		if !inventory.InventoryComplete {
			return report.WorkflowRuntime
		}

		return b.checkRuntime(inventory.Files, spellings, root, model)
	}

	if spec.tool == language.Python && !spec.isolated {
		// Isolated mode removes the script directory from Python's import path.
		// A shorter eval can be verified if no captured local modules can shadow
		// the standard library, including indirect imports made by json.
		if spec.helper != "" || !inventory.InventoryComplete || pythonLocalModules(inventory.Files, root) {
			return report.WorkflowRuntime
		}
	}

	return ""
}

func pythonLocalModules(files []report.File, root string) bool {
	for _, file := range files {
		name := file.Path

		ext := strings.ToLower(path.Ext(name))
		if ext != ".py" && ext != ".pyc" && ext != ".so" && ext != ".pyd" {
			continue
		}

		dir := path.Dir(name)
		if dir == root || path.Dir(dir) == root && strings.HasPrefix(strings.ToLower(path.Base(name)), "__init__.") {
			return true
		}
	}

	return false
}

func validRuntimeConfig(unit document.Unit, lang string, commonJS bool) bool {
	if unit.Status != report.UnitParsedLimited {
		return false
	}

	switch lang {
	case language.GoMod:
		module, ok := unit.Tree.(parse.GoModTree)
		return ok && module.File != nil
	case language.JSON:
		pkg, ok := unit.Tree.(parse.JSONTree)
		if !ok || pkg.Root == nil || pkg.Root.Kind != jsonconfig.KindObject {
			return false
		}

		kind := pkg.Root.Get("type")

		return kind == nil || kind.Kind == jsonconfig.KindString && (kind.String == "commonjs" || kind.String == "module" && !commonJS)
	default:
		return false
	}
}
