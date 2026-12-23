// Package language identifies candidate languages, not trusted file types or
// implemented analysis capabilities. Detection never suppresses byte checks.
package language

import (
	"path"
	"strings"

	"github.com/skarm/scout/report"
)

const (
	maxDetectedPrefixBytes = 512
)

// Normalize also accepts conventional Markdown fence aliases. Unknown labels
// remain unknown, rather than becoming arbitrary output fields or parser names.
//
//nolint:gochecknoglobals // Read-only language alias metadata shared by document classification.
var aliases = map[string]string{
	"go":                     Go,
	"golang":                 Go,
	"py":                     Python,
	"python":                 Python,
	"python2":                Python,
	"python3":                Python,
	ExecutableSh:             Shell,
	ExecutableBash:           Shell,
	ExecutableDash:           Shell,
	ExecutableZsh:            Shell,
	ExecutableKsh:            Shell,
	"shell":                  Shell,
	"shellscript":            Shell,
	"js":                     JavaScript,
	"javascript":             JavaScript,
	"node":                   JavaScript,
	"nodejs":                 JavaScript,
	"jsx":                    JavaScript,
	"ts":                     TypeScript,
	"typescript":             TypeScript,
	"tsx":                    TypeScript,
	"ps1":                    PowerShell,
	ExecutablePowerShell:     PowerShell,
	ExecutablePowerShellCore: PowerShell,
	"bat":                    batch,
	"batch":                  batch,
	"cmd":                    batch,
	"rb":                     Ruby,
	"ruby":                   Ruby,
	"pl":                     Perl,
	"perl":                   Perl,
	"php":                    PHP,
	"lua":                    Lua,
	"rs":                     Rust,
	"rust":                   Rust,
	"c":                      C,
	"h":                      C,
	"cpp":                    CPP,
	"c++":                    CPP,
	"cxx":                    CPP,
	"cc":                     CPP,
	"hpp":                    CPP,
	"hxx":                    CPP,
	"cs":                     cSharp,
	"csharp":                 cSharp,
	"c#":                     cSharp,
	"java":                   Java,
	"kt":                     kotlin,
	"kts":                    kotlin,
	"kotlin":                 kotlin,
	"swift":                  swift,
	"r":                      r,
	"sql":                    SQL,
	"json":                   JSON,
	"jsonl":                  JSON,
	"ndjson":                 JSON,
	"code-workspace":         JSON,
	"jsonc":                  JSON,
	"json5":                  JSON,
	"yaml":                   YAML,
	"yml":                    YAML,
	"toml":                   TOML,
	"xml":                    xml,
	"svg":                    xml,
	"html":                   html,
	"htm":                    html,
	"ini":                    INI,
	"cfg":                    INI,
	"env":                    INI,
	"hcl":                    hcl,
	"tf":                     hcl,
	"tfvars":                 hcl,
	"dockerfile":             dockerfile,
	"containerfile":          dockerfile,
	"makefile":               makefile,
	"make":                   makefile,
	"gomod":                  GoMod,
	DependencyManifest:       DependencyManifest,
	"md":                     Markdown,
	"markdown":               Markdown,
	"mdc":                    Markdown,
	"mdown":                  Markdown,
	"txt":                    Text,
	"text":                   Text,
	"plaintext":              Text,
	"output":                 Text,
	"rst":                    Text,
	"csv":                    Text,
	"tsv":                    Text,
}

//nolint:gochecknoglobals // Read-only language alias metadata shared by document classification.
var extensionAliases = map[string]string{
	"mjs":   "js",
	"cjs":   "js",
	"mts":   "ts",
	"cts":   "ts",
	"pyw":   "py",
	"pyi":   "py",
	"psm1":  "ps1",
	"psd1":  "ps1",
	"phtml": PHP,
	"php3":  PHP,
	"php4":  PHP,
	"php5":  PHP,
	"php7":  PHP,
	"php8":  PHP,
	"rake":  Ruby,
}

//nolint:gochecknoglobals // Read-only language alias metadata shared by document classification.
var basenameLanguages = map[string]string{
	"dockerfile":    dockerfile,
	"containerfile": dockerfile,
	"makefile":      makefile,
	"gnumakefile":   makefile,
	"gemfile":       Ruby,
	"rakefile":      Ruby,
	".bashrc":       Shell,
	".bash_profile": Shell,
	".zshrc":        Shell,
	".profile":      Shell,
	".env":          INI,
	"go.mod":        GoMod,
	"uv.lock":       TOML,
	"poetry.lock":   TOML,
	"pipfile":       TOML,
	"cargo.lock":    TOML,
	"go.sum":        DependencyManifest,
	// Requirements use the dedicated dependency inventory, including its
	// partial/unsupported statuses. They have no separate language parser.
	"requirements.txt": Text,
	"pipfile.lock":     JSON,
	"readme":           Markdown,
	"license":          Text,
	"licence":          Text,
	"copying":          Text,
	"notice":           Text,
}

// Hint contains only scanner-owned labels; source excerpts are never echoed.
type Hint = report.LanguageHint

func Normalize(s string) string {
	if id, ok := aliases[strings.ToLower(s)]; ok {
		return id
	}

	return Unknown
}

func Structured(id string) bool {
	return id != Unknown && id != Text && id != Markdown
}

// JSONDependencyManifest reports whether a basename is a supported JSON dependency manifest.
func JSONDependencyManifest(name string) bool {
	switch strings.ToLower(name) {
	case "package.json", "package-lock.json", "npm-shrinkwrap.json", "pipfile.lock":
		return true
	default:
		return false
	}
}

// Detect preserves conflicting candidates instead of trusting one declaration.
// Content heuristics are intentionally narrow; this is not language recognition.
func Detect(name, data string) []Hint {
	var out []Hint

	add := func(id, basis string) {
		if id != Unknown {
			out = append(out, Hint{Language: id, Basis: basis})
		}
	}
	base := strings.ToLower(path.Base(name))

	ext := strings.TrimPrefix(strings.ToLower(path.Ext(base)), ".")
	if alias, ok := extensionAliases[ext]; ok {
		ext = alias
	}

	add(Normalize(ext), "extension")

	if id, ok := basenameLanguages[base]; ok {
		add(id, "basename")
	}

	prefix := data
	if len(prefix) > maxDetectedPrefixBytes {
		prefix = prefix[:maxDetectedPrefixBytes]
	}

	prefix = strings.TrimPrefix(prefix, "\ufeff")
	if hint, ok := Shebang(strings.TrimPrefix(data, "\ufeff")); ok {
		// Node is a compatible launcher for typed source. Keep its
		// provenance without scheduling a second, JavaScript-only parse.
		if hint.Language == JavaScript && Normalize(ext) == TypeScript {
			hint.Language = TypeScript
		}

		add(hint.Language, hint.Basis)
	}

	out = append(out, prefixHints(prefix)...)

	return out
}

func prefixHints(prefix string) []Hint {
	var out []Hint

	add := func(id, basis string) { out = append(out, Hint{Language: id, Basis: basis}) }
	trimmed := strings.TrimSpace(prefix)
	// JSON can be renamed or embedded in an otherwise unrecognized file. This
	// is only a candidate; syntax and duplicate keys are checked by the backend.
	if len(trimmed) > 1 && (trimmed[0] == '{' || trimmed[0] == '[') {
		next := strings.TrimSpace(trimmed[1:])
		if strings.HasPrefix(next, "\"") || strings.HasPrefix(next, "{") {
			add(JSON, "content-prefix")
		}
	}

	if strings.HasPrefix(trimmed, "<?php") {
		add(PHP, "content-prefix")
	}
	// A renamed Go file can still reach the Go parser. This is only a candidate:
	// the parser will reject false positives and preserve incomplete coverage.
	if strings.HasPrefix(trimmed, "package ") {
		line, _, _ := strings.Cut(trimmed, "\n")
		if !strings.Contains(line, ";") {
			add(Go, "content-prefix")
		}
	}

	return out
}
