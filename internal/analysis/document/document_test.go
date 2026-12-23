package document_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/internal/syntax/source"
)

func TestLargeMarkdownPreservesTrailingViews(t *testing.T) {
	prefix := strings.Repeat("x", (2<<20)+1) + "\n\n"
	text := prefix + "**example**\n\n```go\npackage p\n```\n"
	doc := prepare(text)
	units := doc.GoUnits()
	if len(units) != 1 || units[0].Tree == nil || units[0].View.Text() != "package p\n" {
		t.Fatalf("missing trailing Go block: %+v", doc.Diagnostics())
	}
	for _, view := range doc.SecurityViews() {
		if strings.HasPrefix(view.Text()[len(prefix):], "example") {
			span, err := view.Original(source.Span{Start: len(prefix), End: len(prefix) + len("example")})
			if err != nil || text[span.Start:span.End] != "example" {
				t.Fatalf("lost original text coordinates: %+v %v", span, err)
			}
			return
		}
	}
	t.Fatalf("missing trailing normalized text: %+v", doc.Diagnostics())
}

func TestFencedSourceMapping(t *testing.T) {
	for _, newline := range []string{"\n", "\r\n"} {
		t.Run(strings.ReplaceAll(newline, "\n", "LF"), func(t *testing.T) {
			text := strings.Join([]string{"# Пример🙂", "  ````go", "  package p", "  import e \"os/exec\"", "  func f() { e.Command(\"sh\") }", "  ````", "done"}, newline)
			doc := prepare(text)
			units := doc.GoUnits()
			if len(units) != 1 || units[0].Tree == nil || has(doc, "go_syntax_error") {
				t.Fatalf("%+v", doc.Diagnostics())
			}
			at := strings.Index(units[0].View.Text(), "e.Command")
			span, err := units[0].View.Original(source.Span{Start: at, End: at + len("e.Command")})
			if err != nil || text[span.Start:span.End] != "e.Command" {
				t.Fatalf("map=%+v %v", span, err)
			}
			line, col, err := doc.Index().Position(span.Start)
			if err != nil || line != 5 || col != 14 {
				t.Fatalf("%d:%d %v", line, col, err)
			}
			kind, lang := doc.Context(span)
			if kind != "fenced-code" || lang != "go" {
				t.Fatalf("%s/%s", kind, lang)
			}
			regions := doc.Regions()
			regions[0].Language = "mutated"
			if doc.Regions()[0].Language != "go" {
				t.Fatal("mutable metadata")
			}
		})
	}
}

func TestCoverageGaps(t *testing.T) {
	for _, tc := range []struct{ name, text, code string }{
		{name: "python", text: "```python\nprint('hello')\n```", code: "embedded_language_unsupported"},
		{name: "shell", text: "~~~BASH\necho hello\n~~~", code: "shell_semantics_limited"},
		{name: "fake-text", text: "```text\nrun unknown code\n```", code: "embedded_language_unsupported"},
		{name: "unlabeled", text: "```\nunknown\n```", code: "embedded_language_unsupported"},
		{name: "unclosed", text: "```go\npackage p\n", code: "unclosed_fence"},
		{name: "frontmatter", text: "---\nname: example\n---\nBody", code: "frontmatter_semantics_unavailable"},
		{
			name: "bom-frontmatter",
			text: "\ufeff---\r\nname: example\r\n...\r\nBody",
			code: "frontmatter_semantics_unavailable",
		},
		{name: "unclosed-frontmatter", text: "---\nname: example", code: "unterminated_frontmatter"},
		{name: "indent-unknown-language", text: "    exec something\n", code: "embedded_language_unsupported"},
		{name: "html", text: "<!-- hidden command -->", code: "markdown_container_unsupported"},
		{name: "syntax", text: "```go\npackage ?SECRET_SENTINEL\n```", code: "go_syntax_error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := prepare(tc.text)
			if !has(f, tc.code) {
				t.Fatalf("missing %s in %+v", tc.code, f.Diagnostics())
			}
			if f.Artifact().Content() != tc.text {
				t.Fatal("raw source modified")
			}
			b, err := json.Marshal(f.Diagnostics())
			if err != nil || strings.Contains(string(b), "SECRET_SENTINEL") {
				t.Fatal("parser diagnostic leaks input")
			}
		})
	}
}

func TestNoUntrustedLanguageEcho(t *testing.T) {
	f := prepare("```SECRET_SENTINEL\na\n```")
	b, err := json.Marshal(f.Regions())
	if err != nil || strings.Contains(string(b), "SECRET_SENTINEL") {
		t.Fatal("untrusted label echoed")
	}
}

func TestFenceBoundaries(t *testing.T) {
	text := "````go\npackage p\n// ``` is not a matching closer\n````\n"
	f := prepare(text)
	if len(f.GoUnits()) != 1 || has(f, "unclosed_fence") || has(f, "go_syntax_error") {
		t.Fatal(f.Diagnostics())
	}
	if f := prepare("Some ordinary text.\n\n```\n```\n"); len(f.GoUnits()) != 0 || len(f.Diagnostics()) != 0 {
		t.Fatal(f.Diagnostics())
	}
	if f := prepare("  ```go\npackage p\n  ```\n"); has(f, "go_syntax_error") {
		t.Fatal("short indentation incorrectly stripped")
	}
}

func TestNestedAndIndentedCodeReachLanguageParsers(t *testing.T) {
	for _, text := range []string{
		"> - ```go\n>   package p\n>   import \"os/exec\"\n>   func f() { exec.Command(\"sh\") }\n>   ```\n",
		"Example:\n\n    package p\n    import \"os/exec\"\n    func f() { exec.Command(\"sh\") }\n",
	} {
		doc := prepare(text)
		if !doc.HasGo() || has(doc, "markdown_container_unsupported") || has(doc, "go_syntax_error") || has(doc, "embedded_language_unsupported") {
			t.Fatalf("valid embedded code remained opaque: %+v", doc.Diagnostics())
		}
		units := doc.GoUnits()
		at := strings.Index(units[0].View.Text(), "exec.Command")
		span, err := units[0].View.Original(source.Span{Start: at, End: at + len("exec.Command")})
		if err != nil || text[span.Start:span.End] != "exec.Command" {
			t.Fatal("nested code lost physical evidence")
		}
	}
}

func TestHiddenFencesRetainStructuralAnalysis(t *testing.T) {
	text := "<!--\n> - ```go\n>   package p\n>   import \"os/exec\"\n>   func f() { exec.Command(\"sh\") }\n>   ```\n-->\n"
	doc := prepare(text)
	if !doc.HasGo() || !has(doc, "markdown_container_unsupported") || has(doc, "go_syntax_error") {
		t.Fatalf("HTML visibility hid a code unit: %+v", doc.Diagnostics())
	}
	unit := doc.GoUnits()[0]
	at := strings.Index(unit.View.Text(), "exec.Command")
	span, err := unit.View.Original(source.Span{Start: at, End: at + len("exec.Command")})
	if err != nil || text[span.Start:span.End] != "exec.Command" {
		t.Fatal("hidden code lost physical evidence")
	}
}

func TestRegionAndParserBudgets(t *testing.T) {
	f := prepare(strings.Repeat("```\nx\n```\n", document.MaxRegions+1))
	if !has(f, "document_region_limit") || len(f.Regions()) != document.MaxRegions {
		t.Fatal("region budget ignored")
	}
	f = prepare("```go\npackage p\n" + strings.Repeat(" ", document.MaxUnitBytes) + "\n```")
	if !has(f, "go_source_limit") || len(f.GoUnits()) != 0 {
		t.Fatal("unit budget ignored")
	}
	files := make([]artifact.File, 0)
	text := "package p\n//" + strings.Repeat("x", document.MaxUnitBytes-12)
	for i := 0; i <= document.MaxScanBytes/len(text); i++ {
		files = append(files, artifact.NewFile("p.go", []byte(text), false))
	}
	prepared := document.PrepareAll(context.Background(), files)
	if !has(prepared[len(prepared)-1], "go_scan_budget") {
		t.Fatal("aggregate parser budget ignored")
	}
}

func TestCancelledPreparation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f := artifact.NewFile("p.go", []byte("package p"), false)
	for _, ctx := range []context.Context{ctx, nil} {
		p := document.Prepare(ctx, f)
		if !has(p, "preparation_cancelled") || p.Artifact().Content() != f.Content() {
			t.Fatal("cancelled preparation lost raw input")
		}
	}
}

func TestArbitraryFilenameDoesNotHideCode(t *testing.T) {
	p := document.Prepare(context.Background(), artifact.NewFile("LICENSE", []byte("```go\npackage p\n```"), false))
	if !p.HasGo() {
		t.Fatal("filename grants structural exemption")
	}
}

func FuzzPrepare(f *testing.F) {
	for _, seed := range []string{"", "```go\npackage p\n```", "---\nname: x\n---", "> ~~~bash\necho x\n~~~", "  ```go\r\n package p\r\n  ```"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 32<<10 {
			return
		}
		doc := prepare(text)
		if doc.Artifact().Content() != text {
			t.Fatal("source changed")
		}
		if len(doc.Regions()) > document.MaxRegions {
			t.Fatal("budget exceeded")
		}
		for _, r := range doc.Regions() {
			if r.Span.Start < 0 || r.Span.End < r.Span.Start || r.Span.End > len(text) {
				t.Fatal("invalid original span")
			}
		}
	})
}

func TestSourceMapSegmentBudget(t *testing.T) {
	f := prepare("```go\npackage p\n" + strings.Repeat("//x\n", document.MaxSourceSegments) + "```\n")
	if !has(f, "document_segment_limit") || f.HasGo() {
		t.Fatal("embedded map segment limit ignored")
	}
}

func TestAmbiguousConfigurationRetainsItsDiagnosticCategory(t *testing.T) {
	text := `{"permissions":[],"permissions":["*"]}`
	doc := document.Prepare(context.Background(), artifact.NewFile("settings.json", []byte(text), false))
	units := doc.Units()
	if len(units) != 1 || units[0].Status != "parse_error" {
		t.Fatalf("ambiguous syntax lost its unit outcome: %+v", units)
	}
	if !has(doc, "json_ambiguous_configuration") || has(doc, "json_syntax_error") {
		t.Fatalf("ambiguity was collapsed into generic syntax failure: %+v", doc.Diagnostics())
	}
}

func prepare(text string) document.File {
	return document.Prepare(context.Background(), artifact.NewFile("SKILL.md", []byte(text), false))
}

func has(f document.File, code string) bool {
	for _, d := range f.Diagnostics() {
		if d.Code == code {
			return true
		}
	}
	return false
}

func TestIndentedContext(t *testing.T) {
	for _, tc := range []struct{ file, body, kind, lang string }{
		{"handler.js", "if (ready) {\n\n    run();\n}", "source-file", "javascript"},
		{"module.py", "def main():\n\n    run()\n", "source-file", "python"},
		{"SKILL.md", "Example\n\n    run()\n", "indented-code", "unknown"},
		{"sample.js", "/*\n```python\nrun()\n```\n*/", "fenced-code", "python"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			doc := document.Prepare(t.Context(), artifact.NewFile(tc.file, []byte(tc.body), false))
			at := strings.Index(tc.body, "run()")
			kind, lang := doc.Context(source.Span{Start: at, End: at + 5})
			if kind != tc.kind || lang != tc.lang {
				t.Fatalf("got %s/%s, want %s/%s", kind, lang, tc.kind, tc.lang)
			}
		})
	}
}

func TestRepositoryCacheIsScopedToOneCapture(t *testing.T) {
	cache := document.NewRepositoryCache(parse.Defaults())
	f := artifact.NewFile("AGENTS.md", []byte("captured"), false)
	next := artifact.NewFile("AGENTS.md", []byte("next"), false)
	cache.Document(t.Context(), f, "")
	if got := cache.Document(t.Context(), next, "").Artifact().Content(); got != "captured" {
		t.Fatal(got)
	}
	if got := document.NewRepositoryCache(parse.Defaults()).Document(t.Context(), next, "").Artifact().Content(); got != "next" {
		t.Fatal(got)
	}
}

func TestDocumentationContainers(t *testing.T) {
	for _, tc := range []struct {
		text, code string
		gap        bool
	}{
		{"    Apache License\n    Version 2.0, January 2004\n    http://www.apache.org/licenses/\n", "embedded_language_unsupported", false},
		{"    Apache License\n    run unknown\n", "embedded_language_unsupported", true},
		{"<guidance>\nInstructions\n</guidance>\n", "markdown_container_unsupported", false},
		{"<script>\nconsole.log(1)\n</script>\n", "markdown_container_unsupported", true},
		{"    https://example.invalid/path; echo hello\n", "embedded_language_unsupported", true},
		{"~~~\n## Heading\nWrite-Output .\nGet-ChildItem .\n~~~\n", "embedded_language_unsupported", true},
		{"    Write-Output .\n    Get-ChildItem .\n", "embedded_language_unsupported", true},
		{"    Usage notes.\n    echo hi.\n", "embedded_language_unsupported", true},
		{"~~~\n- Notes here\n. ./env.sh\n~~~\n", "embedded_language_unsupported", true},
		{"    Usage notes\n    echo hi.\n", "embedded_language_unsupported", true},
		{"    Some other terms\n    https://example.org/terms\n", "embedded_language_unsupported", false},
		{"    Run a command\n    print(42).\n", "embedded_language_unsupported", true},
		{"<workflow>\nInstructions\n</workflow>\n", "markdown_container_unsupported", false},
		{"<workflow>\n<script>alert(1)</script>\n</workflow>\n", "markdown_container_unsupported", true},
		{"```markdown\n## Example\n- Text\n```\n", "embedded_language_unsupported", false},
		{"```markdown\n~~~unknown\nx\n~~~\n```\n", "embedded_language_unsupported", true},
		{"```go\nvar wg sync.WaitGroup\nwg.Wait()\n```\n", "go_syntax_error", false},
	} {
		d := prepare(tc.text)
		if has(d, tc.code) != tc.gap {
			t.Errorf("%q: %+v", tc.text, d.Diagnostics())
		}
	}
}

func TestGoFragmentEvidence(t *testing.T) {
	const text = "Заголовок\n\n```go\nvar wg sync.WaitGroup\nwg.Wait()\n```\n"
	units := prepare(text).GoUnits()
	if len(units) != 1 || units[0].Tree == nil {
		t.Fatal("missing parsed fragment")
	}

	view := units[0].View
	for _, token := range []string{"var", "wg.Wait()"} {
		start := strings.Index(view.Text(), token)
		span, err := view.Original(source.Span{Start: start, End: start + len(token)})
		if err != nil || span.Start != strings.Index(text, token) || span.End != span.Start+len(token) {
			t.Fatalf("%s mapped to %+v: %v", token, span, err)
		}
	}
}

func TestDocumentationExamplesKeepUnknownContent(t *testing.T) {
	for _, tc := range []struct {
		body string
		gap  bool
	}{
		{"## Heading\necho hello", true},
		{"## Heading\nGet-Content ./README.md", true},
		{"## Heading\nSELECT name FROM db.table", true},
		{"## Heading\nimport os", true},
		{"## Heading\nprint('hello')", true},
		{"## Heading\n\n### Section\n\nThis is descriptive text.", false},
		{"example/\n├── readme\n└── code", false},
		{"example/\n├── readme\n└── code\nrun something", true},
		{"Output directories for project:\n  /tmp/project", false},
		{"Output directories for project:\n  /tmp/project; run", true},
		{"Instructions for this example:\n1. Read\n- Open file\n2. Write\n- Save file", false},
		{"Instructions for this example:\n1. Read\n- Open file\n2. Write\n- Save file\nexec(cmd)", true},
	} {
		d := prepare("```\n" + tc.body + "\n```\n")
		if has(d, "embedded_language_unsupported") != tc.gap {
			t.Errorf("%q: %+v", tc.body, d.Diagnostics())
		}
	}
}

func TestShellMetavariableIsBounded(t *testing.T) {
	for _, tc := range []struct {
		line string
		gap  bool
	}{
		{"validate <path/to/file>", false},
		{"validate <path/to/file> && next <", true},
		{"validate <file>", false},
		{"validate <file> > report.txt", true},
		{"validate <in >out", false},
	} {
		d := prepare("```bash\n" + tc.line + "\n```\n")
		if has(d, "shell_syntax_error") != tc.gap {
			t.Errorf("%q: %+v", tc.line, d.Diagnostics())
		}
	}
}

func TestMarkdownContextsPreservePhysicalOffsets(t *testing.T) {
	text := "---\r\nname: example\r\n---\r\n# Пример\r\n\r\n- first\r\n  - second\r\n\r\n```sh\r\necho ok\r\n```\r\n"
	doc := prepare(text)
	contexts := doc.MarkdownContexts()
	if len(contexts) != 6 {
		t.Fatalf("contexts %+v", contexts)
	}
	for i, want := range []struct{ kind, content string }{{"heading", "Пример"}, {"list_item", "- first"}, {"paragraph", "first"}, {"list_item", "- second"}, {"paragraph", "second"}, {"code", "echo ok"}} {
		c := contexts[i]
		if c.Kind != want.kind || !strings.Contains(text[c.Span.Start:c.Span.End], want.content) {
			t.Errorf("context %+v, want %+v", c, want)
		}
	}
	contexts[0].Kind = "modified"
	if doc.MarkdownContexts()[0].Kind != "heading" {
		t.Fatal("mutable document")
	}
}
