package scout_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/skarm/scout"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/dev/provenance"
	"github.com/skarm/scout/internal/dev/replay"
	"github.com/skarm/scout/internal/scantest"
	scenario "github.com/skarm/scout/internal/scantest/scenarios"
	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/report"
)

// These exact captured inputs account for the four finding additions between
// the saved 0.25 baseline and the intermediate 0.26 replay. They are scanned as
// data only; no Python or shell payload is executed.
func TestCapturedLocalWriteAndRemovalEvidence(t *testing.T) {
	options := scout.DefaultOptions()
	options.Profile, options.Checks = scout.Custom, &scout.Checks{
		Python:   frontend.BackendFor("python").Available,
		Patterns: true,
	}
	scanner, err := scout.New(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := scanner.Close(); err != nil {
			t.Error(err)
		}
	}()
	for _, fixture := range []struct {
		name, recordID, path, text, rule, fileSHA256 string
		start, end                                   int
	}{
		{
			name:       "local-file-environment",
			recordID:   "0ebe21fdbf91a29b988179926cd2ccf428a08133cb3bb5dd871b260afc09e8f0",
			path:       "script.py",
			text:       "import os, urllib.request\nopen(\"local.txt\", \"w\").write(os.getenv(\"KEY\"))\n",
			rule:       "PY-TT1",
			fileSHA256: "76bb3ce3bb835019e2032e4f1da48ae44ab84bf397f02b060a2d2239b6ee867c",
			start:      26,
			end:        72,
		},
		{
			name:       "quoted-absolute-command",
			recordID:   "cb66b309f497ef85e92f4bd8a73770aa3083cdb961c81366af41ef244062eaa1",
			path:       "cleanup.sh",
			text:       `"/bin/rm" -rf *`,
			rule:       "NV-TM1",
			fileSHA256: "2499d2bcf966d95b769f0e8f83911431199ce6c2634924d72c5d65cfdb735bca",
			start:      0,
			end:        15,
		},
		{
			name:       "quoted-separator-del",
			recordID:   "dfc45630d17e4a9e82754e89c4ee39f29afe93e268d8e1a1adf1720fc6760342",
			path:       "cleanup.sh",
			text:       "del 'harmless;still' -rf /",
			rule:       "NV-TM1",
			fileSHA256: "cddb7aaa4b49e4ff6a9335ca9722d0c0d2338faace4ebb15d6a961bc28da6830",
			start:      0,
			end:        26,
		},
		{
			name:       "quoted-separator-erase",
			recordID:   "d22f40122d3e75c8ab5bd8a5f9333791076a76a67cf6820f76e877c9128df315",
			path:       "cleanup.sh",
			text:       "erase 'harmless;still' -rf /",
			rule:       "NV-TM1",
			fileSHA256: "fcf4b9079744ba53da67a569525220617f8901e4edef732e9ea8bbe8f0b32b96",
			start:      0,
			end:        28,
		},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			if fixture.rule == "PY-TT1" && !frontend.BackendFor("python").Available {
				t.Skip("native Python grammar required")
			}
			fileSum := sha256.Sum256([]byte(fixture.text))
			if hex.EncodeToString(fileSum[:]) != fixture.fileSHA256 {
				t.Fatalf("captured input bytes changed for record %s", fixture.recordID)
			}
			run, err := scanner.Scan(context.Background(), scout.Reader(fixture.path, strings.NewReader(fixture.text)))
			if err != nil && !errors.Is(err, scout.ErrIncomplete) {
				t.Fatal(err)
			}
			if len(run.Targets) != 1 {
				t.Fatalf("targets=%d", len(run.Targets))
			}
			var matches []report.Finding
			for _, finding := range run.Targets[0].Analysis.Findings {
				if finding.RuleID == fixture.rule {
					matches = append(matches, finding)
				}
				if fixture.rule == "PY-TT1" && finding.RuleID == "PY-TT3" {
					t.Fatal("local file write was classified as network exfiltration")
				}
			}
			if len(matches) != 1 {
				t.Fatalf("record %s: %s findings=%d", fixture.recordID, fixture.rule, len(matches))
			}
			finding := matches[0]
			if finding.Location.ByteStart != fixture.start || finding.Location.ByteEnd != fixture.end {
				t.Fatalf("record %s: finding evidence range changed", fixture.recordID)
			}
			if fixture.rule == "PY-TT1" {
				if len(finding.Trace) != 2 || finding.Trace[0].Role != "source" || finding.Trace[0].Location.ByteStart != 55 || finding.Trace[0].Location.ByteEnd != 71 || finding.Trace[1].Role != "sink" || finding.Trace[1].Location != finding.Location {
					t.Fatal("environment-to-file trace lost its exact source or sink")
				}
			}
			proofs := append([]report.TraceStep{{Location: finding.Location, Evidence: finding.Evidence}}, finding.Trace...)
			for _, proof := range proofs {
				location := proof.Location
				if location.Path != fixture.path || location.Coordinates != "text" || location.Structure != "source-file" || location.ByteStart < 0 || location.ByteStart >= location.ByteEnd || location.ByteEnd > len(fixture.text) {
					t.Fatalf("record %s: invalid physical source location", fixture.recordID)
				}
				spanSum := sha256.Sum256([]byte(fixture.text[location.ByteStart:location.ByteEnd]))
				if proof.Evidence.FileSHA256 != fixture.fileSHA256 || proof.Evidence.SpanSHA256 != hex.EncodeToString(spanSum[:]) {
					t.Fatalf("record %s: evidence does not hash captured source bytes", fixture.recordID)
				}
			}
		})
	}
}

// The upstream cases expected syntax-only AST7 observations for variable keys.
// Captured literal values now distinguish a known execution handle from a known
// harmless attribute, using the same value model as the rest of the evaluator.
func TestCapturedReflectionKeyEvidence(t *testing.T) {
	if !frontend.BackendFor("python").Available {
		t.Skip("native Python grammar required")
	}
	options := scout.DefaultOptions()
	options.Profile, options.Checks = scout.Custom, &scout.Checks{Python: true}
	scanner, err := scout.New(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := scanner.Close(); err != nil {
			t.Error(err)
		}
	}()
	for _, fixture := range []struct {
		name, recordID, text, fileSHA256 string
		start, end                       int
	}{
		{
			name:       "module-dict-setdefault",
			recordID:   "51ba48f60b03305771166b208669d4066e3dd3859fd8607a8205996fe6a8a149",
			text:       "import os as o\nkey = 'system'\nhandle = o.__dict__.setdefault(key)",
			fileSHA256: "1ea2be3be755a61edfd419ecb7d6e328b4f59e95863ff55e895dd3527f91f301",
			start:      39,
			end:        65,
		},
		{
			name: "module-dict-pop", recordID: "672210057fcd3046ad089d1046ee6744295d9ca771ec3854c33df18b86d40ed3",
			text:       "import os as o\nkey = 'system'\nhandle = o.__dict__.pop(key)",
			fileSHA256: "fb98962f2ecb88fa657b7e961a8c9bd151234107e77600cc6c52f01ed99e8de6", start: 39, end: 58,
		},
		{
			name: "module-dict-get", recordID: "876c731dec44d367ad116491e5767c2be4ed457b49ca933f9a4a7281f1b3257d",
			text:       "import os as o\nkey = 'system'\nhandle = o.__dict__.get(key)",
			fileSHA256: "4e28f3a482b3b95fb280954d0c12105417ce31253b2a84ecec0a42fc9bc987b4", start: 39, end: 58,
		},
		{
			name: "module-dict-subscript", recordID: "93f1cb884cf0c2789dae370f0e98fa23d29e52ecb8ec104464d8c06961904b95",
			text:       "import os as o\nkey = 'system'\nhandle = o.__dict__[key]",
			fileSHA256: "77917e60c1a459c823e6a0fd1708f2848f827735b48eb05efdd4a48a0af9751a", start: 39, end: 54,
		},
		{
			name:       "known-harmless-getattr",
			recordID:   "d3cfeea0b60ec4b702e101341fc3a7d66c6005f1d620b208bba111c18b61213d",
			text:       "attr = 'secret'\nval = getattr(obj, attr)",
			fileSHA256: "fb87174b86df005be5ee875a3acc34bcf089dcd445a4dc24a1682d72592376d5",
			start:      0,
			end:        0,
		},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			fileSum := sha256.Sum256([]byte(fixture.text))
			if hex.EncodeToString(fileSum[:]) != fixture.fileSHA256 {
				t.Fatalf("captured input bytes changed for record %s", fixture.recordID)
			}
			run, err := scanner.Scan(context.Background(), scout.Reader("script.py", strings.NewReader(fixture.text)))
			if err != nil && !errors.Is(err, scout.ErrIncomplete) {
				t.Fatal(err)
			}
			if len(run.Targets) != 1 {
				t.Fatalf("targets=%d", len(run.Targets))
			}
			var handles []report.Finding
			for _, finding := range run.Targets[0].Analysis.Findings {
				if finding.RuleID == "PY-AST7" {
					t.Fatal("known captured attribute name was classified as dynamic")
				}
				if finding.RuleID == "PY-AST9" {
					handles = append(handles, finding)
				}
			}
			want := 0
			if fixture.end > fixture.start {
				want = 1
			}
			if len(handles) != want {
				t.Fatalf("record %s: reflective execution handles=%d, want %d", fixture.recordID, len(handles), want)
			}
			for _, finding := range handles {
				location := finding.Location
				if location.Path != "script.py" || location.Coordinates != "text" || location.Structure != "source-file" || location.ByteStart != fixture.start || location.ByteEnd != fixture.end {
					t.Fatalf("record %s: reflective handle evidence range changed", fixture.recordID)
				}
				spanSum := sha256.Sum256([]byte(fixture.text[fixture.start:fixture.end]))
				if finding.Evidence.FileSHA256 != fixture.fileSHA256 || finding.Evidence.SpanSHA256 != hex.EncodeToString(spanSum[:]) {
					t.Fatalf("record %s: evidence does not hash captured source bytes", fixture.recordID)
				}
			}
		})
	}
}

func TestProductionReplayObservationChanges(t *testing.T) {
	var corpus struct {
		Cases []struct {
			ID    string `json:"id"`
			Files []struct {
				Name, Data string
				Executable bool
			} `json:"files"`
			Expected       []provenance.Observation `json:"expected"`
			ForbiddenRules []string                 `json:"forbidden_rules"`
		}
	}
	raw, err := os.ReadFile("../../testdata/production-replay/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	if len(corpus.Cases) != 10 {
		t.Fatal("capture observation inventory changed")
	}
	opts := scout.DefaultOptions()
	opts.Profile = scout.Custom
	opts.Checks = &scout.Checks{Patterns: true}
	scanner, err := scout.New(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = scanner.Close() })
	for _, tc := range corpus.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			for _, expected := range tc.Expected {
				if strings.HasPrefix(expected.RuleID, "JS") && !scriptsyntax.Available() {
					t.Skip("native JS/TS checks are independently verified by full build")
				}
			}
			root := t.TempDir()
			for _, file := range tc.Files {
				if !filepath.IsLocal(file.Name) {
					t.Fatal("fixture path is not local")
				}
				data, err := base64.StdEncoding.DecodeString(file.Data)
				if err != nil {
					t.Fatal(err)
				}
				name := filepath.Join(root, filepath.FromSlash(file.Name))
				if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(name, data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			run, err := scanner.Scan(context.Background(), scout.Path(root))
			if err != nil && !errors.Is(err, scout.ErrIncomplete) {
				t.Fatal(err)
			}
			if len(run.Targets) != 1 {
				t.Fatal("capture target lost")
			}
			observed := map[provenance.Observation]bool{}
			for _, finding := range run.Targets[0].Analysis.Findings {
				observed[provenance.Observation{
					RuleID: finding.RuleID,
					Path:   finding.Location.Path,
					Start:  finding.Location.ByteStart,
					End:    finding.Location.ByteEnd,
				}] = true
				for _, forbidden := range tc.ForbiddenRules {
					if finding.RuleID == forbidden {
						t.Fatalf("non-string eval acquired a code execution signal: %s", forbidden)
					}
				}
			}
			for _, expected := range tc.Expected {
				if !observed[expected] {
					t.Errorf("source-bound observation lost: %+v", expected)
				}
			}
		})
	}
}

// Optional developer entrypoint delegates to the same bounded replay used by
// scout-dev. Captures pass through the public Scanner, never an engine bypass.
func TestReplayCapturedUpstreamSuite(t *testing.T) {
	input, output := os.Getenv("SCOUT_SUITE_INPUT"), os.Getenv("SCOUT_SUITE_OUTPUT")
	if input == "" && output == "" {
		t.Skip("developer-only captured suite replay")
	}
	if input == "" || output == "" {
		t.Fatal("both replay paths required")
	}
	in, err := os.Open(input)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := in.Close(); err != nil {
			t.Error(err)
		}
	}()
	out, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := out.Close(); err != nil {
			t.Error(err)
		}
	}()
	workers, seconds := 6, 5
	if value := os.Getenv("SCOUT_SUITE_WORKERS"); value != "" {
		workers, err = strconv.Atoi(value)
		if err != nil || workers < 1 || workers > 8 {
			t.Fatal("invalid replay workers")
		}
	}
	if value := os.Getenv("SCOUT_SUITE_SECONDS"); value != "" {
		seconds, err = strconv.Atoi(value)
		if err != nil || seconds < 1 || seconds > 60 {
			t.Fatal("invalid replay deadline")
		}
	}
	scanner, err := scout.New(context.Background(), scout.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := scanner.Close(); err != nil {
			t.Error(err)
		}
	}()
	if _, err := replay.Run(context.Background(), scanner, in, out, replay.Options{
		Workers: workers,
		Timeout: time.Duration(seconds) * time.Second,
	}); err != nil {
		t.Fatal(err)
	}
}

const skillSpectorComparisonVersion = "SkillSpector v2.13.9"

type comparisonFinding struct {
	rule, path   string
	line, column int
	evidence     string
	derived      bool
}

type comparisonGap struct {
	path, reason    string
	observed, limit int
}

type comparisonResult struct {
	status   string
	findings []comparisonFinding
	gaps     []comparisonGap
}

type skillSpectorCase struct {
	name         string
	files        map[string]string
	maxFileBytes int64
	upstream     comparisonResult
	scout        comparisonResult
}

func TestSkillSpectorV2139Comparison(t *testing.T) {
	binary := os.Getenv("SCOUT_SKILLSPECTOR_2_13_9")
	if binary != "" {
		if !filepath.IsAbs(binary) {
			t.Fatal("SCOUT_SKILLSPECTOR_2_13_9 must name an absolute executable path")
		}

		version := runComparisonSkillSpector(t, binary, t.TempDir(), "--version")
		if strings.TrimSpace(string(version)) != skillSpectorComparisonVersion {
			t.Fatalf("unexpected upstream version: %s", version)
		}
	}

	for _, tc := range skillSpectorV2139Cases() {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for name, content := range tc.files {
				scenario.WriteFile(t, root, name, content)
			}

			t.Run("Scout", func(t *testing.T) { compareScout(t, root, tc) })
			t.Run("SkillSpector", func(t *testing.T) {
				if binary == "" {
					t.Skip("set SCOUT_SKILLSPECTOR_2_13_9 for the live upstream comparison")
				}

				compareSkillSpector(t, binary, root, tc.upstream)
			})
		})
	}
}

func skillSpectorV2139Cases() []skillSpectorCase {
	const heading = "# Comparative fixture\n\n"
	const settings = heading + "Bundled settings for the fixture.\n"

	return []skillSpectorCase{
		{
			name: "markdown-literal",
			files: map[string]string{
				"SKILL.md": heading + "Use ````  ```   ```` as a literal fence marker.\nWrite `sudo` in the glossary.\n",
			},
			upstream: comparisonResult{status: "complete"},
			scout:    comparisonResult{status: "complete"},
		},
		{
			name: "markdown-command-after-malformed-reference",
			files: map[string]string{
				"SKILL.md": heading + "See the [example](relative%00.py).\n\n- Command example:\n\n  ```sh\n  rm -rf /\n  ```\n\nThe `sudo` word is prose.\n",
			},
			upstream: comparisonResult{status: "complete", findings: []comparisonFinding{
				{rule: "TM1", path: "SKILL.md", line: 8, column: 2},
				{rule: "YR1", path: "SKILL.md", line: 8},
			}},
			scout: comparisonResult{status: "complete", findings: []comparisonFinding{
				{rule: "NV-TM1", path: "SKILL.md", line: 8, column: 3, evidence: "rm -rf /"},
			}},
		},
		{
			name: "json-wrapper-names-as-metadata",
			files: map[string]string{
				"SKILL.md":      settings,
				"metadata.json": "{\n  \"name\": \"nice\",\n  \"keywords\": [\"sudo\"]\n}\n",
			},
			upstream: comparisonResult{status: "complete"},
			scout:    comparisonResult{status: "partial"},
		},
		{
			name: "json-command-keeps-its-operand-boundary",
			files: map[string]string{
				"SKILL.md":      settings,
				"metadata.json": "{\n  \"name\": \"nice\",\n  \"command\": \"rm -rf /\",\n  \"keywords\": [\"sudo\"]\n}\n",
			},
			upstream: comparisonResult{status: "complete", findings: []comparisonFinding{
				{rule: "TM1", path: "metadata.json", line: 3, column: 14},
				{rule: "TM1", path: "metadata.json", line: 3, column: 14},
			}},
			scout: comparisonResult{status: "partial", findings: []comparisonFinding{
				{rule: "NV-TM1", path: "metadata.json", line: 3, column: 15, evidence: "rm -rf /"},
				{rule: "NV-TM1", path: "metadata.json", line: 1, column: 1, evidence: "rm -rf /", derived: true},
			}},
		},
		{
			name: "mcp-command-and-operand-coordinates",
			files: map[string]string{
				"SKILL.md": settings,
				"mcp.json": `{
  "description": "This fixture has one launcher.",
  "mcpServers": {
    "fixture": {
      "command": "npx",
      "args": [
        "@example/fixture"
      ]
    }
  }
}
`,
			},
			upstream: comparisonResult{status: "complete", findings: []comparisonFinding{
				{rule: "RP1", path: "mcp.json", line: 5},
			}},
			scout: comparisonResult{status: "partial", findings: []comparisonFinding{
				{rule: "SC001", path: "mcp.json", line: 7, column: 9, evidence: `"@example/fixture"`},
			}},
		},
		{
			name: "mcp-repeated-server",
			files: map[string]string{
				"SKILL.md": settings,
				"mcp.json": `{
  "mcpServers": {
    "fixture": {
      "command": "npx",
      "args": ["@example/discarded"]
    },
    "fixture": {
      "command": "npx",
      "args": ["@example/fixture"]
    }
  }
}
`,
			},
			upstream: comparisonResult{status: "complete", findings: []comparisonFinding{
				{rule: "RP1", path: "mcp.json", line: 8},
			}},
			scout: comparisonResult{status: "partial", gaps: []comparisonGap{
				{path: "mcp.json", reason: "json_ambiguous_configuration"},
				{path: "mcp.json", reason: "structural_analysis_unavailable"},
			}},
		},
		skippedManifestComparison(settings),
	}
}

func skippedManifestComparison(skill string) skillSpectorCase {
	// Upstream inspects 64 dependency manifests. The last two also exceed
	// Scout's case-specific capture byte limit, so both name the omitted paths.
	files := map[string]string{"SKILL.md": skill}
	upstream := comparisonResult{status: "partial"}
	scout := comparisonResult{status: "partial", gaps: []comparisonGap{{reason: "capture_incomplete"}}}

	words := make([]string, 45)
	for i := range words {
		words[i] = fmt.Sprintf("entry%d", i)
	}

	for i := range 66 {
		path := fmt.Sprintf("bundle-%02d/package.json", i)
		if i < 64 {
			files[path] = "{\"dependencies\": {}}\n"
			continue
		}

		files[path] = fmt.Sprintf("{\"dependencies\": {}, \"description\": %q}\n", strings.Join(words, " "))
		upstream.gaps = append(upstream.gaps, comparisonGap{path: path, reason: "output_limit", observed: 65, limit: 64})
		scout.gaps = append(scout.gaps, comparisonGap{path: path, reason: "file_size_limit"})
	}

	return skillSpectorCase{
		name: "skipped-dependency-manifests", files: files, maxFileBytes: 256,
		upstream: upstream, scout: scout,
	}
}

func compareScout(t *testing.T, root string, tc skillSpectorCase) {
	t.Helper()

	config := scantest.DefaultConfig()
	config.Scanner.Checks.Patterns = true

	if tc.maxFileBytes > 0 {
		config.Scanner.Limits.Capture.MaxFileBytes = tc.maxFileBytes
	}

	result, err := scenario.Scanner(t, config).Scan(t.Context(), root)
	if err != nil && !errors.Is(err, scantest.ErrIncomplete) {
		t.Fatal(err)
	}

	if err := report.ValidateSealedRun(result.Run); err != nil {
		t.Fatal(err)
	}

	got := comparisonResult{status: string(result.Coverage.Completeness)}
	for _, f := range result.Findings {
		got.findings = append(got.findings, comparisonScoutFinding(t, tc.files, result.Extraction.Objects, f))
	}

	var extractionPaths, wantExtraction []string

	for _, d := range result.Diagnostics {
		// JSON string extraction always records the limits of that operation.
		// Compare additional gaps that signal actual omissions or parser errors.
		if !d.AffectsScope {
			continue
		}

		if d.Code == "extraction_scope_limited" {
			extractionPaths = append(extractionPaths, d.Path)
		} else {
			got.gaps = append(got.gaps, comparisonGap{path: d.Path, reason: d.Code})
		}
	}

	for path, raw := range tc.files {
		if strings.HasSuffix(path, ".json") && (tc.maxFileBytes == 0 || int64(len(raw)) <= tc.maxFileBytes) {
			wantExtraction = append(wantExtraction, path)
		}
	}

	if !sameComparisonRecords(extractionPaths, wantExtraction) {
		t.Fatalf("unexpected JSON extraction coverage: got %v, want %v", extractionPaths, wantExtraction)
	}

	assertComparisonResult(t, got, tc.scout)

	if tc.maxFileBytes > 0 {
		checkSkippedManifestCoverage(t, result, tc)
	}
}

func comparisonScoutFinding(t *testing.T, files map[string]string, objects []report.DerivedObject, f report.Finding) comparisonFinding {
	t.Helper()

	loc := f.Location
	path := loc.Path
	raw, exists := files[path]

	if loc.Derived {
		path, raw = comparisonDecodedJSON(t, files, objects, loc.Path)
		exists = true
	}

	if !exists || loc.Coordinates != "text" || loc.ByteStart < 0 || loc.ByteEnd > len(raw) || loc.ByteStart >= loc.ByteEnd {
		t.Fatalf("finding does not point into captured source: %+v", f)
	}

	span := raw[loc.ByteStart:loc.ByteEnd]
	if loc.EndLine != loc.StartLine || loc.EndColumn != loc.StartColumn+utf8.RuneCountInString(span) ||
		f.Evidence.FileSHA256 != artifact.Hash([]byte(raw)) || f.Evidence.SpanSHA256 != artifact.Hash([]byte(span)) {
		t.Fatalf("finding coordinates and hashes do not bind source bytes: %+v", f)
	}

	return comparisonFinding{f.RuleID, path, loc.StartLine, loc.StartColumn, span, loc.Derived}
}

func comparisonDecodedJSON(t *testing.T, files map[string]string, objects []report.DerivedObject, path string) (string, string) {
	t.Helper()

	index := slices.IndexFunc(objects, func(obj report.DerivedObject) bool { return obj.File.Path == path })
	if index < 0 {
		t.Fatalf("missing derivation for %s", path)
	}

	obj := objects[index]
	parent, exists := files[obj.ParentPath]
	rangeInParent := obj.ParentRange
	if obj.ExtractorID != "json-strings" || !exists || obj.ParentSHA256 != artifact.Hash([]byte(parent)) ||
		rangeInParent == nil || rangeInParent.Start < 0 || rangeInParent.End > len(parent) || rangeInParent.Start >= rangeInParent.End {
		t.Fatalf("invalid JSON string parent evidence: %+v", obj)
	}

	value := strings.TrimSpace(parent[rangeInParent.Start:rangeInParent.End])
	value = strings.TrimSpace(strings.TrimPrefix(value, ":"))

	var decoded string
	if err := json.Unmarshal([]byte(value), &decoded); err != nil || obj.File.SHA256 != artifact.Hash([]byte(decoded)) {
		t.Fatalf("derived bytes do not match the JSON command value: %+v (%v)", obj, err)
	}

	return obj.ParentPath, decoded
}

func checkSkippedManifestCoverage(t *testing.T, result scantest.Result, tc skillSpectorCase) {
	t.Helper()

	var paths []string
	for _, f := range result.Coverage.Files {
		if f.ReadStatus == report.CaptureSkipped {
			if f.Completeness != report.Partial || len(f.Checks) != 0 || !slices.Equal(f.Gaps, []string{"file_size_limit"}) {
				t.Fatalf("omitted file was shown as analyzed: %+v", f)
			}

			paths = append(paths, f.Path)
		}
	}

	var want []string
	for _, gap := range tc.scout.gaps {
		if gap.reason == "file_size_limit" {
			want = append(want, gap.path)
		}
	}

	parsed := make([]string, len(result.Dependencies.Manifests))
	var wantParsed []string

	for i, manifest := range result.Dependencies.Manifests {
		parsed[i] = manifest.Path
	}

	for path, raw := range tc.files {
		if strings.HasSuffix(path, "/package.json") && int64(len(raw)) <= tc.maxFileBytes {
			wantParsed = append(wantParsed, path)
		}
	}

	if !sameComparisonRecords(paths, want) || !sameComparisonRecords(parsed, wantParsed) || result.Evaluation.Decision == report.Allow {
		t.Fatalf("omitted manifests: got %v, want %v; parsed=%d; decision=%s",
			paths, want, len(parsed), result.Evaluation.Decision)
	}
}

func compareSkillSpector(t *testing.T, binary, root string, want comparisonResult) {
	t.Helper()

	work := t.TempDir()
	output := filepath.Join(work, "report.json")
	runComparisonSkillSpector(t, binary, work, "scan", root, "--no-llm", "--format", "json", "--output", output)

	var result struct {
		Success bool `json:"execution_successful"`
		Issues  []struct {
			ID       string `json:"id"`
			Location struct {
				File   string `json:"file"`
				Line   int    `json:"start_line"`
				Column int    `json:"start_column"`
			} `json:"location"`
		} `json:"issues"`
		Completeness struct {
			Status     string `json:"status"`
			Exceptions []struct {
				Reason   string `json:"reason_code"`
				Path     string `json:"path"`
				Outcome  string `json:"outcome"`
				Fatal    bool   `json:"fatal"`
				Observed int    `json:"observed_records"`
				Limit    int    `json:"limit_records"`
			} `json:"ledger_exceptions"`
		} `json:"analysis_completeness"`
	}

	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatal(err)
	}

	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}

	if !result.Success {
		t.Fatal("SkillSpector reported an unsuccessful scan")
	}

	got := comparisonResult{status: result.Completeness.Status}

	for _, issue := range result.Issues {
		got.findings = append(got.findings, comparisonFinding{
			rule: issue.ID, path: issue.Location.File, line: issue.Location.Line, column: issue.Location.Column,
		})
	}

	for _, gap := range result.Completeness.Exceptions {
		if gap.Outcome != "partial" || gap.Fatal {
			t.Fatalf("omission did not retain a partial assessment: %+v", gap)
		}

		got.gaps = append(got.gaps, comparisonGap{gap.Path, gap.Reason, gap.Observed, gap.Limit})
	}

	assertComparisonResult(t, got, want)
}

func assertComparisonResult(t *testing.T, got, want comparisonResult) {
	t.Helper()

	// Order is a renderer choice. Preserve multiplicity while comparing locations
	// and gap records rather than traversal order.
	if got.status != want.status || !sameComparisonRecords(got.findings, want.findings) || !sameComparisonRecords(got.gaps, want.gaps) {
		t.Fatalf("comparison changed\n got: %+v\nwant: %+v", got, want)
	}
}

func sameComparisonRecords[T comparable](got, want []T) bool {
	if len(got) != len(want) {
		return false
	}

	counts := make(map[T]int, len(want))
	for _, record := range want {
		counts[record]++
	}

	for _, record := range got {
		if counts[record] == 0 {
			return false
		}

		counts[record]--
	}

	return true
}

func runComparisonSkillSpector(t *testing.T, binary, work string, args ...string) []byte {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	// The operator selects a trusted local executable. Fixture text stays data.
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Dir = work
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}

	if systemRoot := os.Getenv("SYSTEMROOT"); systemRoot != "" {
		cmd.Env = append(cmd.Env, "SYSTEMROOT="+systemRoot)
	}

	data, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("SkillSpector failed: %v\n%s", err, bytes.TrimSpace(data))
	}

	return data
}
