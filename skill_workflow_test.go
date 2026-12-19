//nolint:testpackage // Exercises post-seal isolation and the public scan entry points.
package scout

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/skarm/scout/internal/analysis/document"
	"github.com/skarm/scout/internal/analysis/skillworkflow"
	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/frontend"
	"github.com/skarm/scout/internal/syntax/parse"
	"github.com/skarm/scout/internal/syntax/scriptsyntax"
	"github.com/skarm/scout/policy"
	"github.com/skarm/scout/report"
)

const workflowHeader = "---\nname: workflow\ndescription: Check a local report\n---\n\n"

func workflowTime() time.Time { return time.Unix(1, 0).UTC() }

func workflowMarkdown(producer, key, input string) string {
	return workflowHeader + "```sh\n" + producer + "\njq -e 'has(\"" + key + "\")' " + input + "\n```\n"
}

// Keep runner scheduling delays out of the 25 ms advisory budget. These
// fixtures assert workflow semantics, including under the race detector.
func scanWorkflowFixture(t *testing.T, opts Options, root string) report.Run {
	t.Helper()

	var run report.Run
	var err error
	synctest.Test(t, func(t *testing.T) {
		run, err = testScanner(t, opts).Scan(t.Context(), Path(root))
	})

	if (err != nil && !errors.Is(err, ErrIncomplete)) || len(run.Targets) != 1 {
		t.Fatalf("workflow scan returned %d targets, error = %v", len(run.Targets), err)
	}

	return run
}

func workflowDirectory(t testing.TB, markdown, helper, code string) string {
	t.Helper()

	root := t.TempDir()
	writeWorkflowFile(t, root, "SKILL.md", markdown)
	if helper != "" {
		writeWorkflowFile(t, root, helper, code)
	}

	return root
}

func writeWorkflowFile(t testing.TB, root, name, content string) {
	t.Helper()

	file := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestSkillWorkflowLanguages(t *testing.T) {
	opts := basicOptions()
	opts.Checks.Python = frontend.BackendFor("python").Available

	for _, lane := range []struct {
		name, launch, file, body, ambiguous string
		available                           bool
	}{
		{"shell", "sh ./scripts/export.sh > report.json", "scripts/export.sh", "printf '%s\\n' '{\"items\":null}'\n", "printf '%s\\n' \"$DATA\"\n", true},
		{"python", "python3 -I -S ./scripts/export.py > report.json", "scripts/export.py", "import json\nprint(json.dumps({'items': None, 'n': 1.5}))\n", "import json\nprint(json.dumps({'items': ...}))\n", frontend.BackendFor("python").Available},
		{"javascript", "node ./scripts/export.js > report.json", "scripts/export.js", "console.log(JSON.stringify({items: null, n: -2}));\n", "console.log(JSON.stringify({__proto__: {}, items: null}));\n", scriptsyntax.Available()},
		{"typescript", "node ./scripts/export.ts > report.json", "scripts/export.ts", "console.log(JSON.stringify({items: null} as const));\n", "console.log(JSON.stringify({...data} as const));\n", scriptsyntax.Available()},
		{"go", "go run ./scripts/export.go > report.json", "scripts/export.go", "package main\nimport \"fmt\"\nfunc main(){ fmt.Println(`{\"items\": null}`) }\n", "package main\nimport \"fmt\"\nfunc main(){ x := `{}`; fmt.Println(x) }\n", true},
		{"sql", "sqlite3 -batch -list -noheader -init ./scripts/empty.sql :memory: < ./scripts/export.sql > report.json", "scripts/export.sql", "SELECT '{\"items\":null}';\n", "SELECT '{\"items\":null}';\nSELECT '{}';\n", true},
		{"powershell", "pwsh -NoProfile -NonInteractive -File ./scripts/export.ps1 > report.json", "scripts/export.ps1", "Write-Output '{\"items\":null}'\r\n", "Write-Output '{\"items\":null}'\nWrite-Output '{}'", true},
	} {
		for _, scenario := range []struct {
			key       string
			status    report.SkillWorkflowStatus
			ambiguous bool
		}{{"items", report.WorkflowMatch, false}, {"records", report.WorkflowMismatch, false}, {"items", report.WorkflowUnverified, true}} {
			t.Run(lane.name+"/"+string(scenario.status), func(t *testing.T) {
				body := lane.body
				if scenario.ambiguous {
					body = lane.ambiguous
				}

				root := workflowDirectory(t, workflowMarkdown(lane.launch, scenario.key, "./report.json"), lane.file, body)
				if lane.name == "sql" {
					writeWorkflowFile(t, root, "scripts/empty.sql", "")
				}

				run := scanWorkflowFixture(t, opts, root)
				section := run.Targets[0].Analysis.SkillWorkflows
				if section == nil || len(section.Examples) != 1 {
					t.Fatalf("missing workflow evidence; section=%#v", section)
				}

				result := section.Examples[0]
				if !lane.available {
					if result.Status != report.WorkflowUnverified || result.Reason != report.WorkflowParserMissing {
						t.Fatalf("parser absence classified as %s/%s", result.Status, result.Reason)
					}
					return
				}

				if result.Status != scenario.status || result.Language != lane.name {
					t.Fatalf("workflow = %s/%s (%s), want %s/%s", result.Status, result.Reason, result.Language, scenario.status, lane.name)
				}

				if scenario.ambiguous {
					return
				}

				if result.Producer == nil || result.Consumer == nil || result.Output == nil ||
					result.Marker.Location.StartLine != 6 || result.Producer.Location.StartLine != 7 || result.Consumer.Location.StartLine != 8 ||
					result.Output.Location.Path != lane.file {
					t.Fatalf("missing physical evidence: %+v", result)
				}

				if err := report.ValidateSealedRun(run); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestSkillWorkflowMarkupAndPaths(t *testing.T) {
	const producer = "printf '%s\\n' '{\"items\":null}' > report.json"
	plain := workflowMarkdown(producer, "items", "report.json")
	fence := strings.TrimSpace(strings.TrimPrefix(plain, workflowHeader))

	for _, tc := range []struct {
		name, content, other string
		want                 report.SkillWorkflowStatus
		reason               report.SkillWorkflowReason
	}{
		{"inline", plain, "", report.WorkflowMatch, ""},
		{"crlf", strings.ReplaceAll(plain, "\n", "\r\n"), "", report.WorkflowMatch, ""},
		{"legacy-comment", workflowHeader + "<!-- scout:check-workflow -->\n\n" + fence + "\n", "", report.WorkflowMatch, ""},
		{"quote", workflowHeader + "> " + strings.ReplaceAll(fence, "\n", "\n> ") + "\n", "", report.WorkflowMatch, ""},
		{"list", workflowHeader + "- " + strings.ReplaceAll(fence, "\n", "\n  ") + "\n", "", report.WorkflowMatch, ""},
		{"shell-alias", strings.Replace(plain, "```sh", "```shell", 1), "", report.WorkflowMatch, ""},
		{"unrelated", workflowHeader + "```sh\necho hello\nprintf '%s' jq\n```\n", "", "", ""},
		{"jq-only", strings.Replace(plain, producer+"\n", "", 1), "", "", ""},
		{"html", workflowHeader + "<!--\n" + fence + "\n-->\n", "", "", ""},
		{"extra-command", strings.Replace(plain, producer, "cd tmp\n"+producer, 1), "", report.WorkflowUnverified, report.WorkflowSyntax},
		{"unclosed", strings.TrimSuffix(plain, "```\n"), "", report.WorkflowUnverified, report.WorkflowExample},
		{"preceding-text", workflowHeader + "Example:\n\n" + fence + "\n", "", report.WorkflowMatch, ""},
		{"mismatched-path", workflowMarkdown(producer, "items", "other.json"), "", report.WorkflowUnverified, report.WorkflowLink},
		{"duplicate-key", workflowMarkdown("printf '%s\\n' '{\"items\":0,\"items\":1}' > report.json", "items", "report.json"), "", report.WorkflowUnverified, report.WorkflowOutput},
		{"case-alias", plain, "Report.json", report.WorkflowUnverified, report.WorkflowLink},
		{"path-traversal", workflowMarkdown(strings.Replace(producer, "report.json", "../report.json", 1), "items", "../report.json"), "", report.WorkflowUnverified, report.WorkflowLink},
		{"existing-output", plain, "report.json", report.WorkflowUnverified, report.WorkflowLink},
		{"helper-in-child", workflowMarkdown("sh ./nested/export.sh > report.json", "items", "report.json"), "nested/SKILL.md", report.WorkflowUnverified, report.WorkflowSource},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := workflowDirectory(t, tc.content, "", "")
			if tc.other != "" {
				writeWorkflowFile(t, root, tc.other, workflowHeader)
			}
			if tc.name == "helper-in-child" {
				writeWorkflowFile(t, root, "nested/export.sh", "printf '%s\\n' '{\"items\":null}'\n")
			}

			run := scanWorkflowFixture(t, basicOptions(), root)
			section := run.Targets[0].Analysis.SkillWorkflows
			switch {
			case tc.want == "":
				if section != nil {
					t.Fatal("an unrelated example generated workflow evidence")
				}
			case section == nil || len(section.Examples) != 1:
				t.Fatalf("missing result: %#v", section)
			default:
				result := section.Examples[0]
				if result.Status != tc.want || result.Reason != tc.reason {
					t.Fatalf("status = %s/%s, want %s/%s", result.Status, result.Reason, tc.want, tc.reason)
				}
			}
		})
	}
}

func TestSkillWorkflowFormatsAndIsolation(t *testing.T) {
	code := workflowMarkdown("printf '%s\\n' '{\"records\":[]}' > report.json", "items", "report.json")
	root := workflowDirectory(t, code, "", "")
	var run, baseline report.Run
	var actualErr, baselineErr error
	synctest.Test(t, func(t *testing.T) {
		s := testScanner(t, basicOptions())
		run, actualErr = s.Scan(t.Context(), Path(root))
		baseline, baselineErr = s.Scan(WithoutSkillWorkflows(t.Context()), Path(root))
	})
	if run.Targets[0].Analysis.SkillWorkflows == nil || baseline.Targets[0].Analysis.SkillWorkflows != nil {
		t.Fatal("workflow suppression is ineffective")
	}

	if (actualErr == nil) != (baselineErr == nil) || run.Digest == baseline.Digest || run.InspectionHash() != baseline.Digest || run.SkillWorkflowsDigest == "" ||
		run.Targets[0].Analysis.Artifact.SnapshotSHA256 != baseline.Targets[0].Analysis.Artifact.SnapshotSHA256 {
		t.Fatal("workflow changed the security outcome or failed to change report digest")
	}

	gate, err := policy.New(policy.Options{FailAt: report.High})
	if err != nil {
		t.Fatal(err)
	}

	status := run.Targets[0].Analysis.SkillWorkflows.Examples[0].Status
	if status != report.WorkflowMismatch {
		t.Fatalf("status = %s", status)
	}
	evaluation := gate.Evaluate(run, workflowTime())
	if decision := gate.Evaluate(baseline, workflowTime()).Decision; evaluation.Decision != decision {
		t.Fatalf("workflow changed decision: %s vs %s", evaluation.Decision, decision)
	}

	doc := report.NewDocument(run, evaluation)
	for _, format := range []report.Format{report.JSON, report.Text, report.Markdown, report.SARIF} {
		var out bytes.Buffer
		if err := report.Write(&out, format, doc); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		if !bytes.Contains(out.Bytes(), []byte("mismatch")) || bytes.Contains(out.Bytes(), []byte(`{"records":[]}`)) {
			t.Fatalf("%s: missing verdict or disclosed raw JSON", format)
		}
		if format == report.JSON {
			var decoded report.Document
			if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
				t.Fatal(err)
			}
			if _, err := report.Prepare(decoded); err != nil {
				t.Fatal(err)
			}
		}
		if format == report.SARIF {
			var sarif struct {
				Properties struct {
					RunDigest            string `json:"runDigest"`
					InspectionDigest     string `json:"inspectionDigest"`
					SkillWorkflowsDigest string `json:"skillWorkflowsDigest"`
				} `json:"properties"`
			}

			if err := json.Unmarshal(out.Bytes(), &sarif); err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(out.Bytes(), []byte(`"skillWorkflows"`)) ||
				sarif.Properties.RunDigest != run.Digest ||
				sarif.Properties.InspectionDigest != run.InspectionDigest ||
				sarif.Properties.SkillWorkflowsDigest != run.SkillWorkflowsDigest {
				t.Fatal("SARIF did not retain the workflows and all digest bindings")
			}
		}
	}

	run.Targets[0].Analysis.SkillWorkflows = nil
	without, err := report.SealRun(run)
	if err != nil || !reflect.DeepEqual(without, baseline) {
		t.Fatalf("workflow affected baseline inspection: %v", err)
	}
}

func TestSkillWorkflowDigestCannotBeMovedBetweenInspections(t *testing.T) {
	root := workflowDirectory(t, workflowMarkdown("printf '%s\\n' '{}' > report.json", "items", "report.json"), "", "")
	with := scanWorkflowFixture(t, basicOptions(), root)

	if with.SkillWorkflowsDigest == "" {
		t.Fatal("fixture has no sealed advisory observations")
	}

	altered := with
	altered.Engine.Version += "-other"
	newer, err := report.SealRun(altered)
	if err != nil {
		t.Fatal(err)
	}

	if newer.Digest == with.Digest || newer.SkillWorkflowsDigest == with.SkillWorkflowsDigest {
		t.Fatal("the advisory digest was not bound to the inspection")
	}

	newer.SkillWorkflowsDigest = with.SkillWorkflowsDigest
	if err := report.ValidateSealedRun(newer); err == nil {
		t.Fatal("accepted the digest from an unrelated inspection")
	}
}

func TestSkillWorkflowDigestDetectsSectionRemoval(t *testing.T) {
	root := workflowDirectory(t, workflowMarkdown("printf '%s\\n' '{}' > report.json", "items", "report.json"), "", "")
	run := scanWorkflowFixture(t, basicOptions(), root)

	if run.SkillWorkflowsDigest == "" || run.InspectionDigest == "" {
		t.Fatal("fixture has no sealed advisory observations")
	}

	gate, err := policy.New(policy.Options{FailAt: report.High})
	if err != nil {
		t.Fatal(err)
	}

	evaluation := gate.Evaluate(run, workflowTime())
	if evaluation.RunDigest != run.InspectionDigest || evaluation.RunDigest == run.Digest {
		t.Fatal("policy was not bound to the independent inspection digest")
	}

	doc := report.NewDocument(run, evaluation)
	if err := doc.Validate(); err != nil {
		t.Fatalf("marked report failed validation: %v", err)
	}

	without, err := run.WithSkillWorkflows(t.Context(), []*report.SkillWorkflows{nil})
	if err != nil {
		t.Fatal(err)
	}

	if without.Digest != run.InspectionDigest || without.InspectionDigest != "" || without.SkillWorkflowsDigest != "" {
		t.Fatal("replacing optional observations did not restore the unmarked identity")
	}

	unmarked := report.NewDocument(without, evaluation)
	if err := unmarked.Validate(); err != nil {
		t.Fatalf("policy did not survive an authorized change of advisory observations: %v", err)
	}

	unmarked.Run.Digest = run.Digest
	if err := unmarked.Validate(); err == nil {
		t.Fatal("removing the advisory observations and both optional digests preserved the full report identity")
	}
}

func TestSkillWorkflowSupplementalSealFallback(t *testing.T) {
	s := testScanner(t, basicOptions())
	code := workflowMarkdown("printf '%s\\n' '{}' > report.json", "items", "report.json")
	root := workflowDirectory(t, code, "", "")
	baseline, _ := s.Scan(WithoutSkillWorkflows(t.Context()), Path(root))

	file := artifact.NewFile("SKILL.md", []byte(code), false)
	batch := skillworkflow.Capture(t.Context(), document.PrepareAll(t.Context(), []artifact.File{file}), nil, nil, parse.Defaults())
	outcomes := []targetOutcome{{workflows: batch}}

	// Display labels do not belong to the advisory work budget or the core digest.
	baseline.Targets[0].Label = strings.Repeat("x", 3<<20)
	var result report.Run
	synctest.Test(t, func(t *testing.T) {
		result = addSkillWorkflows(t.Context(), baseline, outcomes)
	})
	if result.Targets[0].Analysis.SkillWorkflows == nil || result.Digest == baseline.Digest || result.InspectionHash() != baseline.Digest {
		t.Fatal("large display metadata prevented independent advisory sealing")
	}

	if err := report.ValidateSealedRun(result); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	result = addSkillWorkflows(ctx, baseline, outcomes)
	if !reflect.DeepEqual(result, baseline) {
		t.Fatal("cancelled advisory stage changed the baseline")
	}
}

func TestSkillWorkflowLimitsAndParserSelection(t *testing.T) {
	body := workflowMarkdown("printf '%s\\n' '{\"items\":[]}' > report.json", "items", "report.json")
	root := workflowDirectory(t, workflowHeader+strings.Repeat(strings.TrimPrefix(body, workflowHeader)+"\n", 33), "", "")

	run := scanWorkflowFixture(t, basicOptions(), root)
	section := run.Targets[0].Analysis.SkillWorkflows
	if section == nil || section.Matches != 32 || section.Omitted != 1 || section.Completeness != report.Partial {
		t.Fatalf("unexpected workflow cap: %+v", section)
	}

	python := workflowDirectory(t, workflowMarkdown("python3 -I -S ./scripts/export.py > report.json", "items", "report.json"),
		"scripts/export.py", "import json\nprint(json.dumps({'items': []}))\n")
	run = scanWorkflowFixture(t, basicOptions(), python)
	section = run.Targets[0].Analysis.SkillWorkflows

	want := report.WorkflowParserDisabled
	if !frontend.BackendFor("python").Available {
		want = report.WorkflowParserMissing
	}

	if section == nil || len(section.Examples) != 1 || section.Examples[0].Reason != want {
		t.Fatalf("expected %s, got %+v", want, section)
	}
}

func TestSkillWorkflowCompareKeepsBothSides(t *testing.T) {
	before := workflowDirectory(t, workflowMarkdown("printf '%s\\n' '{\"rows\":[]}' > report.json", "items", "report.json"), "", "")
	after := workflowDirectory(t, workflowMarkdown("printf '%s\\n' '{\"items\":[]}' > report.json", "items", "report.json"), "", "")

	var run report.Run
	synctest.Test(t, func(t *testing.T) {
		run, _ = testScanner(t, basicOptions()).Compare(t.Context(), Path(before), Path(after), DefaultCompareOptions())
	})
	if len(run.Targets) != 2 || run.Comparison == nil {
		t.Fatal("missing comparison sides")
	}

	old, newer := run.Targets[0].Analysis.SkillWorkflows, run.Targets[1].Analysis.SkillWorkflows
	if old == nil || old.Mismatches != 1 || newer == nil || newer.Matches != 1 {
		t.Fatalf("workflow evidence lost one side: old=%+v new=%+v", old, newer)
	}

	detached, err := report.SealRun(run)
	if err != nil {
		t.Fatal(err)
	}

	old.Examples[0].Output.Location.StartColumn++
	if err := report.ValidateSealedRun(detached); err != nil {
		t.Fatalf("workflow evidence aliased the caller's run: %v", err)
	}

	if err := report.ValidateSealedRun(run); err == nil {
		t.Fatal("workflow evidence mutation did not invalidate the seal")
	}
}

func BenchmarkMarkedSkillWorkflow(b *testing.B) {
	s, err := New(b.Context(), basicOptions())
	if err != nil {
		b.Fatal(err)
	}

	b.Cleanup(func() {
		if err := s.Close(); err != nil {
			b.Error(err)
		}
	})

	body := workflowMarkdown("printf '%s\\n' '{\"items\":[]}' > report.json", "items", "report.json")
	for _, count := range []int{1, 32} {
		root := workflowDirectory(b, strings.Repeat(strings.TrimPrefix(body, workflowHeader)+"\n", count), "", "")

		b.Run(strconv.Itoa(count), func(b *testing.B) {
			ctx := b.Context()
			run, err := s.Scan(ctx, Path(root))

			if err != nil || run.Targets[0].Analysis.SkillWorkflows == nil {
				b.Fatalf("marked benchmark fixture is unverified: %v", err)
			}

			b.ReportAllocs()

			for b.Loop() {
				if _, err := s.Scan(ctx, Path(root)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestSkillWorkflowUnknownInventoryAndMarkdownTail(t *testing.T) {
	marked := workflowMarkdown("sh ./nested/export.sh > report.json", "items", "report.json")
	root := workflowDirectory(t, marked, "nested/export.sh", "printf '%s\\n' '{\"items\":[]}'\n")

	outside := filepath.Join(t.TempDir(), "outside.md")
	if err := os.WriteFile(outside, []byte(workflowHeader), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(outside, filepath.Join(root, "nested", "SKILL.md")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	run := scanWorkflowFixture(t, basicOptions(), root)
	section := run.Targets[0].Analysis.SkillWorkflows
	if section == nil || section.Unverified != 1 || section.Completeness != report.Partial {
		t.Fatalf("scope gap lost: %+v", section)
	}

	root = workflowDirectory(t, workflowMarkdown("printf '%s\\n' '{}' > report.json", "items", "report.json"), "", "")
	writeWorkflowFile(t, root, "nested/SKILL.md", "---\nname: missing frontmatter delimiter\n")
	run = scanWorkflowFixture(t, basicOptions(), root)
	section = run.Targets[0].Analysis.SkillWorkflows

	if section == nil || !section.Truncated || section.Completeness != report.Partial || section.Mismatches != 1 {
		t.Fatalf("unknown Markdown tail was treated as covered: %+v", section)
	}
}

func TestWorkflowFenceLineEndings(t *testing.T) {
	const producer = `printf '%s\n' '{"items":null}' > report.json`
	fence := strings.TrimPrefix(workflowMarkdown(producer, "items", "report.json"), workflowHeader)
	for _, tc := range []struct{ name, newline string }{
		{"LF", "\n"},
		{"CRLF", "\r\n"},
		{"CR", "\r"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Only the first block varies. The header and second block use LF.
			text := workflowHeader + strings.ReplaceAll(fence, "\n", tc.newline) + "\n" + fence
			dir := t.TempDir()
			writeWorkflowFile(t, dir, "SKILL.md", text)
			run := scanWorkflowFixture(t, basicOptions(), dir)
			section := run.Targets[0].Analysis.SkillWorkflows
			if section == nil {
				t.Fatal("skill_workflows missing, want both Markdown blocks")
			}
			if section.Matches != 2 || len(section.Examples) != 2 {
				t.Fatalf("got %d matches in %d examples, want two matches", section.Matches, len(section.Examples))
			}
			for _, example := range section.Examples {
				marker := example.Marker.Location
				if marker.StartLine != marker.EndLine || marker.ByteEnd-marker.ByteStart != len("```sh") {
					t.Errorf("expected a single opening fence, got %+v", marker)
				}
			}
			if err := report.ValidateSealedRun(run); err != nil {
				t.Fatal(err)
			}
		})
	}
}
