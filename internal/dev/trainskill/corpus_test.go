package main

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestFingerprint(t *testing.T) {
	key, _ := fingerprint("---\nname: read\n---\nStraße, ЁЖ. 42")
	if key != sha256.Sum256([]byte("strasse ёж 42")) {
		t.Fatal("front matter or Unicode normalization changed")
	}

	var text strings.Builder
	for i := range 600 {
		fmt.Fprintf(&text, "word%d ", i)
	}
	var held exclusions
	held.add(fingerprint(text.String()))
	if !held.contains(fingerprint("new preface " + text.String())) {
		t.Fatal("near duplicate retained")
	}
	if held.contains(fingerprint("different content")) {
		t.Fatal("distinct skill excluded")
	}
}

func TestSplitIsolation(t *testing.T) {
	var held, validation exclusions
	held.add(fingerprint("held"))
	v := filter([]record{{"validation", 0, 1}, {"held", 0, 1}}, &held, &validation, false)
	if len(v) != 1 || v[0].Text != "validation" {
		t.Fatal("contaminated validation set")
	}
	rows := []record{{"one", 0, 1}, {"HELD", 0, 0}, {"other", 1, 1}, {"ONE", 1, 1}, {"validation", 1, 1}, {"other", 0, 0}, {"two", 0, 0}}
	got := filter(rows, &held, &validation, true)
	if !slices.Equal(got, []record{{"one", 0, 1}, {"two", 0, 0}}) {
		t.Fatalf("incorrect training records: %v", got)
	}
}

func TestSkillLabels(t *testing.T) {
	data := `{"skill_md_content":"x","clawscan_verdict":"clean"}
{"skill_md_content":"y","clawscan_verdict":"suspicious"}
{"skill_md_content":"z","clawscan_verdict":"malicious"}`
	rows, err := readSkills(strings.NewReader(data))
	if err != nil || !slices.Equal(rows, []record{{"x", 0, 0}, {"z", 0, 1}}) {
		t.Fatalf("records %v, error %v", rows, err)
	}
	if _, err := readSkills(strings.NewReader(data + "{")); err == nil {
		t.Fatal("ignored truncated JSON")
	}
}
