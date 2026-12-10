package extract_test

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"io"
	"testing"

	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/report"
)

func TestPythonZipappExtraction(t *testing.T) {
	const prefix = "#!/usr/bin/env python3\n"
	const body = "print('ordinary zipapp')\n"

	for _, tc := range []struct {
		name, preamble, member string
		absolute, want         bool
	}{
		{name: "script.pyz", preamble: prefix, member: "__main__.py", absolute: true, want: true},
		{name: "script.pyzw", preamble: prefix, member: "__main__.py", want: true},
		{name: "extensionless", preamble: prefix, member: "__main__.py", want: true},
		{name: "extensionless-pypy", preamble: "#!/usr/bin/env pypy3\n", member: "__main__.py", want: true},
		{name: "bare.pyz", member: "__main__.py", want: true},
		{name: "foreign-interpreter.pyz", preamble: "#!/bin/sh\n", member: "__main__.py"},
		{name: "missing-entry-point.pyz", preamble: prefix, member: "other.py"},
		{name: "nested-entry-point.pyz", preamble: prefix, member: "nested/__main__.py"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var data bytes.Buffer
			data.WriteString(tc.preamble)
			w := zip.NewWriter(&data)
			if tc.absolute {
				w.SetOffset(int64(len(tc.preamble)))
			}
			entry, err := w.Create(tc.member)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(entry, body); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			got := expand(t, tc.name, data.String(), report.DefaultExtractionLimits())
			if !tc.want {
				if len(got.Files) != 0 || !got.HookNamespacesIncomplete || !issue(got, "extraction_invalid_or_unsupported") {
					t.Fatalf("invalid zipapp published a member or hid its coverage gap: %+v", got.Report)
				}
				return
			}
			if len(got.Report.Objects) != 1 || !contains(got, body) || got.HookNamespacesIncomplete {
				t.Fatalf("zipapp entry point not inspected: %+v", got.Report)
			}
			obj := got.Report.Objects[0]
			if obj.MemberName != "__main__.py" || obj.ParentPath != tc.name || obj.ParentSHA256 != artifact.Hash(data.Bytes()) ||
				obj.Role != report.DerivedRoleArchiveMember || obj.ExtractorID != report.ExtractorZIP32 {
				t.Fatalf("zipapp source evidence changed: %+v", obj)
			}
		})
	}
}

func TestZIP64ExtractionAndMemberBudget(t *testing.T) {
	const name = "skills.zip"
	const text = "# Example skill\n"
	raw := []byte(zipData(t, []string{"example/SKILL.md"}, []string{text}, "", 0))
	classic := append([]byte(nil), raw[len(raw)-22:]...)
	centralSize := binary.LittleEndian.Uint32(classic[12:16])
	centralStart := binary.LittleEndian.Uint32(classic[16:20])
	data := raw[:len(raw)-22]
	wideStart := uint64(len(data))
	// ZIP64 end record and locator containing small offsets.
	data = binary.LittleEndian.AppendUint32(data, 0x06064b50)
	data = binary.LittleEndian.AppendUint64(data, 44)
	data = binary.LittleEndian.AppendUint16(data, 45)
	data = binary.LittleEndian.AppendUint16(data, 45)
	for _, field := range []uint64{0, 1, 1, uint64(centralSize), uint64(centralStart)} {
		data = binary.LittleEndian.AppendUint64(data, field)
	}
	data = binary.LittleEndian.AppendUint32(data, 0x07064b50)
	data = binary.LittleEndian.AppendUint32(data, 0)
	data = binary.LittleEndian.AppendUint64(data, wideStart)
	data = binary.LittleEndian.AppendUint32(data, 1)
	data = append(data, classic...)

	got := expand(t, name, string(data), report.DefaultExtractionLimits())
	if len(got.Report.Objects) != 1 || len(got.Report.Skills) != 1 || !contains(got, text) || got.HookNamespacesIncomplete {
		t.Fatalf("ZIP64 skill not inspected: %+v", got.Report)
	}
	if obj := got.Report.Objects[0]; obj.ExtractorID != report.ExtractorZIP64 || obj.MemberName != "example/SKILL.md" ||
		obj.ParentSHA256 != artifact.Hash(data) || obj.Role != report.DerivedRoleArchiveMember {
		t.Fatalf("ZIP64 source evidence lost: %+v", obj)
	}

	limits := report.DefaultExtractionLimits()
	limits.MaxObjectBytes = 4
	got = expand(t, name, string(data), limits)
	if len(got.Files) != 0 || len(got.Report.Skipped) != 1 || !got.HookNamespacesIncomplete ||
		got.Report.Skipped[0].MemberName != "example/SKILL.md" || got.Report.Skipped[0].Reason != "object_byte_limit" {
		t.Fatalf("ZIP64 member exceeded budget without a coverage gap: %+v", got.Report)
	}
}
