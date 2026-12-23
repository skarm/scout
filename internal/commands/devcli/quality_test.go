package devcli_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/skarm/scout/internal/commands/devcli"
	"github.com/skarm/scout/internal/signatures"
	"github.com/skarm/scout/rulepack"
)

func TestPackQuality(t *testing.T) {
	dir := t.TempDir()
	save := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pack := func(name, rule string) string {
		data, err := rulepack.Create("team/sample", "1.2.3", []byte(rule))
		if err != nil {
			t.Fatal(err)
		}
		return save(name, data)
	}
	a := pack("a", `rule earlier { strings: $s="ordinary" condition:$s }`)
	b := pack("b", `rule marker { strings: $s="example" condition:$s }`)
	cases := save("cases", []byte(`[{"id":"hit","text":"example","expected":[{"rule":"marker","spans":[{"start":0,"end":7}]}]},{"id":"clean","text":"ordinary","expected":[]}]`))
	run := func(code int, args ...string) []byte {
		var out, diag bytes.Buffer
		if got := devcli.Run(t.Context(), append([]string{"pack"}, args...), &out, &diag); got != code {
			t.Fatalf("%v got %d: %s %s", args, got, &out, &diag)
		}
		return out.Bytes()
	}
	run(2, "validate", "--sha256", "bad", a)
	run(2, "test", "--cases", save("bad", []byte(`[{"id":"x","text":"empty"}]`)), a)
	if !signatures.Backend().Available {
		run(2, "validate", a)
		return
	}
	run(2, "validate", pack("invalid", `include "other.yar"`))
	run(0, "validate", "--type", "rules", a)
	run(1, "test", "--cases", cases, a)
	run(0, "test", "--cases", cases, b)
	var d signatures.Comparison
	if err := json.Unmarshal(run(0, "diff", "--cases", cases, a, b), &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Added) != 1 || len(d.Removed) != 1 || len(d.Changed) != 2 || d.Before.Scores.FP != 1 || d.Before.Scores.FN != 1 || d.After.Scores.TP != 1 || *d.After.Scores.F1 != 1 {
		t.Fatalf("unexpected comparison %+v", d)
	}
}
