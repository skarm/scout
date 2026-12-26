package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/skarm/scout/internal/commands/cli"
	"github.com/skarm/scout/internal/nativecontract"
	"github.com/skarm/scout/internal/signatures"
	"github.com/skarm/scout/internal/syntax/frontend"
)

func TestSelftestCLI(t *testing.T) {
	var out, errout bytes.Buffer
	code := cli.Run(context.Background(), []string{"doctor", "--format", "json"}, &out, &errout)
	var r nativecontract.Report
	if e := json.Unmarshal(out.Bytes(), &r); e != nil {
		t.Fatal(e, out.String(), errout.String())
	}
	full := frontend.BackendFor("python").Available && frontend.BackendFor("yaml").Available && frontend.BackendFor("toml").Available && signatures.Backend().Available
	if (code == 0) != full || r.Passed != full || errout.Len() != 0 {
		t.Fatal(code, r, errout.String())
	}
}

func TestDoctorHelp(t *testing.T) {
	var out, diag bytes.Buffer
	if code := cli.Run(t.Context(), []string{"doctor", "--help"}, &out, &diag); code != 0 || !bytes.Contains(diag.Bytes(), []byte("--format")) {
		t.Fatalf("doctor help: %d, %s", code, diag.String())
	}
}

func TestSelftestRejectsTargetsAndInvalidFlags(t *testing.T) {
	for _, args := range [][]string{{"doctor", "--bogus"}, {"doctor", "target.py"}, {"doctor", "--format", "sarif"}, {"doctor", "--timeout", "0"}, {"doctor", "--python-interpreter", "/usr/bin/python"}} {
		var o, e bytes.Buffer
		if got := cli.Run(context.Background(), args, &o, &e); got != 2 || o.Len() != 0 || e.Len() == 0 {
			t.Fatal(args, got, o.String(), e.String())
		}
	}
}
