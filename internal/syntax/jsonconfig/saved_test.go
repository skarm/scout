package jsonconfig //nolint:testpackage // The saved format's private depth budget defines the boundary cases.

import (
	"strings"
	"testing"
)

func TestSavedJSONStructure(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name, input, failure string
	}{
		{name: "nested keys", input: `{"a":[{"a":{}},{"a":true}],"msg":"escaped \" and :","n":1e1000}`},
		{name: "duplicate case", input: `{"Name":1,"name":2}`, failure: "duplicate saved JSON key"},
		{name: "duplicate escaped", input: `{"NAME":0,"n\u0061me":1}`, failure: "duplicate saved JSON key"},
		{name: "duplicate Unicode", input: `{"É":0,"é":1}`, failure: "duplicate saved JSON key"},
		{name: "duplicate Unicode case fold", input: `{"summary":0,"ſummary":1}`, failure: "duplicate saved JSON key"},
		{name: "duplicate escaped Unicode case fold", input: `{"summary":0,"\u017fummary":1}`, failure: "duplicate saved JSON key"},
		{name: "duplicate Greek sigma", input: `{"σ":0,"ς":1}`, failure: "duplicate saved JSON key"},
		{name: "distinct Unicode folds", input: `{"İ":0,"i":1}`},
		{name: "distinct delimiters", input: `{"root_id":0,"root-id":1,"rootid":2}`},
		{name: "duplicate replacement", input: "{\"\xff\":null,\"�\":null}", failure: "duplicate saved JSON key"},
		{name: "trailing value", input: `{} []`, failure: "trailing saved JSON"},
		{name: "malformed", input: `[null,]`, failure: "invalid"},
		{name: "empty at limit", input: strings.Repeat("[", maxSavedJSONDepth+1) + strings.Repeat("]", maxSavedJSONDepth+1)},
		{name: "scalar at limit", input: strings.Repeat("[", maxSavedJSONDepth) + "null" + strings.Repeat("]", maxSavedJSONDepth)},
		{name: "scalar beyond limit", input: strings.Repeat("[", maxSavedJSONDepth+1) + "null" + strings.Repeat("]", maxSavedJSONDepth+1), failure: "saved JSON structural limit"},
		{name: "container beyond limit", input: strings.Repeat("[", maxSavedJSONDepth+2) + strings.Repeat("]", maxSavedJSONDepth+2), failure: "saved JSON structural limit"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			err := ValidateSavedJSON([]byte(test.input))
			if test.failure == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), test.failure) {
				t.Fatalf("got %v, want %q", err, test.failure)
			}
		})
	}
}

func TestRepositoryReportJSONBudget(t *testing.T) {
	// The outer array counts as one value as well.
	data := []byte("[" + strings.Repeat("0,", maxRepositoryReportNodes-2) + "0]")
	if err := ValidateSavedJSON(data); err == nil {
		t.Fatal("ordinary saved inputs inherited the report budget")
	}
	if err := ValidateRepositoryReportJSON(data); err != nil {
		t.Fatal(err)
	}
	data = append(data[:len(data)-1], ',', '0', ']')
	if err := ValidateRepositoryReportJSON(data); err == nil {
		t.Fatal("accepted a report above the node budget")
	}
	if err := ValidateRepositoryReportJSON([]byte(`{"Run":{},"run":{}}`)); err == nil {
		t.Fatal("accepted duplicate report keys")
	}
}
