package jsonconfig_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/skarm/scout/internal/syntax/jsonconfig"
)

func TestCordisTypedScalars(t *testing.T) {
	for _, tag := range []string{"!!bool", "!!int", "!!float", "!!null", "!!timestamp"} {
		input := "name: example\nenabled: " + tag + " INVALID_VALUE\n"
		root, err := jsonconfig.ParseCordisYAML(t.Context(), input)
		var failure *jsonconfig.Error
		if root != nil || !errors.As(err, &failure) || failure.Code != "syntax_error" || strings.Contains(err.Error(), "INVALID_VALUE") {
			t.Errorf("%s: malformed scalar returned tree=%t error=%v", tag, root != nil, err)
		}
	}

	const input = "enabled: !!bool TRUE\ndisabled: false\ncount: !!int 0xA\nratio: !!float 2.5\nempty: !!null null\nday: !!timestamp 2026-03-01\nexpr: !!js sample.value\n"
	root, err := jsonconfig.ParseCordisYAML(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		key, kind, value string
		truth            bool
	}{
		{"enabled", jsonconfig.KindBool, "", true},
		{"disabled", jsonconfig.KindBool, "", false},
		{"count", jsonconfig.KindNumber, "0xA", false},
		{"ratio", jsonconfig.KindNumber, "2.5", false},
		{"empty", jsonconfig.KindNull, "", false},
		{"day", jsonconfig.KindString, "2026-03-01", false},
		{"expr", jsonconfig.KindExpression, "", false},
	} {
		node := root.Get(tc.key)
		if node == nil || node.Kind != tc.kind || node.String != tc.value || node.Bool != tc.truth {
			t.Errorf("%s: unexpected scalar %+v", tc.key, node)
		}
	}
}
