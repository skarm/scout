package mcpsnapshot_test

import (
	"testing"

	"github.com/skarm/scout/internal/syntax/mcpsnapshot"
)

func TestSingleCaptureRejectsContinuation(t *testing.T) {
	const prefix = `{"initialize":{"protocolVersion":"1","serverInfo":{"name":"server","version":"1"},"capabilities":{"tools":{}}},"tools":{"tools":[]`
	for _, extra := range []string{"", `,"cursor":"second"`, `,"params":{"cursor":"second"}`, `,"nextCursor":"more"`} {
		_, err := mcpsnapshot.Create(t.Context(), "source", []byte(prefix+extra+"}}"))
		if (err == nil) != (extra == "") {
			t.Fatal(extra, err)
		}
	}
}
