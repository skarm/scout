package review

import (
	"errors"
	"fmt"
	"testing"
)

func TestChatCompletionToolCalls(t *testing.T) {
	for _, tc := range []struct {
		field  string
		reject bool
	}{
		{`"tool_calls":[]`, false},
		{`"tool_calls":[ ]`, false},
		{"\"tool_calls\":[\n]", false},
		{`"tool_calls":null`, false},
		{`"tool_calls":[{}]`, true},
		{`"tool_calls":{}`, true},
		{`"tool_calls":false`, true},
		{`"function_call":{"name":"run"}`, true},
		{`"function_call":null`, false},
	} {
		_, err := decodeChatCompletion(t.Context(), []byte(fmt.Sprintf(`{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{}",%s}}]}`, tc.field)))
		var transport *TransportError
		if tc.reject && (!errors.As(err, &transport) || transport.Code != codeToolCallRefused) || !tc.reject && err != nil {
			t.Errorf("%s: err=%v", tc.field, err)
		}
	}
}
