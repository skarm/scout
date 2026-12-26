package review

import (
	"errors"
	"testing"
)

func TestCompletionProviderError(t *testing.T) {
	const message = `"type":"message","role":"assistant","stop_reason":"end_turn","content":[{"type":"text","text":"ok"}]}`
	const chat = `"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}]}`
	for _, prefix := range []string{`{`, `{"error":null,`, `{"error":{"type":"busy"},`} {
		for _, body := range []string{message, chat} {
			decode := decodeMessagesCompletion
			if body == chat {
				decode = decodeChatCompletion
			}
			got, err := decode(t.Context(), []byte(prefix+body))
			if prefix == `{"error":{"type":"busy"},` {
				var failure *TransportError
				if !errors.As(err, &failure) || failure.Code != codeProviderError || len(got.Output) != 0 {
					t.Fatalf("contradictory envelope accepted: %+v %v", got, err)
				}
			} else if err != nil || string(got.Output) != "ok" {
				t.Fatalf("valid envelope rejected: %+v %v", got, err)
			}
		}
	}
}

func TestChatSingleChoiceIndex(t *testing.T) {
	for _, index := range []string{"", `"index":null,`, `"index":0,`, `"index":1,`} {
		body := `{"choices":[{` + index + `"finish_reason":"stop","message":{"role":"assistant","content":"ok"}}]}`
		got, err := decodeChatCompletion(t.Context(), []byte(body))
		if index == `"index":1,` {
			if err == nil {
				t.Fatal("accepted a nonzero index")
			}
		} else if err != nil || string(got.Output) != "ok" {
			t.Fatalf("single choice %q: %+v %v", index, got, err)
		}
	}
}
