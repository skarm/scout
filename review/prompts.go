package review

import (
	"context"

	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/knowledge"
)

const (
	codeRequestPromptIdentity = "request_prompt_identity"
)

// PromptForMode returns trusted compiled instructions for mode or an error if
// the mode is unsupported.
func PromptForMode(mode string) (string, error) { return knowledge.Prompt(mode) }

// PromptDigest returns the lowercase hexadecimal SHA-256 digest of the
// supplied prompt text.
func PromptDigest(prompt string) string { return knowledge.Hash([]byte(prompt)) }

// PromptForRequest verifies task/prompt identity before egress. It reads no
// artifact configuration. Content is sent only as the untrusted user message;
// no interpolation of excerpt or manifest text into these trusted instructions.
func PromptForRequest(ctx context.Context, payload []byte) (string, error) {
	if len(payload) > MaxRequestBytes {
		return "", transportError(codeInvalidRequest)
	}

	root, e := jsonconfig.Parse(ctx, string(payload))
	if e != nil || root.Kind != jsonconfig.KindObject {
		return "", reviewJSONError(e, transportError(codeInvalidRequest))
	}

	fields := []string{fieldSchemaVersion, fieldPromptVersion, fieldMode, fieldPromptSHA256}
	if aliases(root, fields...) {
		return "", transportError(codeRequestPromptIdentity)
	}

	identity := make(map[string]string, len(fields))
	for _, field := range fields {
		value, ok := root.Get(field).Text()
		if !ok {
			return "", transportError(codeRequestPromptIdentity)
		}

		identity[field] = value
	}

	if identity[fieldSchemaVersion] != ProtocolVersion || identity[fieldPromptVersion] != PromptVersion {
		return "", transportError(codeRequestPromptIdentity)
	}

	p, e := knowledge.Prompt(identity[fieldMode])
	if e != nil || PromptDigest(p) != identity[fieldPromptSHA256] {
		return "", transportError(codeRequestPromptIdentity)
	}

	return p, nil
}
