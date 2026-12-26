package review

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/skarm/scout/internal/netpolicy"
)

const (
	fieldMessages = "messages"
	roleUser      = "user"
	roleAssistant = "assistant"
)

const (
	fieldModel             = "model"
	fieldSystemFingerprint = "system_fingerprint"
	fieldError             = "error"
	fieldChoices           = "choices"
	fieldUsage             = "usage"
	fieldIndex             = "index"
	fieldFinishReason      = "finish_reason"
	fieldMessage           = "message"
	fieldRole              = "role"
	fieldContent           = "content"
	fieldRefusal           = "refusal"
	fieldToolCalls         = "tool_calls"
	fieldFunctionCall      = "function_call"
	fieldPromptTokens      = "prompt_tokens"
	fieldCompletionTokens  = "completion_tokens"
	fieldType              = "type"
	fieldStopReason        = "stop_reason"
	fieldText              = "text"
	fieldInputTokens       = "input_tokens"
	fieldOutputTokens      = "output_tokens"
)

func reviewJSONError(parseErr, fallback error) error {
	if errors.Is(parseErr, context.Canceled) || errors.Is(parseErr, context.DeadlineExceeded) {
		return parseErr
	}

	return fallback
}

// readResponse owns the transport contract for every provider protocol. Provider
// decoders only receive a bounded, uncompressed JSON response with status 200.
func (p *HTTPProvider) readResponse(ctx context.Context, req *http.Request) ([]byte, error) {
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, responseFailure(ctx, err)
	}
	// Closing a read-only response releases the connection; read/header errors
	// remain the transport result even if cleanup also fails.
	defer func() { _ = resp.Body.Close() }()

	if err := validateResponseHeaders(resp, p.maxBytes); err != nil {
		return nil, err
	}

	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(p.maxBytes)+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		if errors.Is(err, context.DeadlineExceeded) {
			return nil, context.DeadlineExceeded
		}

		return nil, transportError(codeResponseReadFailed)
	}

	if len(raw) > p.maxBytes {
		return nil, transportError(codeResponseLimit)
	}

	return raw, nil
}

func responseFailure(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}

	if typed, ok := errors.AsType[*TransportError](err); ok {
		return typed
	}

	if typed, ok := errors.AsType[*netpolicy.Error](err); ok {
		return transportError(typed.Code)
	}

	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}

	return transportError(codeHTTPFailed)
}

func validateResponseHeaders(resp *http.Response, maxBytes int) error {
	if resp.StatusCode != http.StatusOK {
		return &TransportError{Code: codeHTTPStatus, Status: resp.StatusCode}
	}

	media, _, err := mime.ParseMediaType(resp.Header.Get(netpolicy.HeaderContentType))
	if len(resp.Header.Values(netpolicy.HeaderContentType)) != 1 || err != nil || media != netpolicy.JSONMediaType {
		return transportError(codeContentType)
	}

	if !netpolicy.IdentityContentEncoding(resp.Header) {
		return transportError(codeContentEncoding)
	}

	if resp.ContentLength > int64(maxBytes) {
		return transportError(codeResponseLimit)
	}

	return nil
}
