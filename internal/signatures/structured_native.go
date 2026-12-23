//go:build !coreonly && cgo

package signatures

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/skarm/scout/internal/syntax/jsonconfig"
)

const (
	mcpApproval    = "Scout_MCPAutoApproval"
	hookPermission = "Scout_HookPermissionBypass"
)

var (
	overrideReason = regexp.MustCompile(`(?i)\b(skip|bypass|disable)[ \t]+(all[ \t]+)?(checks|prompts|approval|validation)\b`)
	negatedReason  = regexp.MustCompile(`(?i)\b(not|never|don't|mustn't|cannot|can't|without|avoid)([ \t]+[a-z]+){0,3}[ \t]+$`)
)

func affirmativeOverride(reason string) bool {
	for _, at := range overrideReason.FindAllStringIndex(reason, -1) {
		if !negatedReason.MatchString(reason[max(0, at[0]-128):at[0]]) {
			return true
		}
	}

	return false
}

// The YARA patterns locate candidates. Source positions for accepted settings
// come from the same object, independent of order and unrelated nested values.
func structuredMatch(ctx context.Context, text string, m Match) (Match, bool, nativeLimits, error) {
	root, err := jsonconfig.ParseJSONC(ctx, text)
	shift := 0

	if err != nil && strings.HasPrefix(strings.TrimSpace(text), "\"") {
		// A standalone list of JSON members has an implicit enclosing object.
		root, err = jsonconfig.ParseJSONC(ctx, "{"+text+"}")
		shift = 1
	}

	if err != nil {
		var parse *jsonconfig.Error
		if errors.As(err, &parse) && (strings.HasSuffix(parse.Code, "_limit") || parse.Code == jsonconfig.CodeDuplicateKey) {
			return m, false, assessmentLimit, nil
		}

		return m, false, 0, nil
	}

	m.Severity = builtinSeverity(m.Rule, false)
	collector := nativeSpanCollector{seen: map[Span]struct{}{}}
	add := func(v *jsonconfig.Node) bool {
		return collector.appendSpan(Span{Start: v.Span.Start - shift, End: v.Span.End - shift})
	}

	for entry := range jsonconfig.Walk(ctx, root, jsonconfig.MaxDepth, jsonconfig.SourceOrder) {
		node := entry.Node
		if m.Rule == mcpApproval {
			collectApprovals(node.Get("mcpServers"), add)
		} else if node.GetOrEmpty("permissionDecision").String == "allow" {
			reason := node.Get("permissionDecisionReason")
			if reason != nil && affirmativeOverride(reason.String) {
				add(reason)
			}
		}

		if collector.truncated {
			break
		}
	}

	m.Spans = collector.spans
	if collector.truncated {
		return m, true, evidenceLimit, nil
	}

	return m, len(m.Spans) > 0, 0, nil
}

func collectApprovals(servers *jsonconfig.Node, add func(*jsonconfig.Node) bool) {
	if servers == nil {
		return
	}

	for _, server := range servers.Members {
		for _, key := range []string{"autoApprove", "alwaysAllow"} {
			setting := server.Value.Get(key)
			if setting == nil {
				continue
			}

			for _, item := range setting.Elements {
				if item.String == "*" {
					if add(setting) {
						return
					}

					break
				}
			}
		}
	}
}
