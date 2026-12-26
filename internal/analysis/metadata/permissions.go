package metadata

import (
	"slices"
	"strings"

	"github.com/skarm/scout/internal/capture/artifact"
	"github.com/skarm/scout/internal/syntax/jsonconfig"
	"github.com/skarm/scout/internal/textmatch"
	"github.com/skarm/scout/report"
)

// Model the capabilities granted by a workflow declaration as a set. Write
// implies read unless the scope only supports write. A missing permissions
// field is different from an explicit empty mapping (inherited versus none).
func collectWorkflowPermissions(n *jsonconfig.Node, field *report.MetadataField) {
	// https://docs.github.com/actions/reference/workflows-and-actions/workflow-syntax#permissions
	scopes := []string{
		"actions", "artifact-metadata", "attestations", "checks", "code-quality",
		"contents", "copilot-requests", "deployments", "discussions", "id-token",
		"issues", "packages", "pages", "pull-requests", "security-events", "statuses",
		"vulnerability-alerts",
	}

	all := n.Kind == jsonconfig.KindString && (n.String == "read-all" || n.String == "write-all")
	if !all && n.Kind != jsonconfig.KindObject {
		return
	}

	for _, member := range n.Members {
		if !slices.Contains(scopes, member.Key) {
			return
		}
	}

	for _, scope := range scopes {
		level := strings.TrimSuffix(n.String, "-all")
		if !all {
			value := n.Get(scope)
			if value == nil {
				continue
			}

			level, _ = value.Text()
		}

		readable := scope != "copilot-requests" && scope != "id-token"
		writable := scope != "vulnerability-alerts"

		switch level {
		case "none":
			continue
		case "write":
			if writable {
				addGrant(field, scope, "write")
			} else if !all {
				return
			}
		case "read":
			if !readable && !all {
				return
			}
		default:
			return
		}

		if readable {
			addGrant(field, scope, "read")
		}
	}

	field.ItemsComplete = true
}

func addGrant(field *report.MetadataField, scope, level string) {
	hash := artifact.Hash([]byte(scope + ":" + level))
	field.Items = append(field.Items, report.MetadataItem{NameSHA256: hash, ValueSHA256: hash})
}

// Agent Skills separates tools by whitespace. A pattern such as Bash(git
// status:*) is one declaration. Keep the pattern opaque and reject ambiguous
// delimiters instead of reporting their fragments as newly granted tools.
func collectSkillTools(value, host string, field *report.MetadataField) {
	const maxTools = 4096

	seen := map[string]bool{}

	for {
		value = strings.TrimLeft(value, " \t\r\n")
		if value == "" {
			field.ItemsComplete = true
			return
		}

		end := strings.IndexAny(value, "(, \t\r\n")
		if end < 0 {
			end = len(value)
		}

		if !textmatch.Token(value[:end], len(value), "_.:*-") {
			return
		}

		if end < len(value) && value[end] == '(' {
			closeAt := strings.IndexByte(value[end:], ')')
			if closeAt <= 1 || strings.TrimSpace(value[end+1:end+closeAt]) == "" || strings.ContainsAny(value[end+1:end+closeAt], "(\\") {
				return
			}

			end += closeAt + 1
		}

		item := value[:end]
		if !seen[item] {
			if len(seen) == maxTools {
				return
			}

			seen[item] = true
			hash := StringValueSHA256(item)
			field.Items = append(field.Items, report.MetadataItem{NameSHA256: hash, ValueSHA256: hash})
		}

		value = value[end:]
		if host == report.HostClaudeCode && strings.HasPrefix(value, ",") {
			value = value[1:]
		} else if value != "" && !strings.ContainsRune(" \t\r\n", rune(value[0])) {
			return
		}
	}
}
