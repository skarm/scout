package config

import (
	"reflect"

	"github.com/skarm/scout/internal/commands/compat"

	"github.com/skarm/scout/report"
	"github.com/skarm/scout/review"
)

// Selection modes accepted by the files and changes settings.
const (
	SelectionAll        = "all"
	SelectionActivation = "activation"
)

const SizePattern = "^[0-9]+(_[0-9]+)*(B|KB|MB|GB|KiB|MiB|GiB)?$"

type object = map[string]any

// Schema describes the exact fields accepted by the document decoder.
func Schema() object {
	root := fieldSchema(reflect.TypeFor[document]())
	root["$schema"] = "https://json-schema.org/draft/2020-12/schema"

	return root
}

func fieldSchema(t reflect.Type) object {
	switch t.Kind() {
	case reflect.Pointer:
		return fieldSchema(t.Elem())
	case reflect.Struct:
		fields := object{}

		for i := range t.NumField() {
			f := t.Field(i)
			key := f.Tag.Get("json")

			item := fieldSchema(f.Type)
			if choices := Choices(key); len(choices) > 0 && item["type"] == "string" {
				item["enum"] = choices
			}

			fields[key] = item
		}

		out := object{"type": "object", "properties": fields, "additionalProperties": false}
		if rules := fieldRules(t); len(rules) > 0 {
			out["allOf"] = rules.Schema(nil)
		}

		return out
	case reflect.Map:
		return object{"type": "object", "additionalProperties": fieldSchema(t.Elem())}
	case reflect.Int64:
		return SizeSchema()
	case reflect.String:
		return object{"type": "string"}
	case reflect.Bool:
		return object{"type": "boolean"}
	default:
		return object{"type": "integer"}
	}
}

// Choices defines the shared vocabulary for CLI options and configuration.
func Choices(key string) []string {
	switch key {
	case "files", "changes":
		return []string{SelectionAll, SelectionActivation}
	case "coverage":
		return []string{"conservative", "selected"}
	case "fail_on":
		return []string{"info", "low", "medium", "high", "critical"}
	case "provider":
		return []string{review.ProviderChatCompletions, review.ProviderAnthropic, review.ProviderAnthropicProxy, review.ProviderBedrock}
	case "harness":
		return []string{report.HostAuto, report.HostClaudeCode, report.HostCodex, report.HostGeminiCLI, report.HostAgentSkills, report.HostCursor, report.HostCopilotCLI, report.HostOpenCode, report.HostOpenClaw, report.HostGrokCLI, report.HostDeepSeekHarness, report.HostZCode, report.HostQwenCode, report.HostKimiCode}
	case "profile":
		return []string{"standard", "review", "custom"}
	case "format":
		return []string{"auto", "text", "json", "yaml", "sarif", "markdown", "pretty"}
	}

	return nil
}

// SizeSchema describes the byte-count syntax shared by CLI and configuration.
func SizeSchema() object {
	return object{"oneOf": []object{{"type": "integer"}, {"type": "string", "pattern": SizePattern}}}
}

func fieldRules(t reflect.Type) compat.Rules {
	var rs compat.Rules

	switch t {
	case reflect.TypeFor[scanOptions]():
		rs.Require("profile=custom", "?checks")
		rs.Require("?checks", "profile=custom")
	case reflect.TypeFor[reviewPatch]():
		for _, key := range []string{"key_env", "access_key_env", "secret_key_env", "session_token_env"} {
			rs.Require("?"+key, key)
		}

		rs.Credentials("provider", "?aws_region ?access_key_env ?secret_key_env ?session_token_env", "key_env")
	case reflect.TypeFor[remotePin]():
		rs.Require("", "revision sha256")
	case reflect.TypeFor[RepositoryPolicy]():
		rs.Require("", "pack pack_store")
		rs.Exclude("pack", "pack_store")
		rs.All("", "key publisher ?version sha256")
	}

	return rs
}
