package agentconfig

import (
	"strings"

	"github.com/skarm/scout/internal/textmatch"
)

const (
	ExtensionPath         = "${extensionPath}"
	ExtensionContextField = "contextFileName"
	StreamableHTTPURL     = "httpUrl"
)

func ValidNamedExtension(name, version string) bool {
	const maxExtensionNameBytes = 128

	return textmatch.Slug(name, maxExtensionNameBytes) && strings.TrimSpace(version) != ""
}

// HookSetting distinguishes legacy settings from hook events.
func HookSetting(name string) bool {
	return name == "enabled" || name == "disabled" || name == "notifications"
}
