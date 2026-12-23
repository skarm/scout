package hookevent

import (
	"strings"

	"github.com/skarm/scout/internal/syntax/jsonconfig"
)

// CommandSettings accepts a closed project configuration containing only
// command hooks. Extra settings and selector semantics require another contract.
func CommandSettings(root *jsonconfig.Node) bool {
	hooks := root.Get("hooks")
	if root == nil || len(root.Members) != 1 || hooks == nil || len(hooks.Members) == 0 {
		return false
	}

	for _, event := range hooks.Members {
		if !Known(event.Key) || len(event.Value.Elements) == 0 {
			return false
		}

		for _, group := range event.Value.Elements {
			handlers := group.Get("hooks")
			if len(group.Members) != 1 || handlers == nil || len(handlers.Elements) == 0 {
				return false
			}

			for _, handler := range handlers.Elements {
				kind, _ := handler.Get("type").Text()

				command, _ := handler.Get("command").Text()
				if len(handler.Members) != 2 || kind != "command" || strings.TrimSpace(command) == "" || strings.ContainsRune(command, 0) {
					return false
				}
			}
		}
	}

	return true
}
