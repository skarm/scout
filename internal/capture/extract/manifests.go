package extract

import (
	"strings"

	"github.com/skarm/scout/internal/syntax/jsonconfig"
)

// Manifest extraction covers the captured declarations. It does not follow
// extends, install dependencies, or execute scripts. Reject nested formats
// outside the supported schema even after successful JSON tokenization.
func manifestStrings(n *jsonconfig.Node) bool {
	if n == nil || n.Kind != jsonconfig.KindObject {
		return false
	}

	for _, m := range n.Members {
		if m.Key == "" || m.Value.Kind != jsonconfig.KindString {
			return false
		}
	}

	return true
}

func manifestList(n *jsonconfig.Node) bool {
	if n.Kind != jsonconfig.KindArray {
		return false
	}

	for _, v := range n.Elements {
		if v.Kind != jsonconfig.KindString {
			return false
		}
	}

	return true
}

func packageManifest(n *jsonconfig.Node) bool {
	name, _ := n.Get("name").Text()

	version, _ := n.Get("version").Text()
	if strings.TrimSpace(name) == "" || strings.TrimSpace(version) == "" {
		return false
	}

	for _, m := range n.Members {
		switch m.Key {
		case "name", "version", "description", "license", "author", "homepage", "bugs", "mcpName", "type", "main", "module", "types":
			if m.Value.Kind != jsonconfig.KindString {
				return false
			}
		case "scripts", "dependencies", "devDependencies", "peerDependencies", "optionalDependencies", "engines", "bin", "repository":
			if !manifestStrings(m.Value) {
				return false
			}
		case "files", "keywords", "os", "cpu":
			if !manifestList(m.Value) {
				return false
			}
		case "private":
			if m.Value.Kind != jsonconfig.KindBool {
				return false
			}
		default:
			return false
		}
	}

	return true
}

func typescriptManifest(n *jsonconfig.Node) bool {
	if n.Get("compilerOptions") == nil {
		return false
	}

	for _, m := range n.Members {
		switch m.Key {
		case "extends":
			if m.Value.Kind != jsonconfig.KindString {
				return false
			}
		case "include", "exclude", "files":
			if !manifestList(m.Value) {
				return false
			}
		case "compilerOptions":
			if !manifestStrings(m.Value) {
				return false
			}

			for _, option := range m.Value.Members {
				switch option.Key {
				case "outDir", "rootDir", "moduleResolution", "module", "target", "baseUrl":
				default:
					return false
				}
			}
		default:
			return false
		}
	}

	return true
}
