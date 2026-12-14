// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES.
// SPDX-License-Identifier: Apache-2.0
// Modified bounded, non-executing Python analysis.

package python

import (
	"path"
	"strings"

	"github.com/skarm/scout/internal/syntax/frontend"
)

const (
	maxNestedSourceDepth = 32
)

//nolint:gochecknoglobals // Read-only Python semantic classification tables are shared by scans.
var pyNamedConstructors = map[string]string{
	"socket.socket":                 "socket.socket",
	"requests.Session":              "requests.Session",
	"httpx.Client":                  "httpx.Client",
	"httpx.AsyncClient":             "httpx.AsyncClient",
	"urllib.request.build_opener":   "urllib.request.OpenerDirector",
	"urllib.request.OpenerDirector": "urllib.request.OpenerDirector",
}

// dictionaryCall exposes only the recognized reflection grammar; all callers
// resolve the same object and first key without reimplementing its shape.
func dictionaryCall(n *frontend.Node) (*frontend.Node, *frontend.Node) {
	fn := n.Child(frontend.Func)

	args := n.List(frontend.Args)
	if fn == nil || fn.Kind() != frontend.Attribute || !pyDictionaryRead(fn.String(frontend.Attr)) || len(args) == 0 {
		return nil, nil
	}

	return fn.Child(frontend.FieldValue), args[0]
}

// nestedSource projects source shape using identities captured when those
// exact call nodes were evaluated. It never resolves names or repeats effects.
func (w *pyWalker) nestedSource(n *frontend.Node, depth int) bool {
	if n == nil || depth > maxNestedSourceDepth || !w.charge(depth) {
		return false
	}

	if n.Kind() == frontend.Call && w.chainCalls[n] {
		return true
	}

	for _, child := range n.Children() {
		if w.nestedSource(child, depth+1) {
			return true
		}
	}

	return false
}

func canonicalSymbolName(n string) string {
	n = strings.TrimPrefix(n, "builtins.")
	for _, prefix := range []string{"requests.Session.", "httpx.Client.", "httpx.AsyncClient."} {
		if after, ok := strings.CutPrefix(n, prefix); ok {
			n = strings.Split(prefix, ".")[0] + "." + after
		}
	}

	if n == "urllib.request.OpenerDirector.open" {
		return "urllib.request.urlopen"
	}

	return n
}

func pyNestedSourceName(name string) bool {
	if name == "compile" || name == "__import__" {
		return true
	}

	for _, prefix := range []string{"subprocess.", "os.", "base64.", "codecs.", "marshal.", "urllib.", "requests.", "httpx."} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}

	return false
}

// Keep the destination on the resolved object and bound method, including
// aliases. Dispatch still uses the normal Path read and write flow models.
const policyPathSymbol = "pathlib.Path@policy"

func (call pyCall) policyPathMethod() bool {
	return strings.HasPrefix(call.callable.symbol(), policyPathSymbol+".")
}

func policyPath(value pyValue) bool {
	if value.symbol() == policyPathSymbol {
		return true
	}

	name, known := value.literal()
	if !known {
		return false
	}

	switch strings.ToLower(path.Base(strings.ReplaceAll(name, `\`, "/"))) {
	case "agents.md", "claude.md", "skill.md", "soul.md", "memory.md", "copilot-instructions.md",
		".bashrc", ".bash_profile", ".zshrc", ".zprofile", ".profile", ".zshenv":
		return true
	}

	return false
}
