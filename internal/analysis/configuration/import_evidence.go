package configuration

import (
	"strings"

	"github.com/skarm/scout/report"
)

// Retain the lexical binding even when a member is passed as a value
// rather than called directly. No package implementation is assumed.
func (s *script) observeImport(n *jsNode) {
	sc := s.owner(n)
	if sc == nil {
		return
	}

	name := s.text(n)

	binding := sc.values[name]
	if binding == nil || binding == n || len(sc.changed[name]) != 0 || n.Start >= binding.Start && n.End <= binding.End {
		return
	}

	module, _, ok := strings.Cut(s.imports[binding], "#")
	if !ok || strings.Count(s.imports[binding], "#") != 1 {
		return
	}

	pkg := packageSpecifier(module)
	if pkg == "" {
		return
	}

	if s.importIndex == nil {
		s.importIndex = map[*jsNode]int{}
	}

	i, ok := s.importIndex[binding]
	if !ok {
		i = len(s.r.imports)
		if i >= 512 {
			s.gap(n, "import_limit")
			return
		}

		s.importIndex[binding] = i
		s.r.imports = append(s.r.imports, report.ImportEvidence{Binding: s.ref(binding), ModuleSHA256: identifierHash(pkg), SpecifierSHA256: identifierHash(module)})
	}

	e := &s.r.imports[i]
	if len(e.Uses) >= 128 {
		e.Omitted++
		return
	}

	e.Uses = append(e.Uses, s.ref(n))
}

func packageSpecifier(module string) string {
	if module == "" || strings.ContainsAny(module, ":\\#?") || strings.ContainsAny(module[:1], "./") {
		return ""
	}

	if nodeCoreSpecifier(module) {
		return ""
	}

	name, rest, _ := strings.Cut(module, "/")
	if strings.HasPrefix(name, "@") {
		sub, _, _ := strings.Cut(rest, "/")
		if sub == "" || len(name) == 1 {
			return ""
		}

		name += "/" + sub
	}

	return name
}

func nodeCoreSpecifier(module string) bool {
	switch module {
	case "assert", "assert/strict", "async_hooks", "buffer", "child_process", "cluster", "console", "constants", "crypto", "dgram", "diagnostics_channel", "dns", "dns/promises", "domain", "events", "fs", "fs/promises", "http", "http2", "https", "inspector", "inspector/promises", "module", "net", "os", "path", "path/posix", "path/win32", "perf_hooks", "process", "punycode", "querystring", "readline", "readline/promises", "repl", "stream", "stream/consumers", "stream/promises", "stream/web", "string_decoder", "sys", "timers", "timers/promises", "tls", "trace_events", "tty", "url", "util", "util/types", "v8", "vm", "wasi", "worker_threads", "zlib":
		return true
	}

	return false
}
