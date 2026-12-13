package cli

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/skarm/scout"
	"github.com/skarm/scout/internal/capture/envsnapshot"
	"github.com/skarm/scout/internal/discovery"
	"github.com/skarm/scout/internal/distribution/registry"
	"github.com/skarm/scout/internal/envcompare"
	"github.com/skarm/scout/mcp"
	"github.com/skarm/scout/report"
)

const operatorHelp = `
snapshot create / snapshot compare / snapshot inspect:
  --snapshot, -s FILE        Required saved environment; create never replaces a file.
  --root ID=PATH             Repeat for all selected local roots; stable lowercase IDs.
  --empty                    Compare with removal of all saved roots; no --root inputs.
  --candidate FILE           Compare two saved snapshots without reading their original sources.
  --save-candidate FILE      Save checked current bytes and inspection to a new snapshot.
                             Reuse this file as the next --snapshot after review.
  Uses scan configuration, policy, service and budget flags; compare adds --max-changes.
  create saves captured source bytes and the inspection, including incomplete results.
  compare without --root repeats saved discovery or rechecks saved source paths.
  Both environments are rescanned; relationship differences retain evidence and coverage.
  --source-diff             Include bounded source excerpts in comparison; may disclose secrets.
  inspect displays saved discovery arguments, paths and historical status without source bytes.
  --format, -f text|json|yaml  Output format for inspect (default: text).
  Capture failures include location and limit details; JSON and YAML use %s.
  Snapshot comparison formats: text, markdown, json, yaml, sarif. JSON and YAML use %s.
  Snapshots may contain secrets. Store outside inputs; checksum is not approval or a signature.

discover:
  --agent, -a AGENT          Agent to inventory: %s (default: all).
  --home DIR                 Selected user home (default: current user's home).
%s  --project DIR              Selected project; repeatable (default: current directory).
  --no-project               Omit project discovery (default: false).
  --system[=BOOL]            Include known system locations (default: true).
  --max-entries N            Aggregate discovery probes/entries (default: %d).
  --max-depth N              Skill/plugin directory depth (default: %d).
  --max-bytes N              Aggregate config/manifest bytes (default: %d).
  --timeout, -t DURATION     Discovery deadline (default: 10s; maximum: 2m).
  --format, -f text|json|yaml  Inventory format (default: text).
  --output, -o FILE          Inventory destination (default: stdout).
  --scan                     Scan discovered roots; ordinary scan flags follow --.
  --snapshot, -s FILE        Save discovered environment; requires one --agent; scan flags follow --.
  --kind, -k KIND            Select scan roots by kind (repeatable): %s.
  --include-path PATH        Narrow discovered roots; repeatable; cannot expand discovery.
  --exclude-path PATH        Omit overlapping roots; repeatable; use --kind for precision.
  Explicit --home ignores process %s overrides.
  --scan requires complete discovery and 1..%d roots; stdout is a scan report.

doctor (alias: selftest):
  --format, -f text|json|yaml  Output format (default: terminal; alias for text).
  --timeout, -t DURATION     Total self-test deadline (default: 90s; maximum: 2m).

config validate:
  Uses scan configuration, policy, checks, service and budget flags.
  --config, -c FILE          Explicit operator configuration; omitted uses defaults.
  --format, -f json|yaml     Inspection plan format (default: json).

baseline create / baseline approve / baseline renew:
  --from FILE                Required report JSON for create; baseline JSON for approve.
  --output, -o FILE          Destination outside the source; optional with --dry-run.
  --reason TEXT              Required for create/approve; renew preserves it when omitted.
  --expires RFC3339          Future expiry; renew must extend the previous expiry.
  --fingerprint SHA256       Select exact entries for approve/renew; repeatable.
  --dry-run, -d              Print a change preview without writing a baseline.
  --format, -f json|yaml     Dry-run preview format (default: json).
  create writes pending entries; approve selects all entries if no fingerprint is given.
  renew extends already approved entries and never approves pending entries.

policy shadow:
  --report FILE              Required saved scout.report/v1 JSON from scan or compare.
  --current FILE             Required current scout.config/v1 policy.
  --trial FILE               Required trial scout.config/v1 policy.
  --at RFC3339               Evaluate both policies' approvals at this instant (default: now).
  --format, -f text|json|yaml  Output format (default: text).
  Replays saved observations. Reports both decisions and changed finding dispositions.
  Exit 0 means the preview was written; projected admission exit codes are reported separately.

rules list (also: rules):
  --all                      Include adapted, Python, YARA and advisory rules (default: false).
  --format, -f json|yaml     Output format (default: json).

rules pack create:
  --id ID                    Required package identifier.
  --version, -v VERSION      Required release label.
  --yara, -y FILE            Required trusted UTF-8 additional YARA source.
  --output, -o FILE          Artifact destination; omitted writes JSON to stdout.
  Packages source without compiling; scanner initialization compiles selected rules.

rules pack inspect:
  --sha256 DIGEST            Optional independent pin for exact artifact bytes.
  --format, -f json|yaml     Validated identity format (default: json).
  Takes one artifact path and validates schema, ABI and hashes.
  Does not compile, install, fetch or execute rules.

profiles / capabilities:
  --format, -f json|yaml     Output format (default: json).

knowledge:
  --format, -f json|yaml     Catalog format (default: json).
  --mode MODE                Print a trusted runtime prompt instead of catalog JSON.
                             discovery, intent, tool_consistency, assessment,
                             proposal_assessment or quality (default: unset).

integrations list (also: integrations):
  --format, -f json|yaml     Bundle manifest format (default: json).

integrations export:
  --bundle NAME              Required: agent-skill, claude-code, codex, pi,
                             opencode or review-materials.
  --output, -o FILE          Required new ZIP destination; never replaces a file.
  --format, -f json|yaml     Manifest format on stdout (default: json).

registry fetch:
  --endpoint URL             Registry endpoint (default:
                             %s).
  --name NAME                Exact server name (default: all names).
  --latest                   Select registry-asserted latest records (default: false).
  --allow-download           Authorize registry requests (default: false).
  --allow-loopback           Permit a numeric loopback endpoint (default: false).
  --max-pages N              Maximum pages (default: %d).
  --max-bytes N              Aggregate response bytes (default: %d).
  --output, -o FILE          Snapshot JSON destination (default: stdout).

registry compare:
  Takes two positional snapshot paths: <previous> <current>.
  --format, -f json|yaml     Comparison format (default: json).
  --output, -o FILE          Comparison destination (default: stdout).

attestation verify:
  --public-key FILE          Required trusted PKIX public key PEM outside inputs.
  --envelope FILE            Required DSSE envelope or OMS bundle.
  --artifact FILE            Required artifact whose exact bytes are verified.
  --subject NAME             Required exact signed subject name.
  --format, -f json|yaml     Verification result format (default: json).

Syntax and defaults:
  Put flags before positional inputs; -- ends flag parsing.
  Boolean flags without a value enable the option; use --flag=false to disable it.
  Byte limits are integer bytes; durations use units such as 500ms, 30s or 2m.
  Explicit flags override --config; shown defaults apply without configuration.
  Configuration, baseline, extra rules and caches must be outside inspected inputs.
  Repeat --report, --external-origin, --target or --origin for multiple values.
  scan accepts 1..%d targets or reads one named input with --stdin NAME.
  Profile aliases: basic = builtins-only custom, extended = standard, semantic = review.
  Format alias: terminal = text. --checks replaces the optional check selection.
  A subset or none requires --profile custom; built-in checks always remain enabled.

Full manual: docs/reference/cli.md (English), docs/reference/cli.ru.md (Russian).
`

func fullHelp(stdout io.Writer) int {
	var text strings.Builder
	text.WriteString(usage)
	text.WriteString("\nScan flags (batch is an alias; defaults apply without --config):\n")

	_, scan := requestFlagSet("scan", io.Discard, nil)

	for _, group := range []string{"Input and configuration", "Reports", "Policy", "Checks", "Concurrency and budgets", "Downloads", "External references", "Vulnerabilities", "LLM review"} {
		_, _ = fmt.Fprintf(&text, "\n%s:\n", group)

		scan.VisitAll(func(f *flag.Flag) {
			if scanFlagGroup(f.Name) == group {
				appendFlagHelp(&text, f)
			}
		})
	}

	text.WriteString("\ncompare:\n  Uses scan configuration, reports, policy, checks, budgets, OSV and LLM review flags.\n")

	_, comparison := requestFlagSet("compare", io.Discard, nil)
	for _, name := range []string{flagMaxChanges, flagPRHead, flagPRProvider, flagPRPath, flagApprovedSHA256} {
		appendFlagHelp(&text, comparison.Lookup(name))
	}

	_, _ = fmt.Fprintf(&text, "  Both inputs must be local; --%s accepts 1..%d.\n", flagMaxChanges, report.MaxUpdateChanges)
	text.WriteString("\nmcp:\n  Uses scan configuration, policy, checks, service and budget flags.\n  Inputs use --target or tool uploads; reports are returned through MCP.\n  mcp snapshot --source-id ID [--output FILE] capture.json imports local MCP results.\n  Compare explicitly selected reference and candidate snapshots with scout compare.\n")

	invocation := mcpInvocation{options: mcp.DefaultOptions(), transport: mcpTransportStdio, listen: defaultMCPListenAddress}
	transport := flag.NewFlagSet("mcp", flag.ContinueOnError)
	invocation.bind(transport)
	transport.VisitAll(func(f *flag.Flag) { appendFlagHelp(&text, f) })

	discoveryDefaults := discovery.DefaultOptions("")
	registryDefaults := registry.DefaultOptions()
	homeOverrides := discoveryDefaults.HomeOverrides()
	homeEnvs := make([]string, 0, len(homeOverrides))

	var homeFlags strings.Builder
	for _, override := range homeOverrides {
		_, _ = fmt.Fprintf(&homeFlags, "  %-26s Explicit %s configuration directory.\n", "--"+override.Flag+" DIR", override.Label)
		if override.Env != "" {
			homeEnvs = append(homeEnvs, override.Env)
		}
	}

	_, _ = fmt.Fprintf(&text, operatorHelp,
		snapshotFailureSchema, envcompare.ComparisonSchema,
		strings.Join(discovery.AgentSelectors(), ", "), homeFlags.String(),
		discoveryDefaults.MaxEntries, discoveryDefaults.MaxDepth, discoveryDefaults.MaxBytes,
		strings.Join(discovery.KindSelectors(), ", "), strings.Join(homeEnvs, "/"), envsnapshot.MaxRoots,
		registryDefaults.Endpoint, registryDefaults.MaxPages, registryDefaults.MaxBytes,
		scout.MaxScanTargets,
	)

	return writeText(stdout, text.String())
}

func scanFlagGroup(name string) string {
	switch name {
	case flagFormat, flagOutput, flagReport:
		return "Reports"
	case flagBaseline, flagAllowBaselineGlobs, flagFailOn, flagScope:
		return "Policy"
	case flagChecks, flagYARA, flagRulepack, flagRulepackSHA256:
		return "Checks"
	case flagAllowDownload, flagRevision:
		return "Downloads"
	case flagFollowExternal:
		return "External references"
	case flagOSV, flagAllowOSVNetwork:
		return "Vulnerabilities"
	case flagReview, flagQualityReview, flagAllowSourceUpload:
		return "LLM review"
	case flagWorkers, flagTargetWorkers, flagTimeout, flagParserTimeout:
		return "Concurrency and budgets"
	}

	for prefix, group := range map[string]string{
		"download-": "Downloads", "external-": "External references",
		"osv-": "Vulnerabilities", "llm-": "LLM review",
		"max-": "Concurrency and budgets", "extract-": "Concurrency and budgets",
	} {
		if strings.HasPrefix(name, prefix) {
			return group
		}
	}

	return "Input and configuration"
}

func appendFlagHelp(text *strings.Builder, f *flag.Flag) {
	value, description := flag.UnquoteUsage(f)
	argument := "--" + f.Name

	if short := shortFlagName(f.Name); short != "" {
		argument += ", " + short
	}

	if boolean, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && boolean.IsBoolFlag() {
		argument += "[=BOOL]"
	} else if value != "" {
		argument += " " + strings.ToUpper(value)
	}

	defaultValue := f.DefValue
	if f.Name == flagScope && defaultValue == "" {
		defaultValue = "conservative"
	}

	if defaultValue == "" {
		defaultValue = "unset"
	}

	_, _ = fmt.Fprintf(text, "  %s\n      %s (default: %s)\n", argument, description, defaultValue)
}
