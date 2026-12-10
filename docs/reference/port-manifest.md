# Sources and adapted materials

English · [Русский](port-manifest.ru.md)

Scout adapts selected materials for its own analyzers and review workflow.
Scout evaluates the adapted rules with its own bounds, evidence and policy.

## NVIDIA SkillSpector

Adaptations include selected patterns, detector concepts, 27 YARA rules, review
prompts, guidance and the Skill Inspector workflow. Attribution is preserved in
[NOTICE](../../NOTICE) and the [Apache-2.0 license](../../licenses/SkillSpector-Apache-2.0.txt).

See the [source notes](../../knowledge/sources/skillspector.md), [transfer manifest](../../internal/distribution/integrations/sources/transfer-manifest.json) and [comparison inventory](../../testdata/provenance/upstream-inventory.json) for provenance. Pinned entries identify specific upstream revisions.

### SkillSpector v2.13.9 comparison

[`TestSkillSpectorV2139Comparison`](../../tests/regression/replay_test.go)
records seven static comparisons against [v2.13.9](https://github.com/NVIDIA/SkillSpector/releases/tag/v2.13.9)
at commit `9af01233e8f77a83c230829787e243e56d5c24e7`. The reference run used
CPython 3.13.12, lockfile SHA-256 `ca01669235640b076e85c32cfbc0960fcb85af51807ef52f382d9a39267602d3`,
and `scan --no-llm` with sandboxed network access. The earlier comparison inventories remain historical measurements.

- Markdown literal fences and JSON wrapper names are benign controls. A shell
  fence yields a finding after a malformed Markdown link. Both scanners locate
  JSON findings at the command value, and Scout checks the exact source and
  decoded byte spans.
- SkillSpector locates the MCP launcher on the line with the JSON `command` field. Scout locates the
  unpinned package argument with byte evidence. With duplicate keys, SkillSpector
  reports the last command and Scout reports the configuration as ambiguous.
- SkillSpector reports both skipped manifests at its 64-manifest dependency limit.
  Scout reports the same paths when the fixture exceeds its configured capture
  byte limit. Both retain incomplete coverage.

The Scout cases run in normal regression tests. To replay the upstream cases,
point `SCOUT_SKILLSPECTOR_2_13_9` to the absolute path of a trusted v2.13.9 installation
from the pinned source and run the test in a network-restricted environment.

```sh
SCOUT_SKILLSPECTOR_2_13_9=/absolute/path/to/skillspector \
  go test -tags=coreonly ./tests/regression -run '^TestSkillSpectorV2139Comparison$' -count=1
```

## Cisco

Eight YARA rules were adapted from
[Cisco skill-scanner](https://github.com/cisco-ai-defense/skill-scanner/tree/f7824651ffeb9b89f7682ddd97d6fba8fe9c10b1).
The pack is `internal/signatures/rules/cisco_adapted.yar`. Source hashes are in the
[receipt](../../testdata/provenance/cisco-hardening-2026-10-29.json).
Copyright and Apache-2.0 notices remain in [NOTICE](../../NOTICE) and the
[Cisco license](../../licenses/Cisco-Apache-2.0.txt).

The environment skill description comparison adapts the Jaccard matcher and
English stop words from [Cisco's scanner](https://github.com/cisco-ai-defense/skill-scanner/blob/f7824651ffeb9b89f7682ddd97d6fba8fe9c10b1/skill_scanner/core/scanner.py#L1631).
Scout uses Unicode words, a single threshold above 0.5 and source-bound
environment observations.

## Reference material

[Snyk agent-scan](https://github.com/snyk/agent-scan/tree/a69e1c354ad0812c13da15dc64770e1c21786841)
informed tool-collision and capability-combination comparisons. Its client and
backend are not included. Authored review criteria use pinned references recorded
in `knowledge/data/review_sources.json`; see [knowledge topics](curated-knowledge.md).

## Verification and redistribution

Saved comparisons bind specific sources and hashes. Reproduction commands are in
the [developer guide](../development/commands.md). They do not establish detection
parity or independent accuracy. Retain applicable LICENSE/NOTICE files when redistributing
adaptations. See [dependency licenses](third-party.md).
