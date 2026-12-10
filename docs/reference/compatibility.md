# Scout 1.x compatibility

English · [Русский](compatibility.ru.md)

The compatibility policy starts at `v1.0.0`. Release candidates may still
change the contract before that release.

- Scout 1.x keeps the documented CLI commands, options and their meanings.
  Scan, comparison and discovery keep exit code 0 for completion with allow
  (or a complete inventory), 1 for completion requiring review or a block,
  and 2 for incomplete work, invalid input or an output failure.
  [CLI reference](cli.md)
- Versioned JSON and YAML output keep the documented field types and meanings.
  Readers should accept additional fields and new rule, diagnostic and reason
  IDs. Text, pretty and Markdown reports are for human use.
  [Reports](../user/usage.md)
- Scout 1.x reads documented v1 configuration, baseline and environment
  checkpoint formats. A baseline approval remains bound to its engine,
  rulepack and profile identity. An identity change requires a fresh review
  of the approval. Keep the original checkpoint when upgrading if you need to
  return to an older Scout version. [Snapshots](../user/environment-snapshots.md)
- Documented public Go packages preserve supported calls and behavior.
  New fields can be added to public structs, so use keyed struct literals.
  [Go API](../development/go-api.md)
- The MCP `scan_skill` and `compare_skills` tools preserve documented
  arguments and structured results. Pi and OpenCode adapters depend on their
  clients' plugin APIs and need separate compatibility testing.
  [MCP and integrations](../user/integrations.md)

Detection rules, available inspection capabilities and policy decisions can
change as client formats and detection logic evolve. Release notes describe
changes that require operator action.
