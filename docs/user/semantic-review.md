# Semantic review

English · [Русский](semantic-review.ru.md)

Semantic review sends selected source excerpts to a configured LLM provider.
It adds hypotheses and assessments while preserving static findings.

## Enable review

For file-based setup, copy and customize
[review.template.json](../../examples/configs/review.template.json) using the
[preset instructions](../../examples/configs/README.md#llm-review-template).

```bash
scout scan --profile review --review --allow-source-upload \
  --llm-provider chat-completions \
  --llm-endpoint https://trusted.example/v1/chat/completions \
  --llm-model YOUR_MODEL --llm-api-key-env REVIEW_API_KEY \
  --timeout 3m --format json ./my-plugin
```

Supply a trusted endpoint, model and credential variable. The example endpoint is
a placeholder. Upload requires explicit consent; source may contain secrets and
complete redaction is unavailable. HTTP requires numeric loopback and
`--llm-allow-loopback`. A local service may forward requests elsewhere.

Supported transports are Chat Completions, Anthropic Messages, `anthropic-proxy`
for Vertex-shaped requests and selected Bedrock Messages requests. Bedrock requires
explicit region and AWS credential variables. Credentials are not discovered from
the host or inspected package. Redirects, retries and provider fallback are disabled.

## Review modes

- `discovery`: independent search in source excerpts.
- `intent`: compare declared purpose with observed capabilities.
- `tool_consistency`: compare tool declarations with code in the same namespace.
- `assessment`: assess each retained static finding.
- `proposal_assessment`: recheck hypotheses against original evidence.
- `quality`: optional quality/policy criteria, enabled by `--quality-review`.

For standalone skills, `intent` compares `SKILL.md` with captured script and
configuration excerpts in the same request. In the Markdown body, use inline
links with bare relative destinations like `[helper](scripts/run.py)` or put a
single path like `config.json` in backticks. Scout resolves those paths within
the skill directory and its captured namespace. Nested skills and plugins have
their own context. Command text, remote URLs, encoded paths and image descriptions
are outside this reference grammar.

The manifest gets first use of the request budget. Related files share the
remaining context, in order of first reference. Missing files and omitted
context appear as semantic coverage gaps. If the combined request exceeds the
serialized input budget, Scout tries the manifest alone and records the gap.

Both review passes share the request and input budgets. Defaults are up to
64 requests per target, 2 MiB of serialized user-request bytes across the run,
and 30 seconds per request. Requests also share the run's service budget:
64 requests by default, divided among targets and enabled services.
System instructions, schemas and provider envelopes are outside the input-byte budget.

Use the relevant `--llm-*` flags to adjust review limits. Set
`limits.max_service_requests` in the configuration file to adjust the shared
service budget; it has no CLI flag. `--timeout` bounds the entire scan.
Omitted or invalid tasks remain gaps.

## Results

Responses must cite scanner-issued excerpts from the current request. Local validation
rejects unknown reasons, foreign citations and malformed responses. Reports retain
validated classifications, hashes and source coordinates, without publishing arbitrary
model prose or excerpts. Model agreement does not authorize installation.

See [review instructions](../reference/validation-pack.md) for protocol details and
[knowledge verification](../reference/knowledge-runtime.md) for integration tests.

## Independent classification

`scout classify --local SKILL.md` processes the entire file offline.
The [embedded model](../../internal/dev/trainskill/README.md) uses words and
adjacent word pairs. The relative risk `score` is uncalibrated. A score
strictly above `cutoff` yields `review`, otherwise `unflagged`. Missing
features cause an error. This signal cannot establish intent, authorize
execution or change policy.

In service mode, `classify` reviews one UTF-8 skill document using an explicit Chat Completions
endpoint supporting structured JSON. It runs separately from the review
profile. Neither labels nor static findings are inputs. For a trusted local
model, run

```bash
scout classify --allow-source-upload --llm-allow-loopback \
  --llm-endpoint http://127.0.0.1:8080/v1/chat/completions \
  --llm-model local SKILL.md
```

The service receives source text which may include secrets. Select a key
with `--llm-api-key-env`. Each call has a one minute timeout by default
(`--llm-timeout`, maximum two minutes). Both passes share the
`--llm-max-requests` budget, which defaults to 64.

The first pass identifies a harmful action from the stated goal and instructions.
For a cited positive, the same model independently reads the original window
without seeing the initial answer. It checks purpose, action, resource,
recipient, condition and authority. Support requires matching action references,
a separate purpose fragment and an affected resource. A disclosure requires a
recipient. A recognized single-line description in leading front matter
binds the task when the header fits the first window and the entire field fits
one fragment. Scout validates references and records
original byte ranges and SHA-256 hashes. Free-form model text is discarded.

Each window covers up to 12 KiB of new data and 256 nonblank fragments,
including up to four initial fragments as context. Later windows keep a
description of up to two fragments from the first window and both header
delimiters. Longer fields use the usual first four fragments as context.
Lines split at UTF-8
boundaries within 512 bytes. Whitespace-only lines are skipped. Distant
relationships can be missed. `covered_bytes` tracks first-pass ranges including
whitespace. `complete` also accounts for verification gaps, such as invalid
citations, malformed responses and exhausted budgets.

Statuses in descending priority

- `supported` means both passes identify the same action with validated references.
- `suspected` retains a primary signal without sufficient corroboration.
- `uncertain` indicates ambiguity or missing work.
- `disputed` indicates a benign assessment on the second pass.
- `unflagged` indicates no suspicion on the first pass.

Check `complete` and the individual windows as well. Two responses from one
model cannot prove harm or execution. Only the provided file is reviewed.
This advisory command cannot grant admission, change findings or block a skill.
