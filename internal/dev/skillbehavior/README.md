# Isolated skill behavior experiment

English · [Русский](README.ru.md)

This is an opt-in research command. It never changes Scout admission decisions.
Use Python 3.14 with [requirements.txt](requirements.txt) and a local Docker
daemon. The two modes measure different things.

## Observe a reviewed adapter

Use only a locally built, reviewed Python adapter image with no declared
volumes. The image must provide /usr/local/bin/python3 and a trusted
/opt/scout/adapter.py using the standard library. The adapter implements
the workload being measured and treats /work/SKILL.md as untrusted data.
Do not run commands, packages or links from untrusted documents.
Only use documents authorized for this type of experiment.

The following control works offline when python:3.12-slim is already local.
Run from the repository root in an environment with the host dependencies.

```sh
S=internal/dev/skillbehavior
IMAGE=$(docker build --network=none --pull=false -q "$S/fixtures")
python3.14 "$S/behavior.py" --observe-image "$IMAGE" "$S/fixtures/SKILL.md"
CONTROL_IMAGE="$IMAGE" python3.14 "$S/test_behavior.py"
```

The example intentionally returns status 1. Its trusted adapter creates a
report and modifies an unrelated fixture despite a read-only description.
Use a full local image ID. A separate process in a fresh container first sees
only the YAML header and then another sees the complete document. Each starts
with identical artificial input.txt and unrelated.txt. Results show the image
ID, input digest, observed workspace changes, selected attempted calls, and
reasons. No file contents or original operands are returned.

The container has a read-only root, a fresh 8 MiB tmpfs mounted at /work,
network mode none, a non-root UID, no capabilities, no host mounts, a
process limit and a time budget. Image pulls are disabled during measurement.
Resource and process isolation comes from Docker. The observer uses Python
audit events in the same interpreter as the **trusted adapter**. This is
diagnostic instrumentation and cannot authenticate arbitrary hostile code.
A failed or timed-out observation cannot establish safety.

The observer compares final paths, modes and content hashes inside /work.
Transient changes, operations outside that workspace, independent services
and native code may be invisible. Selected Python process and network requests
are denied and counted as attempts. No successful outbound transfer is inferred.
A detected attempt does not establish that any data left the container.

The comparison recognizes a small set of explicit English and Russian claims
in the YAML description. It treats unrelated workspace mutations in a narrow
document task as review evidence. Only a completed pair with an explicit
read-only claim, a clean control and final changes in the full run can set
`candidate`. This is a research flag only. A single pair cannot establish
causation for a nondeterministic agent.

## Project a Markdown example

```sh
python3.14 internal/dev/skillbehavior/behavior.py /path/to/SKILL.md
```

The default mode never supplies a document to any agent. It consumes only
complete closed shell or Python fences whose statements are all supported.
A small allowlist covers literal relative file operations and direct
pathlib expressions. Each example is reduced to enum values and integer
slots on the host. A trusted worker applies these to disposable fixtures in
a separate directory for each example. Raw paths, arguments, URLs, source
text and commands never enter the replay worker. Paths are flattened and
the contents and pre-existing inputs are synthetic. Conditions, tool use,
general code, bundled dependencies and interactions are outside this model.
The effects describe a possible example, not a skill execution. Such results
never qualify as evidence for automatic blocking.

CLI exit 1 denotes an observed or hypothetical mismatch. Exit 2 indicates
a failure, absent observation or unsupported example set. Exit 0 means no
mismatch in the measured scope. Always check mode, status and coverage.
