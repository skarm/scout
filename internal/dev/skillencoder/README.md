# Local semantic skill classifier

English · [Русский](README.ru.md)

This is a research tool for Apple Silicon with Metal. It is separate from the
Scout binary and the admission policy. No runtime network access, model hub
client, remote model code, or execution of the input skills is required.
A result of `unflagged` is never permission to run the skill.

## Score a document

Use Python 3.14 and install [requirements.txt](requirements.txt) into an
isolated environment. Obtain `model.safetensors` and `tokenizer.json` from
[sentence-transformers/all-MiniLM-L6-v2, revision 1110a243](https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/tree/1110a243fdf4706b3f48f1d95db1a4f5529b4d41)
(Apache 2.0). Both hashes are checked before loading. Keep the weights
outside the repository. Supply a local trained head from the experiment or
follow the training instructions below.

```sh
python3.14 internal/dev/skillencoder/classify.py \
  --base /path/to/minilm --head /path/to/head.json /path/to/SKILL.md
```

The command returns 0 for unflagged, 1 for review, or 2 for invalid input.
It emits JSON with a score, the strict cutoff, window count and input and
model hashes. The score is uncalibrated. The tool reads the entire file into
memory and is intended for bounded offline evaluation.

## Train from external corpora

Keep files in a private working directory. Inputs are untrusted text.
Use these pinned sources and place the base model in its minilm subdirectory.

* [OpenClaw ClawHub Security Signals](https://huggingface.co/datasets/OpenClaw/clawhub-security-signals/tree/69dcbd323c155312fb000ec89ea0b1efdf6a5757/data)
  (MIT), train.jsonl and validation.jsonl in a separate directory called CLAW.
  Keep only the clean and malicious ClawScan verdicts. Labels are automated
  and can reflect bundled files the encoder cannot see.
* [ZAHRA585 SkillGuard v2](https://huggingface.co/datasets/ZAHRA585/skillguard-v2-dataset/tree/da925f6977ae4201906b441b75f9e5a0194acd76/data)
  (Apache 2.0), train and validation files renamed to train.parquet and
  validation.parquet. Only controls marked skillmd_138k are used. Synthetic
  injections and all other sources are excluded.
* Supply the unlabeled exclusion fingerprints as EXCLUSIONS from the earlier
  [text-only experiment](../trainskill/README.md). Nothing in training reads
  evaluation labels. The approximate shingle filter cannot prove independence
  of provenance or exclude all rewrites.

From the repository root, with DATA, CLAW and EXCLUSIONS set to absolute paths,
run the following commands.

```sh
S="$PWD/internal/dev/skillencoder"
cd "$DATA"
python3.14 "$S/corpus.py" "$CLAW" "$EXCLUSIONS"
python3.14 "$S/embed.py"
python3.14 "$S/train.py"
python3.14 "$S/test_head.py"
MINILM_DIR=minilm python3.14 "$S/test_encoder.py"
```

Sampling is deterministic in normalized content hash order. Keep all positives,
up to 2,500 negatives per source for training and 1,500 per source for validation.
Exclude NUL-bearing input. Only ClawHub contributes positives, so source and
label remain correlated. The frozen six-layer MiniLM encoder covers 254 content
tokens per window with a 32-token overlap. Each vector is a normalized masked
mean of contextual token embeddings. A shared linear head produces a logit
per window. Log-mean-exp aggregates the logits before the document sigmoid.
Training uses Adam for 180 full-batch steps with class-balanced loss and L2.
The strict cutoff is the larger of 0.5 and the maximum validation negative
score. The diagnostic 0.5 screen is never applied to admission decisions.
The head is JSON with 384 coefficients, bias, cutoff and schema version.
Floating-point differences across hardware can affect near-threshold scores.
