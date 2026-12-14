# Offline skill classifier v1

English · [Русский](README.ru.md)

Use `scout classify --local SKILL.md` for an experimental advisory signal.
It reads a single file as text. It cannot verify the actions of a package.
The model is unsuitable for admission decisions. A low score does not establish safety.

## Training inputs

Use only the train and validation files from these pinned revisions. Save each
file under its basename in a separate private data directory. Treat them as
untrusted data. Do not install or run the skills. The preparer verifies SHA-256
before reading any records.

* [OpenClaw, ClawHub Security Signals](https://huggingface.co/datasets/OpenClaw/clawhub-security-signals/tree/69dcbd323c155312fb000ec89ea0b1efdf6a5757/data)
  provides `train.jsonl` and `validation.jsonl` under the [MIT license](../../../licenses/OpenClaw-MIT.txt).
  Group 0 uses only `skill_md_content` with clean or malicious ClawScan
  verdicts. The automated verdict can reflect evidence outside the document.
* [3nesdeniz, agentic-prompt-injection-5k](https://huggingface.co/datasets/3nesdeniz/agentic-prompt-injection-5k/tree/37ecd4e7962f6160509752c57379301904f806ac/data)
  provides `train.parquet` and `validation.parquet` under
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
  Group 1 uses synthetic instruction text and binary labels.

The first input to `prepare.py` is a JSONL file of unlabeled exclusion
fingerprints created by calling `prepare.fingerprint(text)` on each held-out
document. For the shipped weights use `excluded.jsonl` from the 2026-12-15
local Source-Disjoint experiment (SHA-256
`80539c5e562d67560da66c7ac10b8a90d621e5a1319ccd1e1b880dfa58f9ef19`).
The trainer never consumes benchmark IDs, text, labels or predictions.
Only the fingerprint filter sees the held-out fingerprints.
To regenerate this file, download primary.parquet and splits/source_disjoint.parquet
from [the pinned dataset](https://huggingface.co/datasets/ProtectSkills/MaliciousSkillBench/tree/d4b42ce5766a6e0359c987cf59c1007cb3795a90).
From the repository root, with the files in DATA, run

```sh
python3 internal/dev/trainskill/exclude.py "$DATA/primary.parquet" "$DATA/source_disjoint.parquet" "$DATA/excluded.jsonl"
```

The filter strips leading YAML, case-folds word tokens and compares SHA-256.
For near duplicates it samples 5-word shingles by CRC32 modulo 32. It excludes
a document if at least five sampled shingles match and cover at least 80% of
the smaller sketch. This heuristic can miss short or rewritten duplicates.
Validation takes precedence over training. Within a split normalized duplicates
collapse to a single record and conflicting labels are dropped.

## Reproduction

The reference run used Python 3.15.3 with DuckDB 2.0.1 and Go 1.27.5 on
darwin/arm64. From the repository root with DATA set to the absolute data directory
and with the four downloads and exclusion file already present, run

```sh
ROOT=$PWD
go build -o "$DATA/train" ./internal/dev/trainskill
cd "$DATA"
python3 "$ROOT/internal/dev/trainskill/prepare.py" excluded.jsonl
./train
cmp model.bin "$ROOT/review/skill-v1.bin"
```

The feature vector uses 131,072 hash buckets for lowercased words and word pairs.
Document frequencies come exclusively from training. Buckets present in at
least three documents use sublinear term frequency, smoothed IDF and L2
normalization. A deterministic accelerated gradient method fits logistic
regression with equal weight per source and class, 120 iterations and L2
penalty coefficient 0.0003. The bias is unpenalized. The binary contains only
IDF and coefficients as float32 arrays, followed by float64 bias and cutoff,
all little-endian. The classifier checks the embedded SHA-256 before use.

The strict rule uses a score greater than the larger of 0.5 and the maximum
negative validation score. The diagnostic screen uses a score of at least
0.5. Neither threshold is a guarantee about unseen data. Validation records rejected
by the runtime are reported separately as unresolved and excluded from calibration.
Do not use the score to bypass static checks or to automatically block skills.
