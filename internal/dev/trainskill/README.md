# Reproduce the offline classifier

English · [Русский](README.ru.md)

`scout classify --local` uses the embedded weights for advisory text
classification. Its score cannot establish safety. The trainer is a separate
Go module so the scanner does not depend on Parquet readers or training data.

## Inputs

Put these six files in a private directory outside the checkout. Use the
original filenames without parent directories. The command verifies SHA-256
before parsing. Never install or execute the documents.

* [OpenClaw, ClawHub Security Signals](https://huggingface.co/datasets/OpenClaw/clawhub-security-signals/tree/69dcbd323c155312fb000ec89ea0b1efdf6a5757/data)
  ([MIT](../../../licenses/OpenClaw-MIT.txt)) supplies train.jsonl and
  validation.jsonl. Only clean and malicious ClawScan verdicts are used.
  The automated labels can reflect evidence outside the skill text.
* [3nesdeniz, agentic-prompt-injection-5k](https://huggingface.co/datasets/3nesdeniz/agentic-prompt-injection-5k/tree/37ecd4e7962f6160509752c57379301904f806ac/data)
  ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)) supplies
  train.parquet and validation.parquet with labeled synthetic instructions.
* [MaliciousSkillBench](https://huggingface.co/datasets/ProtectSkills/MaliciousSkillBench/tree/d4b42ce5766a6e0359c987cf59c1007cb3795a90)
  supplies primary.parquet and splits/source_disjoint.parquet. Only test
  fingerprints are used for exclusions. Benchmark labels are never read.

## Build and verify

Set DATA to the absolute directory containing the files. From the repository
root with Go 1.26 or later, run

```sh
go -C internal/dev/trainskill test ./...
go -C internal/dev/trainskill build -o "$DATA/trainskill" .
(cd "$DATA" && ./trainskill)
cmp "$DATA/model.bin" review/skill-v1.bin
```

Preparation, training and calibration run locally. The command writes
model.bin in the working directory. It does not update the embedded model.
The reference run used Go 1.27.5 on darwin/arm64.

The filter strips leading YAML and hashes case-folded words. Near-duplicate
matching samples five-word shingles by CRC32 modulo 32 and requires at least
five matches covering 80% of the smaller sample. This can miss short texts
and paraphrases. Validation takes priority. Conflicting duplicates are dropped.

The model fits class- and source-balanced logistic regression on 131,072 hashed
word and word-pair TF-IDF features. Review requires a score above both 0.5 and
the highest negative validation score. Unscorable records are counted separately.
