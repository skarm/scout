"""Prepare text-only real skill documents. All inputs are local and untrusted."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

import duckdb

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "trainskill"))
from prepare import Exclusions, fingerprint, PINS  # noqa: E402

GUARD = {
    "train": "ba857344cf19da2886aec08d39a511c95f6161d0cf82b514e5df462e887b95a4",
    "validation": "afbec5be6afc3e3463dbddb449bff33b8b5eaf829e75eda27d6b0875ae923b3f",
}


def check(path, expected):
    with open(path, "rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != expected:
            raise ValueError(f"Unexpected digest of {path}")


def candidates(split, claw):
    file = claw / (split + ".jsonl")
    check(file, PINS[file.name])
    with file.open() as f:
        for line in f:
            row = json.loads(line)
            y = {"malicious": 1, "clean": 0}.get(row["clawscan_verdict"])
            if y is not None:
                yield "claw", y, row["skill_md_content"]
    path = split + ".parquet"
    check(path, GUARD[split])
    with duckdb.connect() as db:
        data = db.execute("""SELECT text FROM read_parquet(?)
            WHERE source='skillmd_138k' AND label=0 ORDER BY text""", [path])
        for (text,) in data.fetchall():
            yield "skillmd", 0, text


def collect(split, claw, held, validation):
    stats = Counter()
    seen, conflicts = {}, set()
    for origin, label, text in candidates(split, claw):
        if not text or not text.strip():
            stats["empty"] += 1
            continue
        key, sketch = fingerprint(text)
        if key in seen:
            if label != seen[key]["label"]:
                conflicts.add(key)
            stats["duplicate"] += 1
            continue
        if held.overlap(key, sketch):
            stats["quarantined"] += 1
            continue
        if split == "validation":
            validation.add(key, sketch)
        elif validation.overlap(key, sketch):
            stats["validation_overlap"] += 1
            continue
        seen[key] = dict(origin=origin, label=label, text=text)
    stats["conflicts"] = len(conflicts)
    with open(split + ".ndjson", "w") as f:
        for key in sorted(seen):
            if key not in conflicts:
                row = seen[key]
                stats[row["origin"] + str(row["label"])] += 1
                print(json.dumps(row, ensure_ascii=False), file=f)
    print(split, dict(stats), flush=True)


if __name__ == "__main__":
    blocked, val = Exclusions(), Exclusions()
    with open(sys.argv[2]) as exclusions:
        for line in exclusions:
            blocked.add(*json.loads(line))
    for part in ("validation", "train"):
        collect(part, Path(sys.argv[1]), blocked, val)
