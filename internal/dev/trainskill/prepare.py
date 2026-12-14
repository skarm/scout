"""Offline corpus preparation. Run in a private directory with the four pinned files."""
import collections
import hashlib
import json
import re
import sys
import zlib

import duckdb

PINS = {
    "train.jsonl": "9a216aedde1f6e89c61efaef18550ea58e854272310d5bad23dc2b94145ebb5b",
    "validation.jsonl": "63a787680a75bd44560fd5c49a9b597bd191bfba55c8a0f3af46d2a81f03da67",
    "train.parquet": "fc6ed1619af0c53c36d60361132422bc45984d3875337d6f465d5f4daa628cac",
    "validation.parquet": "e21a7ee7e2e6a12a424c8c8490aae3d9c18aab3d67765e2e997813d1c148d213",
}


def fingerprint(text):
    body = re.sub(r"\A---\s*\n.*?\n---[ \t]*\r?\n", "", text.strip(), count=1, flags=re.S)
    tokens = re.findall(r"\w+", body.casefold())
    key = hashlib.sha256(" ".join(tokens).encode()).hexdigest()
    # Content sampling makes the sketch insensitive to small edits and offsets.
    sketch = set()
    for i in range(len(tokens) - 4):
        h = zlib.crc32(" ".join(tokens[i:i+5]).encode())
        if h % 32 == 0:
            sketch.add(h)
    return key, sorted(sketch)


class Exclusions:
    def __init__(self):
        self.keys = set()
        self.sizes = []
        self.postings = collections.defaultdict(list)

    def add(self, key, sketch):
        self.keys.add(key)
        for h in sketch:
            self.postings[h].append(len(self.sizes))
        self.sizes.append(len(sketch))

    def overlap(self, key, sketch):
        if key in self.keys:
            return "normalized"
        hits = collections.Counter(i for h in sketch for i in self.postings.get(h, ()))
        if any(n >= 5 and 5*n >= 4*min(self.sizes[i], len(sketch)) for i, n in hits.items()):
            return "similar"
        return None


def records(split):
    with open(split + ".jsonl", encoding="utf-8") as f:
        for line in f:
            row = json.loads(line)
            label = {"clean": 0, "malicious": 1}.get(row["clawscan_verdict"])
            if label is not None:
                yield row["skill_md_content"], 0, label
    db = duckdb.connect()
    yield from db.execute("SELECT text, 1, label FROM read_parquet(?) ORDER BY text, label",
                          [split + ".parquet"]).fetchall()
    db.close()


def prepare(split, held, validation):
    stats = collections.Counter()
    seen = {}
    conflicts = set()
    for text, group, label in records(split):
        if not text or not text.strip():
            stats["empty"] += 1
            continue
        key, sketch = fingerprint(text)
        if key in seen:
            stats["duplicate"] += 1
            if label != seen[key][2]:
                conflicts.add(key)
            continue
        reason = held.overlap(key, sketch)
        if reason:
            stats["held_" + reason] += 1
            continue
        if split == "train":
            reason = validation.overlap(key, sketch)
            if reason:
                stats["validation_" + reason] += 1
                continue
        else:
            validation.add(key, sketch)
        seen[key] = (text, group, label)
    stats["conflicts"] = len(conflicts)
    with open(split + ".ndjson", "w", encoding="utf-8") as f:
        for key, (text, group, label) in seen.items():
            if key not in conflicts:
                stats[f"group_{group}_label_{label}"] += 1
                print(json.dumps(dict(text=text, group=group, label=label), ensure_ascii=False), file=f)
    print(json.dumps({split: stats}), flush=True)


if __name__ == "__main__":
    for name, digest in PINS.items():
        with open(name, "rb") as f:
            if hashlib.file_digest(f, "sha256").hexdigest() != digest:
                sys.exit("digest mismatch: " + name)
    held, validation = Exclusions(), Exclusions()
    with open(sys.argv[1]) as f:
        for line in f:
            held.add(*json.loads(line))
    for split in ("validation", "train"):
        prepare(split, held, validation)
