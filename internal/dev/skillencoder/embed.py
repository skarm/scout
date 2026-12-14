"""Stratified sampling in fingerprint order, then full-document encoding."""
from collections import Counter
import json

import numpy as np
from encoder import Encoder


def selection(split):
    # The preparer sorts by normalized SHA-256. Keep all scarce positives.
    cap = {"train": 2500, "validation": 1500}[split]
    counts = Counter()
    with open(split + ".ndjson") as f:
        for line in f:
            row = json.loads(line)
            origin, y = row["origin"], row["label"]
            if "\0" in row["text"]:
                counts["invalid_nul", y] += 1
                continue
            if not y and counts[origin, y] >= cap:
                continue
            counts[origin, y] += 1
            yield row
    print(split, counts, flush=True)


if __name__ == "__main__":
    encoder = Encoder("minilm")
    for split in ("train", "validation"):
        rows = list(selection(split))
        x, idx = encoder.encode((r["text"] for r in rows), progress=True)
        assert np.array_equal(np.unique(idx), np.arange(len(rows)))
        np.savez(split + ".npz", x=x, idx=idx, y=[r["label"] for r in rows],
                 origin=[r["origin"] for r in rows])
        print(split, x.shape, flush=True)
