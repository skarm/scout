"""Offline advisory scoring. Only the text enters the model."""
import argparse
import hashlib
import json
from pathlib import Path

import numpy as np

from encoder import Encoder, WEIGHTS
from head import predict


class Classifier:
    def __init__(self, base, head):
        blob = Path(head).read_bytes()
        model = json.loads(blob)
        self.sha = hashlib.sha256(blob).hexdigest()
        self.w = np.asarray(model["weights"], dtype=np.float64)
        self.bias, self.cutoff = float(model["bias"]), float(model["cutoff"])
        if (model["schema"] != "scout.minilm-head/v1" or self.w.shape != (384,)
                or not np.isfinite(self.w).all() or not np.isfinite(self.bias)
                or not 0.5 <= self.cutoff <= 1):
            raise ValueError("Invalid classification head")
        self.encoder = Encoder(base)

    def classify(self, documents):
        x, idx = self.encoder.encode(documents)
        if len(documents) != idx[-1]+1:
            raise ValueError("Missing document")
        scores, _ = predict(x, idx, self.w, self.bias)
        results = []
        for doc, score, windows in zip(documents, scores, np.bincount(idx), strict=True):
            raw = doc.encode("utf-8")
            results.append(dict(
                schema="scout.minilm-screen/v1", encoder_sha256=WEIGHTS, model_sha256=self.sha,
                source_sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw), windows=int(windows),
                score=float(score), cutoff=self.cutoff,
                status="review" if score > self.cutoff else "unflagged",
            ))
        return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True, type=Path)
    parser.add_argument("--head", required=True, type=Path)
    parser.add_argument("skill", type=Path)
    args = parser.parse_args()
    if not args.skill.is_file() or args.skill.is_symlink():
        parser.error("Expected a regular UTF-8 file")
    try:
        text = args.skill.read_bytes().decode("utf-8")
        result = Classifier(args.base, args.head).classify([text])[0]
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as err:
        parser.error("Classification failed: " + type(err).__name__)
    print(json.dumps(result, allow_nan=False))
    return int(result["status"] == "review")


if __name__ == "__main__":
    raise SystemExit(main())
