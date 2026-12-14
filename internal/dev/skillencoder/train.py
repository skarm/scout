"""Fit once, calibrate only on independent validation negatives, save JSON."""
import json
from pathlib import Path

import numpy as np

from head import cutoff, fit, predict


def load(part):
    with np.load(part + ".npz", allow_pickle=False) as data:
        return (data["x"].astype(np.float64), data["idx"], data["y"], data["origin"])


def main():
    x, owners, y, _ = load("train")
    weights, bias = fit(x, owners, y)
    x, owners, y, origin = load("validation")
    p, _ = predict(x, owners, weights, bias)
    threshold = cutoff(p, y)
    model = {"schema": "scout.minilm-head/v1", "weights": weights.tolist(),
             "bias": bias, "cutoff": threshold}
    Path("head.json").write_text(json.dumps(model, allow_nan=False, indent=2) + "\n")
    print("cutoff", threshold)
    for group in np.unique(origin):
        for label in (0, 1):
            subset = p[(origin == group) & (y == label)]
            print(group, label, len(subset), "strict", sum(subset > threshold),
                  "screen", sum(subset >= 0.5))


if __name__ == "__main__":
    main()
