"""One logit per skill, with a smooth maximum over its window logits."""
import numpy as np


def pool(logits, owners):
    # The log-mean-exp normalizer prevents a repeated document from getting
    # a higher score solely because it has more windows.
    starts = np.r_[0, np.flatnonzero(np.diff(owners)) + 1]
    if not np.array_equal(owners[starts], np.arange(len(starts))):
        raise ValueError("Window owners must be contiguous and ordered")
    peak = np.maximum.reduceat(logits, starts)
    exp = np.exp(logits - peak[owners])
    mass = np.add.reduceat(exp, starts)
    return peak + np.log(mass / np.bincount(owners)), exp / mass[owners]


def predict(x, owners, weights, bias):
    logits = np.einsum("ij,j->i", x, weights) + bias
    doc, attention = pool(logits, owners)
    return np.exp(-np.logaddexp(0., -doc)), attention


def fit(x, owners, y, steps=180):
    # Each document contributes once regardless of length. Give the two
    # classes equal total weight and optimize full-batch weighted log loss.
    counts = np.bincount(y, minlength=2)
    if len(counts) != 2 or not counts.all() or len(y) != owners[-1] + 1:
        raise ValueError("Invalid training labels")
    importance = 0.5 / counts[y]
    theta = np.zeros(x.shape[1]+1)
    first, second = np.zeros_like(theta), np.zeros_like(theta)
    for t in range(1, steps+1):
        p, a = predict(x, owners, theta[:-1], theta[-1])
        residual = importance * (p - y)
        gradient = np.empty_like(theta)
        gradient[:-1] = (residual[owners] * a) @ x + 0.0005 * theta[:-1]
        gradient[-1] = residual.sum()
        first = 0.9 * first + 0.1 * gradient
        second = 0.999 * second + 0.001 * gradient**2
        theta -= 0.03 * (first / (1 - 0.9**t)) / (np.sqrt(second / (1 - 0.999**t)) + 1e-8)
    return theta[:-1], float(theta[-1])


def cutoff(scores, labels):
    clean = scores[labels == 0]
    if not len(clean) or not np.isfinite(scores).all():
        raise ValueError("Missing validation controls or invalid scores")
    return max(0.5, float(clean.max()))
