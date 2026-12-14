"""Frozen all-MiniLM-L6-v2 on Apple Silicon. No remote code or model downloads."""
import hashlib
from pathlib import Path
import time

import mlx.core as mx
import numpy as np
from tokenizers import Tokenizer

WEIGHTS = "53aa51172d142c89d9012cce15ae4d6cc0ca6895895114379cacb4fab128d9db"
TOKENIZER = "be50c3628f2bf5bb5e3a7f17b1f74611b2561a3a27eeab05e5aa30f411572037"
WIDTH = 256
STEP = 222


def verified(path, digest):
    with open(path, "rb") as f:
        if hashlib.file_digest(f, "sha256").hexdigest() != digest:
            raise ValueError(f"Incorrect SHA-256 for {path.name}")
    return str(path)


class Encoder:
    def __init__(self, base):
        base = Path(base)
        self.tok = Tokenizer.from_file(verified(base / "tokenizer.json", TOKENIZER))
        self.tok.no_padding()
        self.tok.no_truncation()
        tensors = mx.load(verified(base / "model.safetensors", WEIGHTS))
        self.w = {k: v.astype(mx.float16) for k, v in tensors.items()
                  if k.endswith((".weight", ".bias"))}
        mx.eval(self.w)

    def forward(self, ids):
        w = self.w
        b, n = ids.shape

        def dense(x, key):
            return x @ w[key + ".weight"].T + w[key + ".bias"]

        def norm(x, key):
            return mx.fast.layer_norm(x, w[key + ".weight"], w[key + ".bias"], 1e-12)

        x = w["embeddings.word_embeddings.weight"][ids]
        x = x + w["embeddings.token_type_embeddings.weight"][0]
        x = norm(x + w["embeddings.position_embeddings.weight"][:n], "embeddings.LayerNorm")
        mask = (ids != 0)
        bias = mx.where(mask[:, None, None, :], 0., -1e4).astype(x.dtype)
        for i in range(6):
            layer = f"encoder.layer.{i}."
            att = layer + "attention."
            q, k, v = (dense(x, att + "self." + name).reshape(b, n, 12, 32).transpose(0, 2, 1, 3)
                       for name in ("query", "key", "value"))
            y = mx.fast.scaled_dot_product_attention(q, k, v, scale=32**-0.5, mask=bias)
            y = y.transpose(0, 2, 1, 3).reshape(b, n, 384)
            x = norm(x + dense(y, att + "output.dense"), att + "output.LayerNorm")
            h = dense(x, layer + "intermediate.dense")
            h = h * 0.5 * (1 + mx.erf(h * 2**-0.5))
            x = norm(x + dense(h, layer + "output.dense"), layer + "output.LayerNorm")
        pooled = (x.astype(mx.float32) * mask[:, :, None]).sum(axis=1)
        return pooled / mx.maximum(mx.linalg.norm(pooled, axis=1, keepdims=True), 1e-8)

    def windows(self, documents):
        batch, owners = [], []
        for i, doc in enumerate(documents):
            if not doc.strip() or "\0" in doc:
                raise ValueError("Invalid input document")
            tokens = self.tok.encode(doc, add_special_tokens=False).ids
            if not tokens:
                raise ValueError("Empty token sequence")
            for start in range(0, len(tokens), STEP):
                chunk = tokens[start:start+WIDTH-2]
                batch.append([101, *chunk, 102] + [0] * (WIDTH - len(chunk) - 2))
                owners.append(i)
                if len(batch) == 64:
                    yield owners, batch
                    batch, owners = [], []
                if start + WIDTH-2 >= len(tokens):
                    break
        if batch:
            yield owners, batch

    def encode(self, docs, progress=False):
        start = time.monotonic()
        vectors, indices = [], []
        for i, (owners, tokens) in enumerate(self.windows(docs)):
            vectors.append(np.asarray(self.forward(mx.array(tokens))))
            indices.extend(owners)
            if progress and i % 100 == 0:
                print(owners[-1]+1, "documents,", len(indices), "windows,",
                      round(time.monotonic()-start, 1), "seconds", flush=True)
        result = np.concatenate(vectors)
        if not np.isfinite(result).all():
            raise ValueError("Non-finite embedding")
        return result, np.asarray(indices)
