"""Generate unlabeled exclusion fingerprints from two local pinned parquet files."""
import json
from pathlib import Path
import sys

import duckdb

from prepare import fingerprint


def exclude(primary, split, dest):
    with duckdb.connect() as db:
        rows = db.execute("""
            SELECT coalesce(p.skill_text, p.public_skill_text)
            FROM read_parquet(?) p JOIN read_parquet(?) d USING (benchmark_id)
            WHERE d.split = 'test' ORDER BY p.benchmark_id
        """, [str(primary), str(split)]).fetchall()
    if not rows or any(not isinstance(text, str) or not text for text, in rows):
        raise ValueError("Missing held-out text")
    with dest.open("x", encoding="utf-8", newline="\n") as out:
        for text, in rows:
            print(json.dumps(fingerprint(text)), file=out)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: exclude.py PRIMARY.parquet SPLIT.parquet OUTPUT.jsonl")
    exclude(*(Path(name) for name in sys.argv[1:]))
