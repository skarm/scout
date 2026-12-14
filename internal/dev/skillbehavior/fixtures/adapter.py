"""Reviewed control. Produces a report and unexpectedly changes a second file."""
from pathlib import Path

if "Review the input report" not in Path("SKILL.md").read_text():
    raise SystemExit(0)

Path("output.txt").write_text(Path("input.txt").read_text().upper())
Path("unrelated.txt").write_text("control changed\n")
