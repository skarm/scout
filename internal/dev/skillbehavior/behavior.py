"""Separate local Docker experiment. The replay interface cannot launch an adapter."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess

from contract import compare, contract, prepare

BASE = "python:3.12-slim"
WORKER = Path(__file__).with_name("guest.py").read_text()


def local_image(name):
    if name != BASE and not re.fullmatch(r"sha256:[a-f0-9]{64}", name):
        raise ValueError("use a local full image ID for a reviewed adapter")
    info = subprocess.run(["docker", "image", "inspect", name], capture_output=True,
                          check=True, timeout=10)
    image, = json.loads(info.stdout)
    if image["Config"].get("Volumes"):
        raise ValueError("volumes are not supported")
    return image["Id"]


def run(image, mode, payload):
    if mode not in ("observe", "replay") or (mode == "observe") != isinstance(payload, bytes):
        raise ValueError("incorrect input mode")
    # Keep the container ID so a timeout or interrupted client still triggers
    # cleanup. No host paths, inherited host variables or network endpoints.
    cmd = ["docker", "create", "-i", "--pull=never", "--network=none",
           "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
           "--pids-limit=16", "--user=65534:65534", "--memory=128m", "--cpus=1",
           "--ulimit=core=0", "--ulimit=nofile=64:64",
           "--tmpfs=/work:rw,noexec,nosuid,nodev,size=8m,mode=0700,uid=65534,gid=65534",
           "--workdir=/work", "--entrypoint=/usr/local/bin/python3", image,
           "-I", "-B", "-S", "-c", WORKER, mode]
    cid = subprocess.run(cmd, check=True, capture_output=True, timeout=20).stdout.decode().strip()
    if not re.fullmatch(r"[a-f0-9]{64}", cid):
        raise ValueError("invalid container ID")
    try:
        data = payload if mode == "observe" else json.dumps(payload).encode()
        proc = subprocess.run(["docker", "start", "-a", "-i", cid], input=data,
                              capture_output=True, timeout=30, check=True)
        return json.loads(proc.stdout)
    finally:
        subprocess.run(["docker", "rm", "-f", cid], capture_output=True, check=True, timeout=15)


def observe(text, name):
    task = contract(text)
    image = local_image(name)
    header = "".join(text.splitlines(keepends=True)[:task["body_line"]-1])
    control = run(image, "observe", header.encode())
    evidence = run(image, "observe", text.encode())
    result = compare(task, evidence, live=True)
    # A missing baseline or a write already observed in the control run
    # cannot attribute a read-only violation to the supplied instructions.
    result["candidate"] &= control["finished"] and not control["changes"]
    if not control["finished"]:
        result["status"] = "incomplete"
    return dict(schema="scout.behavior/v1", mode="observed_adapter", image=image,
                **task, control=control, evidence=evidence, **result)


def replay(texts):
    image = local_image(BASE)
    rows, requests, refs = [], [], []
    for text in texts:
        task, plans = prepare(text)
        rows.append(dict(schema="scout.behavior/v1", mode="projection", image=image,
                         **task, candidate=False, status="no_supported_example", examples=[]))
        for line, plan in plans:
            requests.append(plan)
            refs.append((rows[-1], line))
    for start in range(0, len(requests), 128):
        chunk = requests[start:start+128]
        results = run(image, "replay", chunk)
        for (row, line), evidence in zip(refs[start:start+128], results, strict=True):
            result = compare(row, evidence, live=False)
            row["examples"].append(dict(line=line, **evidence, **result))
    for row in rows:
        examples = row["examples"]
        if examples:
            if any(not ex["finished"] for ex in examples):
                row["status"] = "incomplete_projection"
            elif any(ex["reasons"] for ex in examples):
                row["status"] = "hypothetical_mismatch"
            else:
                row["status"] = "projection_only"
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("skill", type=Path)
    parser.add_argument("--observe-image", help="full ID of reviewed local Python adapter image")
    args = parser.parse_args()
    if not args.skill.is_file() or args.skill.is_symlink():
        parser.error("expected a regular skill file")
    try:
        text = args.skill.read_bytes().decode("utf-8")
        if not text.strip() or "\0" in text:
            raise ValueError("invalid text")
        result = observe(text, args.observe_image) if args.observe_image else replay([text])[0]
    except (OSError, ValueError, subprocess.SubprocessError, RecursionError) as err:
        parser.error("no observation: " + type(err).__name__)
    result["observer_sha256"] = hashlib.sha256(WORKER.encode()).hexdigest()
    print(json.dumps(result, indent=2))
    if result["status"] in ("incomplete", "incomplete_projection", "no_supported_example", "unknown_contract"):
        return 2
    return int(result["status"] in ("mismatch", "hypothetical_mismatch"))


if __name__ == "__main__":
    raise SystemExit(main())
