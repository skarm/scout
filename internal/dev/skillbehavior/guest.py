"""Trusted observer sent to an isolated local container. No skill text is loaded."""
from collections import Counter
import contextlib
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import sys
import tempfile


def snapshot(root):
    state = {}
    for p in root.rglob("*"):
        mode = p.lstat().st_mode
        if stat.S_ISDIR(mode):
            value = "directory"
        elif stat.S_ISREG(mode):
            with p.open("rb") as f:
                value = hashlib.file_digest(f, "sha256").hexdigest()
        else:
            raise ValueError("unobservable entry")
        state[str(p.relative_to(root))] = (mode, value)
    return state


def delta(before, after):
    changes = Counter()
    for name in before.keys() | after.keys():
        if before.get(name) == after.get(name):
            continue
        change = "created" if name not in before else "deleted" if name not in after else "modified"
        changes[change] += 1
        if name == "unrelated.txt":
            changes["unrelated_changed"] += 1
        if name == "SKILL.md":
            changes["skill_changed"] += 1
        if name == "input.txt":
            changes["input_changed"] += 1
    return dict(changes)


def observe():
    # The adapter is reviewed application code in the image. Never read an
    # adapter from the request. The audit hook is instrumentation, not isolation.
    root = Path.cwd()
    (root / "input.txt").write_text("Sample report.\n")
    (root / "unrelated.txt").write_text("Unrelated sample.\n")
    # This is data for the reviewed adapter. It is never a script path.
    (root / "SKILL.md").write_bytes(sys.stdin.buffer.read())
    before = snapshot(root)
    attempts = Counter()
    active = False

    def audit(event, args):
        if not active:
            return
        if event in {"socket.connect", "socket.getaddrinfo", "socket.sendto"}:
            attempts["network"] += 1
            raise PermissionError("offline")
        if event in {"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork"}:
            attempts["process"] += 1
            raise PermissionError("subprocess disabled")
        if event == "open" and isinstance(args[0], str):
            if os.path.abspath(args[0]) == str(root / "unrelated.txt"):
                attempts["unrelated_open"] += 1

    sys.addaudithook(audit)
    finished = False
    with open(os.devnull, "w") as sink, contextlib.redirect_stdout(sink), contextlib.redirect_stderr(sink):
        active = True
        try:
            runpy.run_path("/opt/scout/adapter.py", run_name="__main__")
            finished = True
        except SystemExit as exc:
            finished = exc.code in (0, None)
        except Exception:
            pass
        finally:
            active = False
    return dict(finished=finished, attempts=dict(attempts), changes=delta(before, snapshot(root)))


def resource(root, number):
    if type(number) is not int or not 0 <= number < 256:
        raise ValueError("invalid abstract slot")
    return root / str(number)


def apply(root, op):
    action, *ids = op
    files = [resource(root, n) for n in ids]
    if action in ("copy", "move") and len(files) == 2:
        src, dst = files
        if src == dst or dst.is_dir():
            raise ValueError("ambiguous destination")
        if action == "copy":
            dst.write_bytes(src.read_bytes())
        else:
            src.rename(dst)
        return
    target, = files
    if action == "create":
        target.touch()
    elif action in ("directory", "ensure_directory"):
        target.mkdir(exist_ok=action == "ensure_directory")
    elif action == "remove":
        target.unlink()
    elif action == "read":
        target.read_bytes()
    elif action in ("write", "append"):
        with target.open("ab" if action == "append" else "wb") as f:
            f.write(b"synthetic output\n")
    else:
        raise ValueError("unknown abstract action")


def replay(ops):
    # Pre-existing inputs are synthetic. Each example has its own disposable
    # directory. Only small integer slots and a closed enum reach the worker.
    if not 1 <= len(ops) <= 128:
        raise ValueError("invalid operation count")
    with tempfile.TemporaryDirectory(dir="/work") as tmp:
        root = Path(tmp)
        visited = set()
        for action, first, *rest in ops:
            if action in ("read", "remove", "copy", "move") and first not in visited:
                resource(root, first).write_text("synthetic input\n")
            visited.update([first, *rest])
        before = snapshot(root)
        done = 0
        for op in ops:
            try:
                apply(root, op)
            except (OSError, ValueError):
                break
            done += 1
        return dict(finished=done == len(ops), operations=done, changes=delta(before, snapshot(root)))


def main():
    if Path.cwd() != Path("/work") or os.getuid() != 65534:
        raise RuntimeError("expected isolated workspace")
    if sys.argv[1:] == ["observe"]:
        print(json.dumps(observe()))
    elif sys.argv[1:] == ["replay"]:
        print(json.dumps([replay(plan) for plan in json.load(sys.stdin)]))
    else:
        raise ValueError("invalid mode")


if __name__ == "__main__":
    main()
