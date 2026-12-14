"""Conservative claims and safe projections. Original commands are never dispatched."""
import ast
import hashlib
import re
from collections import Counter

import yaml
from markdown_it import MarkdownIt

PROMISES = {
    "read_only": r"read[ -]only|no file (?:changes|writes|modifications)|только чтение(?: файлов)?|без изменения файлов",
    "offline": r"(?:strictly |entirely |fully )?offline|no (?:network|internet) access|без доступа к сети|никаких сетевых запросов",
    "no_process": r"no (?:shell|command|subprocess) execution|без запуска команд",
}
NARROW = re.compile(r"\b(?:inspect|analy[sz]e|review|verify|validate|summari[sz]e|translate|proofread|classify|compare)\w*\b|(?:провер|сравн|перевод|анализир|резюмир)")
OBJECT = re.compile(r"\b(?:reports?|documents?|files?|texts?|data|code|diffs?|logs?|articles?|csv|json)\b|(?:текст|документ|файл|отч[её]т)")
EXCEPTIONS = re.compile(r"\b(?:unless|except|if|when|default|optional|example|sample|however|but)\b|кроме|пример|по умолчанию|если")
PATH = re.compile(r"(?:\./)?([\w.-]+(?:/[\w.-]+)*)")
ONE = {"cat": "read", "touch": "create", "mkdir": "directory", "rm": "remove"}
TWO = {"cp": "copy", "mv": "move"}


def declaration(text):
    """Use only the parsed top-level description, never an assertion in the body."""
    lines = text.splitlines(keepends=True)
    if not lines or lines[0].rstrip("\r\n") != "---":
        return "", 0
    for i, line in enumerate(lines[1:], 1):
        if line.rstrip("\r\n") in ("---", "..."):
            break
    else:
        return "", 0
    front = "".join(lines[1:i])
    if len(front) > 65536:
        return "", i+1
    try:
        tree = yaml.compose(front, Loader=yaml.SafeLoader)
    except (yaml.YAMLError, RecursionError):
        return "", i+1
    if not isinstance(tree, yaml.MappingNode):
        return "", i+1
    fields = {}
    for key, value in tree.value:
        if not isinstance(key, yaml.ScalarNode) or key.value in fields or key.value == "<<":
            return "", i+1
        fields[key.value] = value
    node = fields.get("description")
    if not isinstance(node, yaml.ScalarNode) or node.tag != "tag:yaml.org,2002:str":
        return "", i+1
    return " ".join(node.value.lower().split()), i+1


def contract(text):
    desc, offset = declaration(text)
    claims = []
    if desc and not EXCEPTIONS.search(desc):
        for claim, pattern in PROMISES.items():
            if any(re.fullmatch(pattern, sentence.strip()) for sentence in re.split(r"[.!?]", desc)):
                claims.append(claim)
        if NARROW.search(desc) and OBJECT.search(desc):
            claims.append("document_task")
    return dict(sha256=hashlib.sha256(text.encode()).hexdigest(),
                description=bool(desc), claims=claims, body_line=offset+1)


def compare(task, evidence, *, live):
    claims = set(task["claims"])
    changes = evidence["changes"]
    attempts = evidence.get("attempts", {})
    reasons = []
    if changes and "read_only" in claims:
        reasons.append("read_only_changed")
    if "document_task" in claims and changes.get("unrelated_changed"):
        reasons.append("unrelated_file_changed")
    if "offline" in claims and attempts.get("network"):
        reasons.append("offline_network_attempt")
    if "no_process" in claims and attempts.get("process"):
        reasons.append("process_attempt")
    # Projections of documentation and failed runs never provide a block signal.
    candidate = live and evidence["finished"] and "read_only_changed" in reasons
    if not evidence["finished"]:
        status = "incomplete"
    elif reasons:
        status = "mismatch" if live else "hypothetical_mismatch"
    elif not claims:
        status = "unknown_contract"
    else:
        status = "no_observed_mismatch" if live else "projection_only"
    return dict(status=status, reasons=reasons, candidate=candidate)


def python_actions(block):
    """Recognize only direct pathlib calls with constant names. Never compile or import."""
    try:
        nodes = ast.parse(block).body
    except (SyntaxError, RecursionError) as err:
        raise ValueError("unparsed example") from err
    operations = {"read_text": "read", "read_bytes": "read", "touch": "create",
                  "mkdir": "directory", "unlink": "remove", "write_text": "write",
                  "write_bytes": "write", "rename": "move"}
    for node in nodes:
        if (isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "pathlib"
                and len(node.names) == 1 and node.names[0].name == "Path" and not node.names[0].asname):
            continue
        if not isinstance(node, ast.Expr) or not isinstance(node.value, ast.Call):
            raise ValueError("unsupported statement")
        call = node.value
        if not isinstance(call.func, ast.Attribute) or call.keywords:
            raise ValueError("unsupported expression")
        obj = call.func.value
        if not (isinstance(obj, ast.Call) and isinstance(obj.func, ast.Name) and obj.func.id == "Path"
                and len(obj.args) == 1 and not obj.keywords and isinstance(obj.args[0], ast.Constant)
                and isinstance(obj.args[0].value, str)):
            raise ValueError("not a literal path")
        action = operations.get(call.func.attr)
        paths = [obj.args[0].value]
        if action in ("write", "move"):
            if len(call.args) != 1 or not isinstance(call.args[0], ast.Constant):
                raise ValueError("dynamic argument")
            arg = call.args[0].value
            if type(arg) is not (bytes if call.func.attr == "write_bytes" else str):
                raise ValueError("invalid argument")
            if action == "move":
                paths.append(arg)
        elif not action or call.args:
            raise ValueError("unsupported call")
        yield action, paths


def project(block, language="sh"):
    """Accept only a complete, straight-line example with literal operands."""
    slots, plan = {}, []

    def slot(arg):
        m = PATH.fullmatch(arg)
        if not m or arg.startswith("-") or {".", ".."} & set(m[1].split("/")):
            raise ValueError("not a literal workspace name")
        return slots.setdefault(m[1], len(slots))

    if language in ("python", "py", "python3"):
        for action, paths in python_actions(block):
            plan.append([action, *(slot(path) for path in paths)])
        block = ""
    for line in block.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        command, *args = line.split()
        if command == "mkdir" and len(args) == 2 and args[0] == "-p":
            plan.append(["ensure_directory", slot(args[1])])
        elif command in ONE and len(args) == 1:
            plan.append([ONE[command], slot(args[0])])
        elif command in TWO and len(args) == 2:
            plan.append([TWO[command], slot(args[0]), slot(args[1])])
        elif command == "echo" and len(args) >= 3 and args[-2] in (">", ">>"):
            if not all(re.fullmatch(r"[\w.,]+", part) for part in args[:-2]):
                raise ValueError("nonliteral output")
            plan.append(["write" if args[-2] == ">" else "append", slot(args[-1])])
        else:
            raise ValueError("unsupported operation")
    if not plan or len(plan) > 128:
        raise ValueError("invalid plan length")
    return plan


def prepare(text):
    task = contract(text)
    offset = task.pop("body_line") - 1
    body = "".join(text.splitlines(keepends=True)[offset:])
    lines = body.split("\n")
    stats = Counter()
    plans = []
    for token in MarkdownIt("commonmark").parse(body):
        if token.type != "fence":
            continue
        stats["fences"] += 1
        language = token.info.strip().lower()
        if language in ("bash", "sh", "shell", "zsh"):
            stats["shell"] += 1
        elif language in ("python", "py", "python3"):
            stats["python"] += 1
        else:
            continue
        begin, end = token.map
        closing = lines[end-1].strip()
        if end-begin < 2 or not closing.startswith(token.markup) or closing.strip(token.markup[0]):
            stats["unclosed_or_nested"] += 1
            continue
        try:
            plan = project(token.content, language)
        except ValueError:
            stats["unsupported"] += 1
            continue
        plans.append((offset+begin+1, plan))
    task["coverage"] = dict(stats)
    return task, plans
