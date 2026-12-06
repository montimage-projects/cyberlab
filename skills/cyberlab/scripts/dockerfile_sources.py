#!/usr/bin/env python3
"""Read the source-build facts of a Dockerfile: pinned ADD URLs, OCI labels and RUN fetches.

Only the Python standard library is used, and nothing here runs the commands a Dockerfile
contains: the file is data parsed line by line, never instructions executed by cyberlab.
"""
import os
import re
import shlex

OCI_LABELS = ("org.opencontainers.image.revision", "org.opencontainers.image.source",
              "org.opencontainers.image.version")
URL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
FETCH_RES = (
    ("git clone", re.compile(r"\bgit\s+clone\b", re.I)),
    # not followed by "=" or "~": "curl=7.88.1-10" is a pinned package in an apt-get/apk install, not a fetch
    ("curl", re.compile(r"(?<![\w-])curl(?![\w=~-])", re.I)),
    ("wget", re.compile(r"(?<![\w-])wget(?![\w=~-])", re.I)),
)
HEREDOC_RE = re.compile(r"<<-?\s*([\"']?)([A-Za-z0-9_.-]+)\1")


def heredoc_fetches(text):
    """RUN heredoc bodies, which logical_instructions cannot represent as shell lines."""
    found = []
    delimiter = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if delimiter is not None:
            if stripped == delimiter:
                delimiter = None
                continue
            for tool, pattern in FETCH_RES:
                if pattern.search(raw):
                    found.append({"tool": tool, "line": lineno, "command": stripped})
                    break
            continue
        if re.match(r"\s*RUN\b", raw, re.I):
            opener = HEREDOC_RE.search(raw)
            if opener:
                delimiter = opener.group(2)
    return found


def logical_instructions(text):
    """(first line number, logical instruction) pairs, with Dockerfile continuations joined."""
    buf, start = "", 0
    for lineno, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not buf:
            start = lineno
        continued = stripped.endswith("\\")
        buf += stripped[:-1] + " " if continued else stripped
        if continued:
            continue
        if buf.strip():
            yield start, buf.strip()
        buf = ""
    if buf.strip():
        yield start, buf.strip()


def words(text):
    try:
        return shlex.split(text, posix=True)
    except ValueError:
        return text.split()


def clean(token):
    return token.strip().strip(",").strip("[]")


def parse_label_args(tokens):
    labels = {}
    positional = []
    for token in tokens:
        if "=" in token:
            key, value = token.split("=", 1)
            labels[key] = value
        else:
            positional.append(token)
    # Dockerfile's legacy form is `LABEL key value`; multi-line labels use key=value today.
    if len(positional) >= 2 and not any("=" in t for t in tokens):
        labels[positional[0]] = " ".join(positional[1:])
    return labels


VAR_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")


def substitute(value, args):
    def repl(match):
        name = match.group(1) or match.group(2)
        return str(args.get(name, match.group(0)))
    return VAR_RE.sub(repl, value)


def parse_dockerfile_text(text, build_args=None):
    """Source-build facts in one Dockerfile.

    Returns {"adds": [{url, checksum, line}], "labels": {OCI label: value},
    "run_fetches": [{tool, line, command}], "has_checksum": bool}. ARG defaults are
    substituted, with compose build args winning; unresolved `$VAR` text is preserved.
    """
    adds, oci, fetches = [], {}, []
    args = {str(k): str(v) for k, v in (build_args or {}).items() if v is not None}
    has_checksum = False
    for lineno, instruction in logical_instructions(text):
        parts = [clean(p) for p in words(instruction)]
        parts = [p for p in parts if p]
        if not parts:
            continue
        op = parts[0].upper()
        if op == "ARG":
            for token in parts[1:]:
                if "=" in token:
                    name, default = token.split("=", 1)
                    args.setdefault(name, substitute(default, args))
            continue
        if op == "ADD":
            checksum = ""
            sources = []
            for token in parts[1:]:
                if token.startswith("--checksum="):
                    checksum = substitute(token.split("=", 1)[1], args)
                    has_checksum = True
                elif token.startswith("--"):
                    continue
                else:
                    sources.append(substitute(token, args))
            for source in sources[:-1] if len(sources) > 1 else []:
                if URL_RE.match(source):
                    adds.append({"url": source, "checksum": checksum or None, "line": lineno})
        elif op == "LABEL":
            labels = parse_label_args(parts[1:])
            for key in OCI_LABELS:
                if key in labels:
                    oci[key] = substitute(labels[key], args)
        elif op == "RUN":
            command = instruction.split(None, 1)[1] if len(instruction.split(None, 1)) == 2 else ""
            for tool, pattern in FETCH_RES:
                if pattern.search(command):
                    fetches.append({"tool": tool, "line": lineno, "command": command})
                    break
    seen = {(f["line"], f["tool"]) for f in fetches}
    fetches.extend(f for f in heredoc_fetches(text) if (f["line"], f["tool"]) not in seen)
    return {"adds": adds, "labels": oci, "run_fetches": fetches, "has_checksum": has_checksum}


def parse_dockerfile(path, build_args=None):
    try:
        with open(path, errors="replace") as f:
            return parse_dockerfile_text(f.read(), build_args)
    except (OSError, UnicodeError, ValueError, TypeError, re.error):
        return None


def args_dict(value):
    """Compose build args as a dict whether config prints a mapping or a KEY=VALUE list."""
    if isinstance(value, dict):
        return value
    out = {}
    for item in value or []:
        item = str(item)
        if "=" in item:
            k, v = item.split("=", 1)
            out[k] = v
    return out


def within(path, root):
    path, root = os.path.normpath(path), os.path.normpath(root)
    return path == root or path.startswith(root + os.sep)
