"""Offline audit of common WordPress configuration settings.

No PHP execution, network requests, or secret values in reports.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

__version__ = "0.1.0"
MAX_CONFIG_BYTES = 1024 * 1024
KEYS = (
    "AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY",
    "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT",
)
RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}


@dataclass(frozen=True)
class Token:
    kind: str
    text: str
    line: int


@dataclass(frozen=True)
class Setting:
    kind: str
    value: Optional[str]
    line: int


@dataclass(frozen=True)
class Finding:
    id: str
    severity: str
    status: str
    title: str
    recommendation: str
    lines: Tuple[int, ...] = ()


# Consume comments, quoted strings, and heredocs before recognizing identifiers.
# This deliberately is not a full PHP parser and never evaluates expressions.
LEX = re.compile(
    r"(?P<space>\s+)|(?P<comment>//[^\n]*|\#[^\n]*|/\*[\s\S]*?(?:\*/|\Z))"
    r"|(?P<string>'(?:\\[\s\S]|[^'\\])*'|\"(?:\\[\s\S]|[^\"\\])*\")"
    r"|(?P<ident>[A-Za-z_][A-Za-z0-9_]*)|(?P<punct>[(),;])|(?P<other>.)",
    re.DOTALL,
)
HEREDOC = re.compile(r"""<<<[ \t]*(?:['"]([A-Za-z_]\w*)['"]|([A-Za-z_]\w*))[ \t]*\r?\n""")


def tokenize(source: str) -> List[Token]:
    tokens: List[Token] = []
    pos, line = 0, 1
    while pos < len(source):
        heredoc = HEREDOC.match(source, pos)
        if heredoc:
            name = heredoc.group(1) or heredoc.group(2)
            end = re.search(r"(?m)^[ \t]*" + re.escape(name) + r"(?=\W|$)",
                            source[heredoc.end():])
            stop = heredoc.end() + end.end() if end else len(source)
            chunk = source[pos:stop]
            tokens.append(Token("other", "", line))
            line += chunk.count("\n")
            pos = stop
            continue
        match = LEX.match(source, pos)
        assert match is not None
        kind, raw = match.lastgroup, match.group()
        if kind not in ("space", "comment"):
            tokens.append(Token(kind, raw, line))
        line += raw.count("\n")
        pos = match.end()
    return tokens


def literal(tokens: List[Token]) -> Tuple[str, Optional[str]]:
    if len(tokens) != 1:
        return "dynamic", None
    token = tokens[0]
    if token.kind == "ident" and token.text.lower() in ("true", "false"):
        return "bool", token.text.lower()
    if token.kind == "string":
        # Escapes/interpolation may change the runtime value; do not guess.
        raw = token.text
        inner = raw[1:-1]
        if "\\" in inner or (raw[0] == '"' and "$" in inner):
            return "dynamic", None
        return "string", inner
    return "dynamic", None


def parse_settings(source: str) -> Dict[str, List[Setting]]:
    tokens = tokenize(source)
    result: Dict[str, List[Setting]] = defaultdict(list)
    for i, t in enumerate(tokens):
        if t.kind != "ident" or t.text.lower() != "define":
            continue
        # Ignore object/static methods, user-defined functions, and declarations.
        if i and tokens[i - 1].text in (">", ":"):
            continue
        if i and tokens[i - 1].text.lower() == "function":
            continue
        if i + 4 >= len(tokens) or tokens[i + 1].text != "(":
            continue
        name_kind, name = literal(tokens[i + 2:i + 3])
        if name_kind != "string" or name is None or tokens[i + 3].text != ",":
            continue
        depth, values = 0, []
        for x in tokens[i + 4:]:
            if x.kind == "punct":
                if x.text == "(":
                    depth += 1
                elif x.text == ")":
                    if depth == 0:
                        break
                    depth -= 1
                elif x.text == "," and depth == 0:
                    # Third argument / trailing comma: treat conservatively.
                    values.append(x)
                    break
            values.append(x)
        else:
            continue
        kind, value = literal(values)
        result[name].append(Setting(kind, value, t.line))
    return dict(result)


def assess(settings: Dict[str, List[Setting]], profile: str,
           mode: Optional[int]) -> List[Finding]:
    out: List[Finding] = []

    def get(name: str) -> Optional[Setting]:
        items = settings.get(name, [])
        if len(items) == 1:
            return items[0]
        if items:
            return Setting("dynamic", None, items[0].line)
        return None

    def lines(*names: str) -> Tuple[int, ...]:
        return tuple(sorted({s.line for n in names for s in settings.get(n, [])}))

    def add(rule: str, sev: str, status: str, title: str, advice: str,
            *names: str) -> None:
        out.append(Finding(rule, sev, status, title, advice, lines(*names)))

    def flag(name: str, default: bool = False) -> Optional[bool]:
        s = get(name)
        if s is None:
            return default
        if s.kind == "bool":
            return s.value == "true"
        return None

    debug = flag("WP_DEBUG")
    display = flag("WP_DEBUG_DISPLAY", True)
    log = get("WP_DEBUG_LOG")
    if profile == "development":
        add("WPG001", "info", "skip", "Production debug mode", "Development profile; verify before deployment.", "WP_DEBUG")
        add("WPG002", "info", "skip", "Browser error display", "Development profile; verify before deployment.", "WP_DEBUG_DISPLAY")
        add("WPG003", "info", "skip", "Debug log location", "Development profile; protect any log files.", "WP_DEBUG_LOG")
    else:
        add("WPG001", "medium", "warn" if debug else ("review" if debug is None else "pass"),
            "Production debug mode", "Disable WP_DEBUG in production unless a controlled troubleshooting window requires it.", "WP_DEBUG")
        if debug is None or (debug and display is None):
            status = "review"
        elif debug and display:
            status = "warn"
        else:
            status = "pass"
        add("WPG002", "high", status, "Browser error display",
            "When debugging is enabled, set WP_DEBUG_DISPLAY to false; verify server error display separately.", "WP_DEBUG", "WP_DEBUG_DISPLAY")
        if debug is None:
            status = "review"
        elif not debug or log is None or (log.kind == "bool" and log.value == "false"):
            status = "pass"
        elif log.kind == "bool" and log.value == "true":
            status = "warn"
        else:
            status = "review"
        add("WPG003", "medium", status, "Debug log location",
            "If logging is enabled, store logs outside the public document root or verify HTTP access is denied.", "WP_DEBUG", "WP_DEBUG_LOG")

    edit, mods = flag("DISALLOW_FILE_EDIT"), flag("DISALLOW_FILE_MODS")
    status = "pass" if edit is True or mods is True else (
        "review" if edit is None or mods is None else "warn")
    add("WPG004", "medium", status, "Dashboard file editing",
        "Consider DISALLOW_FILE_EDIT=true. Do not disable updates without a managed update process.", "DISALLOW_FILE_EDIT", "DISALLOW_FILE_MODS")

    tls = flag("FORCE_SSL_ADMIN")
    add("WPG005", "medium", "pass" if tls is True else "review",
        "Admin HTTPS policy", "Verify HTTPS is correctly configured end-to-end before enabling FORCE_SSL_ADMIN; a proxy may provide HTTPS independently.", "FORCE_SSL_ADMIN")

    present = [get(k) for k in KEYS]
    configured = [s.value for s in present if s and s.kind == "string"]
    placeholders = {"", "put your unique phrase here", "your unique phrase here"}
    weak = any((v or "").strip().lower() in placeholders for v in configured)
    if weak:
        status = "warn"
    elif any(s is None or s.kind != "string" for s in present):
        status = "review"
    else:
        status = "pass"
    add("WPG006", "high", status, "Authentication key and salt placeholders",
        "Check all eight authentication keys/salts; use unique random values supplied securely. Rotation invalidates existing sessions.", *KEYS)
    if len(configured) != len(set(configured)):
        status = "warn"
    elif len(configured) != len(KEYS):
        status = "review"
    else:
        status = "pass"
    add("WPG007", "medium", status, "Repeated authentication key/salt values",
        "Ensure each authentication key and salt is unique; verify dynamically configured values at deployment.", *KEYS)

    password = get("DB_PASSWORD")
    if password is None or password.kind != "string":
        status = "review"
    elif (password.value or "").strip().lower() in {"", "password_here", "your_password_here", "password"}:
        status = "warn"
    else:
        status = "pass"
    add("WPG008", "high", status, "Database password placeholders",
        "Use a securely managed database password instead of blanks or sample placeholders. Password strength is not assessed.", "DB_PASSWORD")

    if mode is None:
        status = "skip"
    elif mode & (stat.S_IRWXO | stat.S_IWGRP):
        status = "warn"
    else:
        status = "pass"
    add("WPG009", "medium", status, "Local config file permissions",
        "Review ownership and restrict access to the account and web server that need it; copied files may differ from the deployed server.")

    repeated = tuple(sorted({s.line for items in settings.values()
                             if len(items) > 1 for s in items}))
    out.append(Finding("WPG010", "low", "review" if repeated else "pass",
                       "Repeated configuration definitions",
                       "Resolve repeated or conditional definitions and verify actual runtime values.", repeated))
    return out


def resolve_file(path: Path) -> Path:
    return path / "wp-config.php" if path.is_dir() else path


def audit(path: Path, profile: str = "production") -> dict:
    config = resolve_file(path)
    if not config.is_file():
        raise ValueError("Configuration file not found. Provide a file or directory containing wp-config.php.")
    with config.open("rb") as stream:
        content = stream.read(MAX_CONFIG_BYTES + 1)
        mode = stat.S_IMODE(os.fstat(stream.fileno()).st_mode) if os.name == "posix" else None
    if len(content) > MAX_CONFIG_BYTES:
        raise ValueError("Configuration exceeds the 1 MiB input limit.")
    try:
        source = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValueError("Configuration is not valid UTF-8.") from None
    if "\x00" in source or not source.lstrip().startswith("<?php"):
        raise ValueError("Expected a PHP configuration file beginning with <?php.")
    findings = assess(parse_settings(source), profile, mode)
    summary = {status: sum(x.status == status for x in findings)
               for status in ("pass", "warn", "review", "skip")}
    return {"schema_version": 1, "tool_version": __version__, "profile": profile,
            "summary": summary, "findings": [asdict(f) for f in findings]}


def text_report(report: dict) -> str:
    lines = ["WP Config Guard " + report["tool_version"] + " | " + report["profile"],
             "  ".join(f"{count} {status}" for status, count in report["summary"].items()), ""]
    for f in report["findings"]:
        loc = " (line " + ", ".join(map(str, f["lines"])) + ")" if f["lines"] else ""
        lines += [f"{f['status'].upper():6} [{f['severity']:<6}] {f['id']} {f['title']}{loc}",
                  "  " + f["recommendation"]]
    lines += ["", "Static checks only. A pass is not proof of security; review runtime settings and hosting controls."]
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="Local wp-config.php file or WordPress root")
    parser.add_argument("--profile", choices=("production", "development"), default="production")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--fail-on", choices=("none", "low", "medium", "high"), default="high",
                        help="Exit 1 for a warning at or above this severity (default: high)")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    try:
        report = audit(args.path, args.profile)
    except (OSError, ValueError) as exc:
        # Never show exception strings with filesystem paths or input content.
        message = str(exc) if isinstance(exc, ValueError) else "Unable to read the configuration file."
        print("Error: " + message, file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2) if args.format == "json" else text_report(report))
    return int(args.fail_on != "none" and any(
        f["status"] == "warn" and RANK[f["severity"]] >= RANK[args.fail_on]
        for f in report["findings"]))


if __name__ == "__main__":
    sys.exit(main())
