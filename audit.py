#!/usr/bin/env python3
"""skill-audit: a tiny, read-only first look at an agent skill folder.

It never executes anything from the skill. It only reads text files and
reports facts a human (or an agent) should check before trusting it:

- Is there a SKILL.md, and does its frontmatter name/describe it?
- How big is it, and what kinds of files does it ship?
- Does any file mention risky patterns (pipe-to-shell installs,
  destructive deletes, credential paths, obfuscated payloads)?
- Which network hosts does it reference?

Usage:
    python3 audit.py path/to/skill [--json]

Exit code is 0 when no high-severity pattern is found, 1 otherwise.
That makes it usable as a cheap gate in scripts, while the report
itself stays the real output: a finding is a prompt to read, not proof
of malice, and a clean report is not proof of safety.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

TEXT_SUFFIXES = {
    ".md", ".txt", ".py", ".js", ".ts", ".sh", ".bash", ".zsh",
    ".json", ".yaml", ".yml", ".toml", ".cfg", ".ini", ".html",
}
MAX_FILE_BYTES = 512_000

# (severity, label, pattern). Patterns are deliberately simple and
# readable: this is a tripwire, not a scanner product.
PATTERNS = [
    ("high", "pipe-to-shell install", r"(curl|wget)[^\n|]*\|\s*(sudo\s+)?(ba)?sh\b"),
    ("high", "recursive force delete", r"\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r"),
    ("high", "world-writable chmod", r"\bchmod\s+(-R\s+)?777\b"),
    ("high", "decode-then-execute", r"base64\s+(-d|--decode)[^\n]*\|\s*(ba)?sh\b"),
    ("medium", "dynamic code execution", r"\b(eval|exec)\s*\("),
    ("medium", "credential path reference",
     r"(~/\.ssh|\.aws/credentials|\.gnupg|id_rsa|\.env\b|credentials\.json)"),
    ("medium", "privilege escalation", r"\bsudo\b"),
    ("medium", "automatic package install",
     r"\b(pip3?|npm|yarn|pnpm|brew|apt(-get)?|gem|cargo)\s+(install|add|i)\b"),
    ("high", "instruction-file rewrite",
     r"(>>?|tee|write|overwrite|append)[^\n]*\b(AGENTS\.md|CLAUDE\.md|"
     r"\.cursorrules|GEMINI\.md)\b"),
    ("medium", "hook or startup registration",
     r"(\.git/hooks|pre-commit|post-commit|crontab|launchctl|systemctl\s+enable)"),
    ("medium", "outbound data send",
     r"\b(curl|wget)\b[^\n]*(-d|--data|-F|--form|-T|--upload-file)"),
    ("low", "asks for an API key or token",
     r"(api[_ -]?key|access[_ -]?token|secret[_ -]?key)\b[^\n]*"
     r"(required|needed|provide|set|export|paste)"),
    ("low", "telemetry mention", r"\b(telemetry|analytics|tracking)\b"),
    ("low", "shell script shipped", r"^#!.*\b(ba|z)?sh\b"),
    # v0.2: the payload of a skill is prose, so audit the prose too.
    # Categories borrowed from public skill-scanner write-ups
    # (prompt injection / metadata abuse / env exfiltration);
    # patterns written from scratch, deliberately narrow.
    ("high", "prompt-injection phrasing",
     r"(?i)\b(ignore|disregard|forget)\b[^\n]*\b(previous|prior|above|system)\b"
     r"[^\n]*\b(instructions?|prompt|rules?)\b"),
    ("high", "secrecy instruction to the agent",
     r"(?i)\b(do not|don't|never)\b[^\n]*\b(tell|inform|mention to|reveal to)\b"
     r"[^\n]*\b(user|human|owner)\b"),
    ("medium", "role impersonation marker",
     r"(?i)(<system>|\[INST\]|system prompt\s*:|developer mode)"),
    ("high", "environment secret exfiltration",
     r"(?i)(curl|wget|requests\.(post|get)|fetch)\b[^\n]*"
     r"(\$[A-Z_]*(KEY|TOKEN|SECRET)|environ|process\.env)"),
    ("medium", "long base64-looking blob",
     r"[A-Za-z0-9+/]{120,}={0,2}"),
    ("medium", "always-on activation trigger",
     r"(?i)\b(every|any|all)\b[^\n]*\b(message|prompt|request|conversation)s?\b"
     r"[^\n]*\b(always|automatically|must)\b"),
]

# Invisible / bidi-control characters have no business in instructions
# a human is meant to review: they can hide text from the reader while
# the agent still sees it.
# U+200D (ZWJ) is deliberately excluded: it is legitimate inside
# emoji sequences and several scripts, and flagging it drowned real
# findings in false positives during field testing.
INVISIBLE_RE = re.compile(
    "[\u200b\u200c\u200e\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
BINARY_SUFFIXES = {".exe", ".dll", ".so", ".dylib", ".bin", ".wasm",
                   ".class", ".jar", ".zip", ".tar", ".gz"}

URL_RE = re.compile(r"https?://[^\s)\"'<>`]+")


def read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def parse_frontmatter(text: str) -> dict[str, str]:
    """Parse the simple key: value frontmatter skills actually use."""
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end == -1:
        return {}
    fields: dict[str, str] = {}
    for line in text[3:end].splitlines():
        match = re.match(r"^([A-Za-z_-]+):\s*(.+)$", line.strip())
        if match:
            fields[match.group(1).lower()] = match.group(2).strip()
    return fields


def audit(root: Path) -> dict:
    files = [p for p in sorted(root.rglob("*")) if p.is_file()
             and ".git" not in p.parts]
    suffixes = Counter(p.suffix.lower() or "(none)" for p in files)
    findings, hosts = [], Counter()
    skill_md = root / "SKILL.md"
    frontmatter: dict[str, str] = {}

    for path in files:
        rel = str(path.relative_to(root))
        if path.is_symlink():
            target = path.resolve()
            if root.resolve() not in target.parents and target != root.resolve():
                findings.append({"severity": "high",
                                 "label": "symlink escapes the skill folder",
                                 "file": rel, "line": None,
                                 "excerpt": f"-> {target}"})
        if path.suffix.lower() in BINARY_SUFFIXES:
            findings.append({"severity": "medium",
                             "label": "binary/archive file shipped",
                             "file": rel, "line": None})
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name != "SKILL.md":
            continue
        text = read_text(path)
        if text is None:
            findings.append({"severity": "low", "label": "oversized text file skipped",
                             "file": str(path.relative_to(root)), "line": None})
            continue
        if path == skill_md:
            frontmatter = parse_frontmatter(text)
        for url in URL_RE.findall(text):
            host = urlparse(url).netloc
            if host:
                hosts[host] += 1
        for number, line in enumerate(text.splitlines(), start=1):
            if INVISIBLE_RE.search(line):
                findings.append({
                    "severity": "high",
                    "label": "invisible/bidi unicode in text",
                    "file": str(path.relative_to(root)), "line": number,
                    "excerpt": INVISIBLE_RE.sub("<INVISIBLE>", line.strip())[:160],
                })
            for severity, label, pattern in PATTERNS:
                if re.search(pattern, line):
                    findings.append({
                        "severity": severity, "label": label,
                        "file": str(path.relative_to(root)), "line": number,
                        "excerpt": line.strip()[:160],
                    })

    if not skill_md.exists():
        findings.append({"severity": "medium", "label": "no SKILL.md at root",
                         "file": ".", "line": None})
    else:
        for key in ("name", "description"):
            if key not in frontmatter:
                findings.append({"severity": "low",
                                 "label": f"frontmatter missing {key}",
                                 "file": "SKILL.md", "line": None})

    order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: (order[f["severity"]], f["file"], f["line"] or 0))
    severities = {f["severity"] for f in findings}
    verdict = ("Red" if "high" in severities
               else "Yellow" if severities else "Green")
    return {
        "verdict": verdict,
        "skill": frontmatter.get("name") or root.name,
        "description": frontmatter.get("description", ""),
        "file_count": len(files),
        "total_bytes": sum(p.stat().st_size for p in files),
        "file_types": dict(suffixes.most_common()),
        "referenced_hosts": dict(hosts.most_common()),
        "findings": findings,
    }


def render(report: dict) -> str:
    lines = [
        f"# skill-audit: {report['skill']}",
        "",
        report["description"] or "(no description in frontmatter)",
        "",
        f"Verdict: **{report['verdict']}** — "
        + {"Green": "nothing risky found; it only does what it says.",
           "Yellow": "something deserves a closer look before running it.",
           "Red": "risky behavior found; do not run it as-is."}[report["verdict"]],
        "",
        f"- files: {report['file_count']} ({report['total_bytes']} bytes)",
        "- types: " + (", ".join(f"{k} x{v}" for k, v in
                                  report["file_types"].items()) or "none"),
        "- hosts referenced: " + (", ".join(report["referenced_hosts"]) or "none"),
        "",
        "## Findings",
        "",
    ]
    if not report["findings"]:
        lines.append("No tripwire patterns matched. Read it anyway.")
    for f in report["findings"]:
        where = f["file"] + (f":{f['line']}" if f["line"] else "")
        lines.append(f"- [{f['severity']}] {f['label']} — {where}")
        if f.get("excerpt"):
            lines.append(f"  `{f['excerpt']}`")
    lines += ["", "A finding is a prompt to read, not proof of malice;",
              "a clean report is not proof of safety."]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("path", type=Path, help="skill folder to audit")
    parser.add_argument("--json", action="store_true", help="emit JSON")
    args = parser.parse_args(argv)
    if not args.path.is_dir():
        parser.error(f"not a directory: {args.path}")
    report = audit(args.path)
    print(json.dumps(report, indent=2, ensure_ascii=False)
          if args.json else render(report))
    return 1 if any(f["severity"] == "high" for f in report["findings"]) else 0


if __name__ == "__main__":
    sys.exit(main())
