#!/usr/bin/env python3
"""
secret_scan.py
A simple Python CLI tool to scan files/directories for likely hardcoded secrets.

- Accepts a file or directory path
- Uses regex to detect common secret patterns
- Outputs a report with: filename, line number, rule, matched string
- Includes logging + argparse CLI
"""

from __future__ import annotations

import argparse
import logging
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, List, Optional, Pattern, Tuple


# ----------------------------
# Detection Rules (Regex)
# ----------------------------
@dataclass(frozen=True)
class Rule:
    name: str
    pattern: Pattern[str]
    severity: str = "MEDIUM"
    # If True, show only a redacted version of the match by default
    redact_by_default: bool = True


def compile_rules() -> List[Rule]:
    """
    Patterns inspired by/common to the regextokens repo.
    Includes 5+ token patterns + private keys + generic password assignment.
    """

    rules: List[Rule] = [
        # GitHub tokens (regextokens-style)
        Rule(
            name="GitHub PAT (classic) ghp_",
            pattern=re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),
            severity="HIGH",
        ),
        Rule(
            name="GitHub OAuth token gho_",
            pattern=re.compile(r"\bgho_[A-Za-z0-9]{36}\b"),
            severity="HIGH",
        ),
        Rule(
            name="GitHub fine-grained PAT github_pat_",
            pattern=re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
            severity="HIGH",
        ),

        # Slack tokens (regextokens-style)
        Rule(
            name="Slack token xox[baprs]-",
            pattern=re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
            severity="HIGH",
        ),

        # Google API key (common regextokens entry)
        Rule(
            name="Google API key (AIza...)",
            pattern=re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
            severity="HIGH",
        ),

        # AWS Access Key ID (common pattern)
        Rule(
            name="AWS Access Key ID",
            pattern=re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
            severity="HIGH",
        ),

        # OpenAI keys (regextokens-style: sk- and newer prefixes exist; keep this simple)
        Rule(
            name="OpenAI API key sk-",
            pattern=re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
            severity="HIGH",
        ),

        # Private keys (PEM blocks)
        Rule(
            name="Private key block (BEGIN ... PRIVATE KEY)",
            pattern=re.compile(
                r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |)?PRIVATE KEY-----"
            ),
            severity="CRITICAL",
            redact_by_default=False,  # block headers are fine to show
        ),

        # Generic "password=" / "passwd:" / "pwd:" assignments (best-effort)
        Rule(
            name="Hardcoded password assignment",
            pattern=re.compile(
                r"""(?ix)
                \b(password|passwd|pwd)\b
                \s*[:=]\s*
                (["'])(?P<val>[^"'\r\n]{4,})\2
                """
            ),
            severity="MEDIUM",
        ),
    ]

    return rules


# ----------------------------
# Scanning + Reporting
# ----------------------------
@dataclass
class Finding:
    file: str
    line: int
    rule: str
    severity: str
    match: str
    line_text: str


TEXT_EXT_ALLOWLIST = {
    ".py", ".js", ".ts", ".java", ".kt", ".cs", ".go", ".rb", ".php",
    ".env", ".txt", ".md", ".json", ".yaml", ".yml", ".toml", ".ini",
    ".cfg", ".conf", ".xml", ".html", ".css", ".sh", ".bat", ".ps1",
}


def is_probably_text_file(path: Path) -> bool:
    # Heuristic: allow known text-ish extensions; also allow no extension (like ".env")
    if path.suffix.lower() in TEXT_EXT_ALLOWLIST:
        return True
    if path.suffix == "" and path.name.startswith("."):
        return True
    return False


def iter_target_files(root: Path, recursive: bool) -> Iterator[Path]:
    if root.is_file():
        yield root
        return

    if not root.is_dir():
        return

    if recursive:
        for p in root.rglob("*"):
            if p.is_file():
                yield p
    else:
        for p in root.glob("*"):
            if p.is_file():
                yield p


def redact_match(m: str, keep: int = 6) -> str:
    if len(m) <= keep:
        return "*" * len(m)
    return m[:keep] + "*" * (len(m) - keep)


def scan_file(
    path: Path,
    rules: List[Rule],
    show_full: bool,
    max_file_kb: int,
    logger: logging.Logger,
) -> List[Finding]:
    findings: List[Finding] = []

    try:
        size_kb = path.stat().st_size / 1024
        if size_kb > max_file_kb:
            logger.debug("Skipping %s (%.1f KB > %d KB)", path, size_kb, max_file_kb)
            return findings

        # Skip likely-binary files by extension heuristic
        if not is_probably_text_file(path):
            logger.debug("Skipping %s (extension not in allowlist)", path)
            return findings

        with path.open("r", encoding="utf-8", errors="replace") as f:
            for idx, line in enumerate(f, start=1):
                # For each line, apply all rules
                for rule in rules:
                    for match in rule.pattern.finditer(line):
                        raw = match.group(0)

                        if show_full:
                            shown = raw
                        else:
                            # For rules that don't need redaction (like key block headers), show raw
                            if not rule.redact_by_default:
                                shown = raw
                            else:
                                shown = redact_match(raw)

                        findings.append(
                            Finding(
                                file=str(path),
                                line=idx,
                                rule=rule.name,
                                severity=rule.severity,
                                match=shown,
                                line_text=line.rstrip("\n"),
                            )
                        )

    except (OSError, UnicodeError) as e:
        logger.warning("Could not read %s: %s", path, e)

    return findings


def print_report(findings: List[Finding], output_format: str) -> None:
    if output_format == "text":
        if not findings:
            print("No secrets found.")
            return

        print(f"Findings: {len(findings)}")
        print("-" * 80)
        for f in findings:
            print(f"[{f.severity}] {f.file}:{f.line} | {f.rule} | {f.match}")
        return

    if output_format == "csv":
        # minimal CSV without external deps
        print("severity,file,line,rule,match")
        for f in findings:
            # naive CSV escaping
            def esc(s: str) -> str:
                s = s.replace('"', '""')
                return f'"{s}"'
            print(",".join([
                esc(f.severity),
                esc(f.file),
                str(f.line),
                esc(f.rule),
                esc(f.match),
            ]))
        return

    if output_format == "json":
        import json
        payload = [
            {
                "severity": f.severity,
                "file": f.file,
                "line": f.line,
                "rule": f.rule,
                "match": f.match,
            }
            for f in findings
        ]
        print(json.dumps(payload, indent=2))
        return

    raise ValueError(f"Unknown output format: {output_format}")


# ----------------------------
# CLI
# ----------------------------
def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="secret_scan",
        description="Scan files/directories for likely hardcoded secrets (regex-based).",
    )
    p.add_argument(
        "path",
        help="File or directory to scan",
    )
    p.add_argument(
        "-r", "--recursive",
        action="store_true",
        help="Recurse into subdirectories when scanning a directory",
    )
    p.add_argument(
        "--format",
        choices=["text", "csv", "json"],
        default="text",
        help="Output format (default: text)",
    )
    p.add_argument(
        "--show-full",
        action="store_true",
        help="Show full matched secret (DANGEROUS). Default redacts most matches.",
    )
    p.add_argument(
        "--max-file-kb",
        type=int,
        default=2048,
        help="Skip files larger than this size in KB (default: 2048 KB)",
    )
    p.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        default="WARNING",
        help="Logging level (default: WARNING)",
    )
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(levelname)s: %(message)s",
    )
    logger = logging.getLogger("secret_scan")

    target = Path(args.path).expanduser().resolve()
    if not target.exists():
        logger.error("Path does not exist: %s", target)
        return 2

    rules = compile_rules()
    all_findings: List[Finding] = []

    for fpath in iter_target_files(target, args.recursive):
        file_findings = scan_file(
            fpath, rules, args.show_full, args.max_file_kb, logger
        )
        all_findings.extend(file_findings)

    # Sort findings for stable output
    all_findings.sort(key=lambda x: (x.file, x.line, x.severity, x.rule))

    print_report(all_findings, args.format)

    # Exit code: 0 = none found, 1 = findings found
    return 1 if all_findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
