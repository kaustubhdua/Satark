#!/usr/bin/env python3
"""Fail if an external Wazuh runtime, SDK, package or deployment service returns.

FIRSTLIGHT is implemented by the first-party native sensor. Parsing historical
Wazuh-shaped evidence is a data-compatibility feature, not a runtime dependency;
the check therefore targets imports, packages, service images, environment
secrets and remote Wazuh endpoints rather than the word in evidence schemas.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN = re.compile(
    r"""(?ix)
    ^\s*(?:from\s+wazuh\b|import\s+wazuh\b)
    | ^\s*wazuh(?:[-_.][a-z0-9_.-]+)?(?:\[[^\]]+\])?\s*(?:[<>=!~]|$)
    | \b(?:image|container_name)\s*:\s*["']?wazuh(?:[-/_.:]|$)
    | \bWAZUH_[A-Z0-9_]+\b
    | https?://[^\s"'<>]*wazuh
    """
)
EXEMPT = {"scripts/check_no_wazuh_runtime.py", "tests/test_check_no_wazuh_runtime.py"}
EXEMPT_PREFIXES = ("docs/", "migrations/versions/", "web/node_modules/", ".git/", "release-gate/")
SCANNED_SUFFIXES = {
    ".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".json", ".yml", ".yaml", ".toml", ".txt", ".sh", ".service", ".timer",
    ".socket", ".kt", ".kts", ".gradle", ".xml", ".env", ".example", ".cfg", ".ini", ".conf", ".css", ".html", ".md",
}
SCANNED_NAMES = {"Dockerfile", "Caddyfile"}


def tracked_files(root: Path) -> list[str]:
    result = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True)
    return [item.decode() for item in result.stdout.split(b"\\0") if item]


def find_violations(root: Path = ROOT, files: list[str] | None = None) -> list[str]:
    violations = []
    for name in files if files is not None else tracked_files(root):
        if name in EXEMPT or name.startswith(EXEMPT_PREFIXES):
            continue
        path = root / name
        if path.suffix.lower() not in SCANNED_SUFFIXES and path.name not in SCANNED_NAMES and not path.name.startswith("Dockerfile"):
            continue
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for number, line in enumerate(content.splitlines(), 1):
            if FORBIDDEN.search(line):
                violations.append(f"{name}:{number}: {line.strip()[:120]}")
    return violations


def main() -> int:
    violations = find_violations()
    for item in violations:
        print(item, file=sys.stderr)
    if violations:
        print(f"{len(violations)} forbidden external runtime reference(s) found.", file=sys.stderr)
        return 1
    print("PASS: no external Wazuh SDK, package, service, environment secret or endpoint dependency.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
