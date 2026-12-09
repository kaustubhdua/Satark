#!/usr/bin/env python3
"""Fail if the active runtime, dependencies, deployment config or UI reference Wazuh.

FIRSTLIGHT is first-party. Historical migration notes and engineering audit
records under docs/ may mention Wazuh; code, manifests, containers, workflows,
environment examples and web/Android sources may not. This file is exempt.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PATTERN = re.compile(r"wazuh", re.IGNORECASE)
EXEMPT = {
    "scripts/check_no_wazuh_runtime.py",
    "tests/test_check_no_wazuh_runtime.py",
}
EXEMPT_PREFIXES = ("docs/", "migrations/versions/", "web/node_modules/", ".git/", "release-gate/")
SCANNED_SUFFIXES = {
    ".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".json", ".yml", ".yaml", ".toml", ".txt", ".sh", ".service", ".timer",
    ".socket", ".kt", ".kts", ".gradle", ".xml", ".env", ".example", ".cfg", ".ini", ".conf", ".css", ".html", ".md",
}
SCANNED_NAMES = {"Dockerfile", "Caddyfile"}


def tracked_files(root: Path) -> list[str]:
    result = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True)
    return [item.decode() for item in result.stdout.split(b"\0") if item]


def find_violations(root: Path = ROOT, files: list[str] | None = None) -> list[str]:
    violations = []
    for name in files if files is not None else tracked_files(root):
        if name in EXEMPT or name.startswith(EXEMPT_PREFIXES):
            continue
        path = root / name
        if path.suffix.lower() not in SCANNED_SUFFIXES and path.name not in SCANNED_NAMES and not path.name.startswith("Dockerfile"):
            continue
        if name.startswith("web/tests/fixtures/") and path.suffix == ".json":
            pass  # fixtures are scanned too
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if PATTERN.search(line) and "check_no_wazuh_runtime" not in line:
                violations.append(f"{name}:{number}: {line.strip()[:120]}")
    return violations


def main() -> int:
    violations = find_violations()
    for item in violations:
        print(item, file=sys.stderr)
    if violations:
        print(f"{len(violations)} Wazuh reference(s) in active runtime, deployment or UI files.", file=sys.stderr)
        return 1
    print("No Wazuh references in the active runtime, manifests, deployment configuration or UI.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
