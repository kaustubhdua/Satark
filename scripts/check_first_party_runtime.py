#!/usr/bin/env python3
"""Fail if the active SATARK/FIRSTLIGHT runtime regains a retired third-party SIEM dependency.

The deterministic investigation engine retains a narrowly scoped compatibility
parser for historical imported source-event evidence. That parser is not a
runtime connector, client, service, worker, deployment dependency or UI claim.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNTIME_FILES = [
    "requirements.txt",
    "firstlight-api-requirements.txt",
    "requirements-dev.txt",
    "pyproject.toml",
    "Pipfile",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "web/package.json",
    "web/package-lock.json",
    ".env.example",
    "deploy/production.env.example",
    "firstlight_api.py",
    "firstlight_response_api.py",
    "firstlight_native_api.py",
    "firstlight_native_agent.py",
    "firstlight_investigation_worker.py",
    "satark_backend.py",
    "docker-compose.local.yml",
    "docker-compose.production.yml",
    "Dockerfile.firstlight-api",
    "Dockerfile.firstlight-investigation-worker",
]
RUNTIME_DIRS = [
    ".github/workflows",
    "integrations",
    "deploy/firstlight",
    "web/src",
]
# Historical evidence compatibility only; no network/client/deployment imports.
LEGACY_PARSER_ALLOWLIST = {
    "firstlight_engine.py",
    "firstlight_rules.py",
    "web/src/lib/firstlight-engine.mjs",
}
FORBIDDEN_PATHS = [
    "firstlight_wazuh.py",
    "firstlight_wazuh.py",
    "firstlight_wazuh_worker.py",
    "Dockerfile.firstlight-worker",
    "scripts/wazuh_indexer_standin.py",
    "scripts/check_wazuh_standin.py",
    "integrations/response_actions.py",
]

def main() -> int:
    errors: list[str] = []
    for relative in FORBIDDEN_PATHS:
        if (ROOT / relative).exists():
            errors.append(f"obsolete Wazuh runtime/tooling path exists: {relative}")

    candidates: set[Path] = set()
    for relative in RUNTIME_FILES:
        path = ROOT / relative
        if path.is_file():
            candidates.add(path)
    for relative in RUNTIME_DIRS:
        directory = ROOT / relative
        if directory.exists():
            candidates.update(path for path in directory.rglob("*") if path.is_file())
    for pattern in ("requirements*.txt", "Dockerfile*", "docker-compose*.yml", "docker-compose*.yaml"):
        candidates.update(path for path in ROOT.glob(pattern) if path.is_file())

    for path in sorted(candidates):
        relative = path.relative_to(ROOT).as_posix()
        if relative in LEGACY_PARSER_ALLOWLIST:
            continue
        try:
            content = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if re.search(r"wazuh", content, re.IGNORECASE):
            errors.append(f"active runtime reference found: {relative}")

    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print("PASS: no retired third-party SIEM runtime, dependency, deployment, worker, integration or active UI references.")
    print("NOTE: historical imported source-event severity compatibility remains in the allowlisted deterministic parser only.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
