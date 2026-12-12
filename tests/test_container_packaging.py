"""Verify every Dockerfile.firstlight-* copies all transitive local Python imports."""
from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCAL_MODULES = {p.stem for p in ROOT.glob("*.py")}


def _local_imports(module_name: str, seen: set[str] | None = None) -> set[str]:
    if seen is None:
        seen = set()
    if module_name in seen:
        return seen
    seen.add(module_name)
    path = ROOT / f"{module_name}.py"
    if not path.is_file():
        return seen
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top in LOCAL_MODULES:
                    _local_imports(top, seen)
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".", 1)[0]
            if top in LOCAL_MODULES:
                _local_imports(top, seen)
    return seen


def _copied_modules(dockerfile: Path) -> set[str]:
    copied = set()
    for line in dockerfile.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^\s*COPY\s+([^\s]+)\s+", line)
        if not m:
            continue
        src = m.group(1)
        if src.endswith(".py") and "/" not in src:
            copied.add(Path(src).stem)
    return copied


class ContainerPackagingTests(unittest.TestCase):
    def test_firstlight_dockerfiles_copy_all_transitive_local_imports(self) -> None:
        targets = {
            "Dockerfile.firstlight-api": "firstlight_api",
            "Dockerfile.firstlight-investigation-worker": "firstlight_investigation_worker",
        }
        for df_name, entry_mod in targets.items():
            copied = _copied_modules(ROOT / df_name)
            required = _local_imports(entry_mod)
            missing = sorted(required - copied)
            self.assertEqual(missing, [], f"{df_name} is missing COPY for local modules: {missing}")


if __name__ == "__main__":
    unittest.main()
