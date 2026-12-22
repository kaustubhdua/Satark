"""Guard for Dependabot alert GHSA-rr9w-vmjp-9cg9 (CVE-2026-137940).

Pillow up to and including 13.0.0 can crash the process (SIGFPE) when ImageMath divides or takes the modulo of
INT32_MIN by -1, which a crafted 32-bit TIFF can supply. No fixed Pillow has been released. SATARK only uses Pillow
in offline ML scripts and tests (Image.open / convert / resize / save) and never ImageMath, so the vulnerable code is
not reachable. This test keeps it that way until ml/requirements.txt pins a fixed Pillow; remove it then, together
with the pip-audit exception in .github/workflows/security-audit.yml.
"""
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKIP_DIRS = {".git", "node_modules", ".next", ".venv", "venv", ".work", "__pycache__", "build", "dist"}
SCANNED_SUFFIXES = {".py", ".ipynb"}
IMAGEMATH = re.compile(r"\bImageMath\b")


def find_imagemath_uses(root: Path, exclude: frozenset = frozenset()) -> list:
    """Return the repository-relative paths of Python sources and notebooks that mention Pillow's ImageMath."""
    found = []
    for path in root.rglob("*"):
        if path.suffix not in SCANNED_SUFFIXES or not path.is_file():
            continue
        relative = path.relative_to(root)
        if SKIP_DIRS.intersection(relative.parts) or path.resolve() in exclude:
            continue
        if IMAGEMATH.search(path.read_text(encoding="utf-8", errors="ignore")):
            found.append(relative.as_posix())
    return sorted(found)


class PillowImageMathGuardTest(unittest.TestCase):
    def test_repository_does_not_use_pillow_imagemath(self):
        uses = find_imagemath_uses(ROOT, exclude=frozenset({Path(__file__).resolve()}))
        self.assertEqual(
            uses,
            [],
            "Pillow's ImageMath is affected by CVE-2026-137940 and has no fixed release; do not use it: "
            + ", ".join(uses),
        )

    def test_guard_detects_imagemath_in_scripts_and_notebooks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ml").mkdir()
            (root / "ml" / "bad.py").write_text("from PIL import Image, ImageMath\n", encoding="utf-8")
            (root / "notes.ipynb").write_text('{"cells": [{"source": ["ImageMath.lambda_eval(f)"]}]}', encoding="utf-8")
            (root / "ml" / "fine.py").write_text("from PIL import Image\n", encoding="utf-8")
            (root / "node_modules").mkdir()
            (root / "node_modules" / "vendored.py").write_text("import ImageMath\n", encoding="utf-8")
            self.assertEqual(find_imagemath_uses(root), ["ml/bad.py", "notes.ipynb"])


if __name__ == "__main__":
    unittest.main()
