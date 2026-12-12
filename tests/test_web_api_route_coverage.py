"""Every /api path the web app calls must be served by the backend, a Next route handler, or the
browser-only workspace, so no button or form can call an endpoint that does not exist."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / "web" / "src"
# Not SATARK endpoints: the optional local Ollama server's native chat API, and path prefixes assembled at runtime.
IGNORED = {"/api/chat", "/api"}


def _normalise(path: str) -> str:
    return re.sub(r"\{[^}/]*\}", "{}", path.split("?")[0].rstrip("/"))


def backend_routes() -> set[str]:
    routes, prefixes = set(), {""}
    for file in list(ROOT.glob("*.py")) + list((ROOT / "integrations").glob("*.py")):
        text = file.read_text(encoding="utf-8")
        for match in re.finditer(r"APIRouter\([^)]*prefix=[\"']([^\"']+)", text):
            prefixes.add(match.group(1))
        for match in re.finditer(r"@\w+\.(?:get|post|put|patch|delete)\(\s*[\"']([^\"']+)", text):
            routes.add(match.group(1))
    return {_normalise(prefix + route) for route in routes for prefix in prefixes}


def next_routes() -> set[str]:
    found = set()
    for handler in (WEB / "app" / "api").rglob("route.ts"):
        relative = "/api/" + "/".join(handler.relative_to(WEB / "app" / "api").parts[:-1])
        found.add(_normalise(relative))
    return found


def used_paths() -> dict[str, str]:
    used: dict[str, str] = {}
    for file in list(WEB.rglob("*.ts")) + list(WEB.rglob("*.tsx")) + list(WEB.rglob("*.mjs")):
        for match in re.finditer(r"[\'\"`](/api/[A-Za-z0-9_\-/${}.]*)", file.read_text(encoding="utf-8")):
            path = _normalise(re.sub(r"\$\{[^}]*\}", "{}", match.group(1)))
            used.setdefault(path, str(file.relative_to(ROOT)))
    return used


class WebApiRouteCoverageTests(unittest.TestCase):
    def test_every_called_api_path_exists_somewhere(self):
        served = backend_routes() | next_routes()
        catch_all = (WEB / "app" / "api" / "[...path]" / "route.ts").is_file()
        self.assertTrue(catch_all, "the proxy route is what forwards unlisted /api paths to the backend")
        patterns = [re.compile("^" + re.escape(route).replace(re.escape("{}"), "[^/]+") + "$") for route in served]
        missing = []
        for path, origin in sorted(used_paths().items()):
            if path in IGNORED or path.endswith("/"):
                continue
            concrete = path.replace("{}", "x")
            if not any(pattern.match(concrete) for pattern in patterns) and not any(
                    re.fullmatch(re.escape(route).replace(re.escape("{}"), "[^/]+"), concrete) for route in served):
                # Directory-style prefixes such as /api/auth are completed at runtime (e.g. /api/auth/mfa/status).
                if any(route.startswith(path + "/") for route in served):
                    continue
                missing.append(f"{path} (used in {origin})")
        self.assertEqual(missing, [], "web code calls API paths that nothing serves")


if __name__ == "__main__":
    unittest.main()
