"""The hosted API deploys to Vercel from the repository root; keep its configuration honest."""
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_pyproject_dependencies_match_the_api_requirements_exactly():
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    requirements = [line.strip() for line in (ROOT / "firstlight-api-requirements.txt").read_text(encoding="utf-8").splitlines()
                    if line.strip() and not line.strip().startswith("#")]
    assert pyproject["project"]["dependencies"] == requirements
    assert pyproject["tool"]["vercel"]["entrypoint"] == "firstlight_api:app"
    assert not (ROOT / "requirements.txt").exists(), "one dependency file at the root, so Vercel cannot pick the wrong one"


def test_no_vercel_json_at_the_repository_root():
    # The website project builds from web/ and must only ever read web/vercel.json. A root vercel.json (once used for
    # the API) was picked up by a website deployment and turned it into a FastAPI build. The API project keeps its
    # framework (FastAPI) and region (sin1) in its own Vercel project settings instead.
    assert not (ROOT / "vercel.json").exists()
    assert (ROOT / "web" / "vercel.json").exists()
