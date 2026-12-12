"""Python inference for SATARK's trained advisory models.

Same weights and thresholds as the browser (web/src/lib/learned-models.mjs). Every function returns None when the
input cannot be scored; callers must treat None as "no signal", never as "safe". Scores are advisory only.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from ml import train_pdf_v2 as _pdf

MODEL_DIR = Path(__file__).resolve().parent / "models"
EMAIL_MIN_CHARS = 300  # shorter text -> SMS model, longer -> e-mail model (same rule as the browser)
_FILES = {"email": "email-v2.json", "pdf": "pdf-v2.json"}


@lru_cache(maxsize=None)
def load_model(kind: str) -> dict[str, Any]:
    return json.loads((MODEL_DIR / _FILES[kind]).read_text(encoding="utf-8"))


def model_versions() -> dict[str, str]:
    """Identifier of each shipped model, e.g. {"url": "satark-url-host-v1", ...}."""
    return {kind: load_model(kind)["name"] for kind in _FILES}


def _decide(model: dict[str, Any], tokens, kind: str) -> dict[str, Any]:
    score = model["bias"] + sum(model["weights"].get(t, 0.0) for t in tokens)
    band = "high" if score >= model["thresholds"]["high"] else "elevated" if score >= model["thresholds"]["elevated"] else "low"
    return {"score": score, "band": band, "model": kind, "version": model["name"]}


def score_host(_raw_host: str) -> None:
    """No URL model is shipped pending rights-cleared, UCI-only candidate validation."""
    return None

def score_message(raw_text: str) -> None:
    """Short-message scoring is withheld until the UCI-only candidate is promoted."""
    value = str(raw_text or "")
    if len(value.strip()) >= 300:
        return score_email(value[:3000])
    return Nonee