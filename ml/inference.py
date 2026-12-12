"""Python inference for SATARK's currently approved advisory models.

The active set includes URL-hostname, short-message, email and PDF-structure advisory models. Image learned scoring
abstains until its training-data provenance and licence gates are satisfied. Every abstention is no signal, never a
safe verdict.
"""
from __future__ import annotations

import json
import math
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from ml import train_message_model as _message
from ml import train_url_model as _url
from ml import train_pdf_v2 as _pdf

MODEL_DIR = Path(__file__).resolve().parent / "models"
EMAIL_MIN_CHARS = 300
_FILES = {"url": "url-host-v3.json", "message": "message-v2.json", "email": "email-v2.json", "pdf": "pdf-v2.json"}


@lru_cache(maxsize=None)
def load_model(kind: str) -> dict[str, Any]:
    return json.loads((MODEL_DIR / _FILES[kind]).read_text(encoding="utf-8"))


def model_versions() -> dict[str, str]:
    """Return identifiers for the four active learned models."""
    return {kind: load_model(kind)["name"] for kind in _FILES}


def _decide(model: dict[str, Any], tokens, kind: str) -> dict[str, Any]:
    score = model["bias"] + sum(model["weights"].get(t, 0.0) for t in tokens)
    band = "high" if score >= model["thresholds"]["high"] else "elevated" if score >= model["thresholds"]["elevated"] else "low"
    return {"score": score, "band": band, "model": kind, "version": model["name"]}


def score_host(raw_host: str | None) -> dict[str, Any] | None:
    host = str(raw_host or "").lower().removeprefix("www.").rstrip(".")
    if not re.fullmatch(r"[a-z0-9._-]+", host) or len(host) > 253:
        return None
    labels = host.split(".")
    if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") for label in labels):
        return None
    return _decide(load_model("url"), _url.feature_tokens(_url.doc(host)), "url")


def score_message(raw_text: str | None) -> dict[str, Any] | None:
    """Score short SMS-like text with UCI-only weights and longer text with the email model."""
    stripped = str(raw_text or "").strip()
    if not stripped:
        return None
    kind = "email" if len(stripped) >= EMAIL_MIN_CHARS else "message"
    model = load_model(kind)
    return _decide(model, _message.feature_tokens(stripped[: model.get("max_chars", 3000)]), kind)


def score_pdf(stats: dict[str, Any]) -> dict[str, Any] | None:
    model = load_model("pdf")
    try:
        values = [stats[name] for name in model["feature_names"]]
        if any(isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value)
               for value in values):
            return None
        score = _pdf.score_gbdt_json(model, [float(value) for value in values])
    except (KeyError, TypeError, ValueError, OverflowError):
        return None
    band = "high" if score >= model["thresholds"]["high"] else "elevated" if score >= model["thresholds"]["elevated"] else "low"
    return {"score": score, "band": band, "model": "pdf", "version": model["name"]}


def score_image(_stats: dict[str, Any]) -> None:
    """No image model is shipped pending licensed provenance and source-held-out validation."""
    return None
