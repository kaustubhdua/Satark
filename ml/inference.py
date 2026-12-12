"""Python inference for SATARK's currently approved advisory models.

The active set is intentionally small: email wording and PDF structure. URL, image and short-message learned
scores abstain until their training-data provenance and licence gates are satisfied. Every abstention is no signal,
never a safe verdict.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from ml import train_message_model as _message
from ml import train_pdf_v2 as _pdf

MODEL_DIR = Path(__file__).resolve().parent / "models"
EMAIL_MIN_CHARS = 300
_FILES = {"email": "email-v2.json", "pdf": "pdf-v2.json"}
_PDF_KEYS = (
    "pdfsizeKb", "pages", "isEncrypted", "obj", "endobj", "stream", "endstream", "xref", "trailer",
    "startxref", "objstm", "js", "javascript", "aa", "openaction", "acroform", "jbig2", "richmedia",
    "launch", "embeddedfile", "xfa",
)


@lru_cache(maxsize=None)
def load_model(kind: str) -> dict[str, Any]:
    return json.loads((MODEL_DIR / _FILES[kind]).read_text(encoding="utf-8"))


def model_versions() -> dict[str, str]:
    """Return identifiers for the two active learned models."""
    return {kind: load_model(kind)["name"] for kind in _FILES}


def _decide(model: dict[str, Any], tokens, kind: str) -> dict[str, Any]:
    score = model["bias"] + sum(model["weights"].get(t, 0.0) for t in tokens)
    band = "high" if score >= model["thresholds"]["high"] else "elevated" if score >= model["thresholds"]["elevated"] else "low"
    return {"score": score, "band": band, "model": kind, "version": model["name"]}


def score_host(_raw_host: str | None) -> None:
    """No URL model is shipped pending rights-cleared, UCI-only candidate validation."""
    return None


def score_message(raw_text: str | None) -> dict[str, Any] | None:
    """Only email-length text is scored; short-message weights await UCI-only retraining."""
    value = str(raw_text or "")
    stripped = value.strip()
    if len(stripped) < EMAIL_MIN_CHARS:
        return None
    model = load_model("email")
    return _decide(model, _message.feature_tokens(stripped[: model["max_chars"]]), "email")


def score_pdf(stats: dict[str, Any]) -> dict[str, Any] | None:
    try:
        tokens = _pdf.pdf_tokens_from_features(*(stats[k] for k in _PDF_KEYS))
    except (KeyError, TypeError, ValueError):
        return None
    return _decide(load_model("pdf"), tokens, "pdf") if tokens else None


def score_image(_stats: dict[str, Any]) -> None:
    """No image model is shipped pending licensed provenance and source-held-out validation."""
    return None
