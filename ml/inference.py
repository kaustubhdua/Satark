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

from ml import train_image_model as _image
from ml import train_message_model as _message
from ml import train_pdf_v2 as _pdf
from ml import train_url_model as _url

MODEL_DIR = Path(__file__).resolve().parent / "models"
EMAIL_MIN_CHARS = 300  # shorter text -> SMS model, longer -> e-mail model (same rule as the browser)
_FILES = {"url": "url-host-v2.json", "message": "message-v1.json", "email": "email-v2.json",
          "pdf": "pdf-v2.json", "image": "image-v1.json"}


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


def score_host(raw_host: str | None) -> dict[str, Any] | None:
    host = str(raw_host or "").lower()
    if host.endswith("."):
        host = host[:-1]
    if host.startswith("www."):
        host = host[4:]
    if not host or len(host) > 253 or not re.fullmatch(r"[a-z0-9._-]+", host, flags=re.ASCII):
        return None
    return _decide(load_model("url"), _url.feature_tokens(_url.doc(host)), "url")


def score_message(text: str | None) -> dict[str, Any] | None:
    value = str(text or "")
    if not value.strip():
        return None
    if len(value.strip()) >= EMAIL_MIN_CHARS:
        model = load_model("email")
        return _decide(model, _message.feature_tokens(value.strip()[: model["max_chars"]]), "email")
    return _decide(load_model("message"), _message.feature_tokens(value), "message")


def score_pdf(stats: dict[str, Any]) -> dict[str, Any] | None:
    """Score structural PDF statistics with the v2 gradient-boosted trees (same rule as the browser)."""
    model = load_model("pdf")
    if not isinstance(stats, dict):
        return None
    features = []
    for name in model["feature_names"]:
        value = stats.get(name)
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value or value in (float("inf"), float("-inf")):
            return None
        features.append(value)
    score = _pdf.score_gbdt_json(model, features)
    band = "high" if score >= model["thresholds"]["high"] else "elevated" if score >= model["thresholds"]["elevated"] else "low"
    return {"score": score, "band": band, "model": "pdf", "version": model["name"]}


_IMAGE_KEYS = ("width", "height", "elaMean", "elaStd", "elaHighRatio", "lapMean", "lapStd", "flatRatio", "satMean")


def score_image(stats: dict[str, Any]) -> dict[str, Any] | None:
    try:
        w, h, em, es, eh, lm, ls, fr, sm = (stats[k] for k in _IMAGE_KEYS)
        ok = (not isinstance(w, bool) and isinstance(w, int)
              and not isinstance(h, bool) and isinstance(h, int)
              and w >= 1 and h >= 1 and w * h <= 40_000_000
              and all(not isinstance(v, bool) and isinstance(v, (int, float))
                      and v == v and lo <= v <= hi for v, lo, hi in (
                          (em, 0, 255), (es, 0, 255), (eh, 0, 1),
                          (lm, 0, 1020), (ls, 0, 1020), (fr, 0, 1), (sm, 0, 1))))
        if not ok:
            return None
        tokens = _image.extract_image_tokens(w, h, em, es, eh, lm, ls, fr, sm)
    except (KeyError, TypeError, ValueError):
        return None
    return _decide(load_model("image"), tokens, "image") if tokens else None
