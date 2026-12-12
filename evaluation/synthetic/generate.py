"""Deterministic SYNTHETIC stress sets for the URL-host and short-message models.

These strings are written by the SATARK maintainers from templates. They are not real phishing or
real benign traffic. They exist to probe how the shipped models behave on specific, nameable
patterns (typosquatting, long subdomain chains, parcel-fee scams, ordinary chatter) and to catch
regressions. A score on them is NOT an accuracy estimate: the real-world held-out metrics are in
each model's `metrics` block, and synthetic results must never be mixed into them or quoted as
field performance. Domain labels are invented words, so a collision with a real site is incidental.
"""
from __future__ import annotations

import random

SEED = 20261212
_SYLLABLES = ("ka", "ro", "mi", "tel", "vo", "lun", "sa", "dre", "pol", "ni", "bar", "qui", "zen", "mar", "ton", "fe", "gal", "wi")
_BRANDS = ("paypal", "amazon", "netflix", "microsoft", "apple", "hdfc", "sbi", "dhl", "fedex", "instagram")
_BAD_TLDS = ("top", "xyz", "click", "shop", "icu", "live")
_GOOD_TLDS = ("com", "org", "net", "in", "co.uk", "edu")


def _word(rng: random.Random, parts: int = 3) -> str:
    return "".join(rng.choice(_SYLLABLES) for _ in range(parts))


def _typo(rng: random.Random, brand: str) -> str:
    swaps = {"a": "4", "o": "0", "l": "1", "i": "1", "e": "3"}
    chars = list(brand)
    positions = [i for i, c in enumerate(chars) if c in swaps]
    if positions:
        pos = rng.choice(positions)
        chars[pos] = swaps[chars[pos]]
    return "".join(chars)


def url_hosts(count: int = 120) -> list[dict]:
    rng = random.Random(SEED)
    rows = []
    for index in range(count):
        brand = rng.choice(_BRANDS)
        patterns = [
            ("typosquat", f"{_typo(rng, brand)}-secure-login.{_word(rng)}.{rng.choice(_BAD_TLDS)}"),
            ("subdomain-chain", f"{brand}.com.account-verify.{_word(rng)}.{rng.choice(_BAD_TLDS)}"),
            ("hyphen-stuffing", f"{brand}-{_word(rng, 2)}-update-billing-{_word(rng, 2)}.{rng.choice(_BAD_TLDS)}"),
        ]
        category, host = patterns[index % len(patterns)]
        rows.append({"id": f"u-bad-{index}", "kind": "url", "label": "malicious-style", "category": category, "text": host})
        benign = [
            ("company", f"www.{_word(rng)}.{rng.choice(_GOOD_TLDS)}"),
            ("docs", f"docs.{_word(rng)}.{rng.choice(_GOOD_TLDS)}"),
            ("shop", f"shop.{_word(rng, 2)}-{_word(rng, 2)}.{rng.choice(_GOOD_TLDS)}"),
        ]
        category, host = benign[index % len(benign)]
        rows.append({"id": f"u-ok-{index}", "kind": "url", "label": "benign-style", "category": category, "text": host})
    return rows


_SCAM = (
    ("parcel-fee", "Your parcel {n} is held at the depot. Pay the {amount} redelivery fee at {host} within 24 hours or it will be returned."),
    ("bank-kyc", "Dear customer your {brand} account will be blocked today. Update your KYC now at {host} to avoid suspension."),
    ("prize", "Congratulations! You have won a {amount} gift card. Claim your reward now: {host} reply STOP to opt out."),
)
_ORDINARY = (
    ("meeting", "Running ten minutes late, start without me and I will join the call from the car."),
    ("grocery", "Can you pick up milk, bread and eggs on your way home? I will cook dinner at {n}."),
    ("plans", "Saturday works for me. Shall we meet near the station at {n} and walk to the market?"),
)


def messages(count: int = 90) -> list[dict]:
    rng = random.Random(SEED + 1)
    rows = []
    for index in range(count):
        brand = rng.choice(_BRANDS)
        host = f"{_word(rng)}-{rng.choice(('pay', 'help', 'claim'))}.{rng.choice(_BAD_TLDS)}"
        category, template = _SCAM[index % len(_SCAM)]
        text = template.format(n=rng.randint(1000, 9999), amount=rng.choice(("Rs 49", "$2.99", "Rs 150")), host=host, brand=brand.upper())
        rows.append({"id": f"m-bad-{index}", "kind": "message", "label": "malicious-style", "category": category, "text": text})
        category, template = _ORDINARY[index % len(_ORDINARY)]
        rows.append({"id": f"m-ok-{index}", "kind": "message", "label": "benign-style", "category": category,
                     "text": template.format(n=rng.choice(("6", "7", "8", "9")))})
    return rows


def all_rows() -> list[dict]:
    return url_hosts() + messages()
