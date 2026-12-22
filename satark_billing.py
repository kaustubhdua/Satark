"""SATARK billing core: plans and limits, webhook signature checking, and subscription state from payment events.

This module is pure logic with no database, network or framework code, so every rule can be tested without a gateway
account. It is NOT wired into satark_backend.py yet: wiring needs a database migration (docs/BILLING_DESIGN.md) that must
be tested against a staging PostgreSQL first. No price appears in this file; prices live in the gateway's plan records.

Gateway: Razorpay is the first adapter (recommended in docs/BILLING_DESIGN.md). The state machine does not depend on it.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field, replace
from typing import Mapping

# --------------------------------------------------------------------------------------------------------------------
# Plans and limits
# --------------------------------------------------------------------------------------------------------------------

UNLIMITED = None  # a limit of None means no limit


@dataclass(frozen=True)
class Plan:
    id: str
    name: str
    max_members: int | None
    max_cases: int | None
    max_evidence_mb: int | None
    features: frozenset[str] = field(default_factory=frozenset)


FEATURES = ("shared_cases", "firstlight", "audit_trail", "sealed_reports", "native_sensor", "live_response")

# Free workspaces are single-user and local-first; the team plan unlocks shared cases and FIRSTLIGHT.
# Live response stays off in every plan until the live Linux acceptance test passes (docs/OWNER_ACCEPTANCE_RUNBOOK.md).
DEFAULT_PLANS: dict[str, Plan] = {
    "free": Plan("free", "Free", max_members=1, max_cases=25, max_evidence_mb=50, features=frozenset()),
    "team": Plan("team", "Team workspace", max_members=25, max_cases=UNLIMITED, max_evidence_mb=5000,
                 features=frozenset({"shared_cases", "firstlight", "audit_trail", "sealed_reports", "native_sensor"})),
}


def plan_for(plan_id: str | None, catalog: Mapping[str, Plan] = DEFAULT_PLANS) -> Plan:
    """Unknown or missing plans fall back to the free plan, never to a paid one."""
    return catalog.get(plan_id or "", catalog["free"])


@dataclass(frozen=True)
class Usage:
    members: int = 0
    cases: int = 0
    evidence_mb: float = 0.0


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str = ""


def _within(limit: int | None, current: float, adding: float) -> bool:
    return limit is None or current + adding <= limit


def can_add_member(plan: Plan, usage: Usage) -> Decision:
    if _within(plan.max_members, usage.members, 1):
        return Decision(True)
    return Decision(False, f"The {plan.name} plan allows {plan.max_members} member(s).")


def can_create_case(plan: Plan, usage: Usage) -> Decision:
    if _within(plan.max_cases, usage.cases, 1):
        return Decision(True)
    return Decision(False, f"The {plan.name} plan allows {plan.max_cases} cases.")


def can_store_evidence(plan: Plan, usage: Usage, size_mb: float) -> Decision:
    if size_mb < 0:
        return Decision(False, "Invalid size.")
    if _within(plan.max_evidence_mb, usage.evidence_mb, size_mb):
        return Decision(True)
    return Decision(False, f"The {plan.name} plan allows {plan.max_evidence_mb} MB of evidence.")


def can_use(plan: Plan, feature: str) -> Decision:
    if feature not in FEATURES:
        return Decision(False, "Unknown feature.")
    if feature in plan.features:
        return Decision(True)
    return Decision(False, f"{feature.replace('_', ' ').capitalize()} is not part of the {plan.name} plan.")


# --------------------------------------------------------------------------------------------------------------------
# Subscription state
# --------------------------------------------------------------------------------------------------------------------

ACTIVE_STATUSES = frozenset({"active", "past_due"})  # past_due keeps access during the gateway's retry window
STATUSES = frozenset({"none", "pending", "active", "past_due", "paused", "canceled", "completed"})


@dataclass(frozen=True)
class Subscription:
    tenant_id: str
    status: str = "none"
    plan_id: str = "free"
    provider_subscription_id: str = ""
    current_period_end: int | None = None  # unix seconds
    last_event_at: int = 0  # unix seconds of the newest event applied, to ignore stale deliveries
    applied_event_ids: tuple[str, ...] = ()


def effective_plan_id(sub: Subscription, now: int, catalog: Mapping[str, Plan] = DEFAULT_PLANS) -> str:
    """The plan a workspace may use right now. Paid access needs an active status and an unexpired period."""
    if sub.status in ACTIVE_STATUSES and sub.plan_id in catalog:
        if sub.current_period_end is None or sub.current_period_end >= now or sub.status == "past_due":
            return sub.plan_id
    if sub.status == "canceled" and sub.current_period_end and sub.current_period_end >= now and sub.plan_id in catalog:
        return sub.plan_id  # cancelled at period end: keep access until the paid period finishes
    return "free"


# --------------------------------------------------------------------------------------------------------------------
# Razorpay adapter
# --------------------------------------------------------------------------------------------------------------------

MAX_WEBHOOK_BYTES = 256 * 1024


def verify_razorpay_signature(raw_body: bytes, signature: str | None, secret: str) -> bool:
    """HMAC-SHA256 of the RAW request body with the webhook secret, compared in constant time with X-Razorpay-Signature.

    The raw bytes must be checked before any JSON parsing (Razorpay docs, "Validate and Test Webhooks")."""
    if not secret or not isinstance(raw_body, (bytes, bytearray)) or len(raw_body) > MAX_WEBHOOK_BYTES:
        return False
    if not signature or len(signature) != 64 or any(c not in "0123456789abcdefABCDEF" for c in signature):
        return False
    expected = hmac.new(secret.encode("utf-8"), bytes(raw_body), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature.lower())


@dataclass(frozen=True)
class BillingEvent:
    event_id: str
    kind: str  # the gateway's event name, e.g. "subscription.charged"
    created_at: int
    tenant_id: str
    provider_subscription_id: str
    plan_id: str | None
    status: str | None  # the status this event implies, or None when it does not change status
    current_period_end: int | None


# Event name -> status it implies. Names not listed are ignored (safe default). Verify this list against the gateway's
# current docs when wiring (docs/BILLING_DESIGN.md).
_RAZORPAY_STATUS = {
    "subscription.authenticated": "pending",
    "subscription.pending": "past_due",
    "subscription.activated": "active",
    "subscription.charged": "active",
    "subscription.resumed": "active",
    "subscription.updated": None,
    "subscription.halted": "paused",
    "subscription.paused": "paused",
    "subscription.cancelled": "canceled",
    "subscription.completed": "completed",
}


def parse_razorpay_event(raw_body: bytes, event_id_header: str | None = None) -> BillingEvent | None:
    """Parse a signature-verified webhook body. Returns None for events SATARK does not act on or malformed bodies.

    The workspace is identified by `notes.tenant_id`, which SATARK sets itself when it creates the subscription; a missing
    or non-string value means the event is ignored, so a payment can never be applied to a guessed workspace."""
    try:
        payload = json.loads(bytes(raw_body).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    kind = payload.get("event")
    if not isinstance(kind, str) or kind not in _RAZORPAY_STATUS:
        return None
    entity = ((payload.get("payload") or {}).get("subscription") or {}).get("entity")
    if not isinstance(entity, dict):
        return None
    notes = entity.get("notes")
    tenant_id = notes.get("tenant_id") if isinstance(notes, dict) else None
    sub_id = entity.get("id")
    if not isinstance(tenant_id, str) or not tenant_id or not isinstance(sub_id, str) or not sub_id:
        return None
    created = payload.get("created_at")
    created_at = created if isinstance(created, int) and created > 0 else 0
    period_end = entity.get("current_end")
    plan = notes.get("plan_id") if isinstance(notes.get("plan_id"), str) else None
    event_id = (event_id_header or "").strip() or hashlib.sha256(bytes(raw_body)).hexdigest()
    return BillingEvent(event_id, kind, created_at, tenant_id, sub_id, plan, _RAZORPAY_STATUS[kind],
                        period_end if isinstance(period_end, int) and period_end > 0 else None)


_MAX_REMEMBERED_EVENTS = 50


def apply_event(sub: Subscription, event: BillingEvent) -> Subscription:
    """Return the new subscription state. Replays (same event id) and stale events (older than the newest applied) change
    nothing, so redelivered or out-of-order webhooks cannot downgrade or double-apply a workspace."""
    if event.tenant_id != sub.tenant_id:
        return sub
    if event.event_id in sub.applied_event_ids:
        return sub
    if event.created_at and event.created_at < sub.last_event_at:
        return replace(sub, applied_event_ids=(sub.applied_event_ids + (event.event_id,))[-_MAX_REMEMBERED_EVENTS:])
    status = event.status or sub.status
    if status not in STATUSES:
        return sub
    return replace(
        sub,
        status=status,
        plan_id=event.plan_id or sub.plan_id,
        provider_subscription_id=event.provider_subscription_id or sub.provider_subscription_id,
        current_period_end=event.current_period_end if event.current_period_end is not None else sub.current_period_end,
        last_event_at=max(sub.last_event_at, event.created_at),
        applied_event_ids=(sub.applied_event_ids + (event.event_id,))[-_MAX_REMEMBERED_EVENTS:],
    )
