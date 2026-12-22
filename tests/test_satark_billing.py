import hashlib
import hmac
import json
import re
import unittest
from pathlib import Path

from satark_billing import (
    DEFAULT_PLANS, FEATURES, Subscription, Usage, apply_event, can_add_member, can_create_case, can_store_evidence,
    can_use, effective_plan_id, parse_razorpay_event, plan_for, verify_razorpay_signature,
)

SECRET = "whsec_test_secret"
NOW = 1_800_000_000


def sign(body: bytes, secret: str = SECRET) -> str:
    return hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def body(kind="subscription.charged", tenant="tenant-a", created=NOW, current_end=NOW + 30 * 86400, plan="team", sub="sub_1", notes=True):
    entity = {"id": sub, "current_end": current_end}
    if notes:
        entity["notes"] = {"tenant_id": tenant, "plan_id": plan}
    return json.dumps({"event": kind, "created_at": created, "payload": {"subscription": {"entity": entity}}}).encode()


class SignatureTests(unittest.TestCase):
    def test_known_vector(self):
        # Computed once, independently of this module, with the documented scheme: HMAC-SHA256(raw body, webhook secret) as hex.
        raw = b'{"event":"subscription.charged"}'
        vector = "a1dbb2b8eeeac8006418ccbf9a443eb7a370020558ef7be605e0057b02ac3bff"
        self.assertTrue(verify_razorpay_signature(raw, vector, SECRET))
        self.assertFalse(verify_razorpay_signature(raw, vector, "whsec_other"))

    def test_rejects_tampering_wrong_secret_and_malformed_signatures(self):
        raw = body()
        good = sign(raw)
        self.assertTrue(verify_razorpay_signature(raw, good, SECRET))
        self.assertTrue(verify_razorpay_signature(raw, good.upper(), SECRET))
        self.assertFalse(verify_razorpay_signature(raw + b" ", good, SECRET))
        self.assertFalse(verify_razorpay_signature(raw, good, "another-secret"))
        self.assertFalse(verify_razorpay_signature(raw, good[:-1], SECRET))
        self.assertFalse(verify_razorpay_signature(raw, "z" * 64, SECRET))
        self.assertFalse(verify_razorpay_signature(raw, None, SECRET))
        self.assertFalse(verify_razorpay_signature(raw, "", SECRET))
        self.assertFalse(verify_razorpay_signature(raw, good, ""), "an empty secret must never verify")

    def test_oversized_bodies_are_refused_before_hashing(self):
        big = b"x" * (256 * 1024 + 1)
        self.assertFalse(verify_razorpay_signature(big, sign(big), SECRET))

    def test_a_parsed_body_is_not_what_is_signed(self):
        raw = b'{"event":"subscription.charged"}'
        reserialised = json.dumps(json.loads(raw)).encode()
        self.assertNotEqual(raw, reserialised)
        self.assertFalse(verify_razorpay_signature(reserialised, sign(raw), SECRET))


class ParseTests(unittest.TestCase):
    def test_charged_event_becomes_active_with_period_end(self):
        event = parse_razorpay_event(body(), "evt_1")
        self.assertEqual((event.event_id, event.status, event.tenant_id, event.plan_id), ("evt_1", "active", "tenant-a", "team"))
        self.assertEqual(event.current_period_end, NOW + 30 * 86400)

    def test_unknown_malformed_and_unowned_events_are_ignored(self):
        self.assertIsNone(parse_razorpay_event(body(kind="payment.captured")))
        self.assertIsNone(parse_razorpay_event(b"not json"))
        self.assertIsNone(parse_razorpay_event(b"[]"))
        self.assertIsNone(parse_razorpay_event(body(notes=False)), "no tenant in the notes means the event is ignored")
        self.assertIsNone(parse_razorpay_event(body(tenant="")))
        self.assertIsNone(parse_razorpay_event(json.dumps({"event": "subscription.charged", "payload": {}}).encode()))

    def test_event_id_falls_back_to_a_body_hash(self):
        raw = body()
        self.assertEqual(parse_razorpay_event(raw).event_id, hashlib.sha256(raw).hexdigest())


class StateTests(unittest.TestCase):
    def sub(self, **kw):
        return Subscription(tenant_id="tenant-a", **kw)

    def test_activation_then_cancellation_keeps_access_until_the_paid_period_ends(self):
        s = apply_event(self.sub(), parse_razorpay_event(body(), "e1"))
        self.assertEqual((s.status, effective_plan_id(s, NOW)), ("active", "team"))
        s = apply_event(s, parse_razorpay_event(body("subscription.cancelled", created=NOW + 10), "e2"))
        self.assertEqual(s.status, "canceled")
        self.assertEqual(effective_plan_id(s, NOW + 86400), "team")
        self.assertEqual(effective_plan_id(s, NOW + 31 * 86400), "free")

    def test_replayed_events_change_nothing(self):
        e = parse_razorpay_event(body(), "e1")
        once = apply_event(self.sub(), e)
        self.assertEqual(apply_event(once, e), once)

    def test_stale_events_cannot_downgrade(self):
        s = apply_event(self.sub(), parse_razorpay_event(body(created=NOW + 100), "new"))
        stale_halt = parse_razorpay_event(body("subscription.halted", created=NOW), "old")
        after = apply_event(s, stale_halt)
        self.assertEqual(after.status, "active")
        self.assertEqual(after.last_event_at, NOW + 100)

    def test_events_for_another_workspace_are_ignored(self):
        other = parse_razorpay_event(body(tenant="tenant-b"), "e9")
        self.assertEqual(apply_event(self.sub(), other), self.sub())

    def test_past_due_keeps_access_and_paused_does_not(self):
        s = apply_event(self.sub(), parse_razorpay_event(body(), "e1"))
        due = apply_event(s, parse_razorpay_event(body("subscription.pending", created=NOW + 5), "e2"))
        self.assertEqual(effective_plan_id(due, NOW + 40 * 86400), "team")
        paused = apply_event(due, parse_razorpay_event(body("subscription.halted", created=NOW + 6), "e3"))
        self.assertEqual(effective_plan_id(paused, NOW + 86400), "free")

    def test_an_unknown_plan_never_grants_paid_access(self):
        s = apply_event(self.sub(), parse_razorpay_event(body(plan="enterprise-gold"), "e1"))
        self.assertEqual(effective_plan_id(s, NOW), "free")

    def test_remembered_event_ids_are_bounded(self):
        s = self.sub()
        for i in range(120):
            s = apply_event(s, parse_razorpay_event(body(created=NOW + i), f"e{i}"))
        self.assertLessEqual(len(s.applied_event_ids), 50)


class EntitlementTests(unittest.TestCase):
    def test_free_is_single_user_with_no_team_features(self):
        free = plan_for("free")
        self.assertFalse(can_add_member(free, Usage(members=1)).allowed)
        self.assertTrue(can_add_member(free, Usage(members=0)).allowed)
        for feature in ("shared_cases", "firstlight", "audit_trail", "sealed_reports", "native_sensor"):
            self.assertFalse(can_use(free, feature).allowed, feature)

    def test_team_plan_features_and_limits(self):
        team = plan_for("team")
        for feature in ("shared_cases", "firstlight", "audit_trail", "sealed_reports", "native_sensor"):
            self.assertTrue(can_use(team, feature).allowed, feature)
        self.assertFalse(can_use(team, "live_response").allowed, "live response stays off in every plan")
        self.assertTrue(can_create_case(team, Usage(cases=100000)).allowed)
        self.assertFalse(can_store_evidence(team, Usage(evidence_mb=4999), 2).allowed)
        self.assertFalse(can_store_evidence(team, Usage(), -1).allowed)

    def test_unknown_plan_and_feature(self):
        self.assertEqual(plan_for("nope").id, "free")
        self.assertEqual(plan_for(None).id, "free")
        self.assertFalse(can_use(plan_for("team"), "telepathy").allowed)
        self.assertEqual(set(DEFAULT_PLANS["team"].features) | {"live_response"}, set(FEATURES))


class NoPricesTests(unittest.TestCase):
    def test_no_price_or_currency_in_the_module(self):
        source = Path(__file__).resolve().parents[1].joinpath("satark_billing.py").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"[₹$€£]|\bINR\b|\bUSD\b|\bprice\s*=", source.split('"""', 2)[2]))


if __name__ == "__main__":
    unittest.main()
