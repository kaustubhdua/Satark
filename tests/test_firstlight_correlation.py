import unittest

from firstlight_correlation import correlate_indicators
from firstlight_engine import investigate_case, seal_evidence


class FirstlightCorrelationTests(unittest.TestCase):
    def test_correlates_shared_ip_and_domain_across_sources_and_ignores_singletons(self):
        e1 = seal_evidence({
            "event_id": "EV-1",
            "timestamp": "2026-12-06T10:00:00Z",
            "source": "email",
            "kind": "message",
            "summary": "Phishing link https://login-verify.example.test/auth from 203.0.113.42",
            "details": {"account": "alice@corp.test"},
        })
        e2 = seal_evidence({
            "event_id": "EV-2",
            "timestamp": "2026-12-06T10:05:00Z",
            "source": "native-sensor",
            "kind": "connection",
            "summary": "Outbound connection to 203.0.113.42",
            "details": {"domain": "login-verify.example.test", "agent_id": "001"},
        })
        e3 = seal_evidence({
            "event_id": "EV-3",
            "timestamp": "2026-12-06T10:06:00Z",
            "source": "edr",
            "kind": "file",
            "summary": "Singleton hash " + ("a" * 64),
            "details": {},
        })
        # Tamper with a 4th item to prove tampered records are excluded
        e4 = seal_evidence({
            "event_id": "EV-4",
            "timestamp": "2026-12-06T10:07:00Z",
            "source": "edr",
            "kind": "file",
            "summary": "Tampered record referencing 203.0.113.42",
            "details": {},
        })
        e4["record"]["summary"] = "Modified after seal 203.0.113.42"

        result = investigate_case({"case_id": "CASE-CORR-1", "title": "Correlation test"}, [e1, e2, e3, e4])
        correlations = result["correlations"]
        values = {(c["indicator_type"], c["indicator_value"]): c for c in correlations}

        self.assertIn(("ipv4", "203.0.113.42"), values)
        self.assertIn(("domain", "login-verify.example.test"), values)
        self.assertEqual(values[("ipv4", "203.0.113.42")]["evidence_ids"], ["EV-1", "EV-2"])
        self.assertTrue(values[("ipv4", "203.0.113.42")]["cross_source"])
        self.assertNotIn(("sha256", "a" * 64), values)

    def test_correlate_indicators_handles_empty_input(self):
        self.assertEqual(correlate_indicators([]), [])


if __name__ == "__main__":
    unittest.main()
