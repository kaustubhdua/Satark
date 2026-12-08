from __future__ import annotations

import unittest

from firstlight_rules import RULE_REVIEW_DATE, RULE_VERSION, _RULES, rule_metadata, validate_rule_registry


class FirstlightRuleRegistryTests(unittest.TestCase):
    def test_rule_ids_are_unique_and_metadata_is_complete(self):
        validate_rule_registry()
        self.assertEqual(RULE_VERSION, "1.1.0")
        self.assertEqual(len({rule["rule_id"] for rule in _RULES.values()}), len(_RULES))
        for title in _RULES:
            metadata = rule_metadata(title)
            self.assertTrue(metadata["description"])
            self.assertIn(metadata["severity"], {"info", "low", "medium", "high", "critical"})
            self.assertTrue(metadata["rule_author"])
            self.assertEqual(metadata["rule_review_date"], _RULES[title].get("review_date", RULE_REVIEW_DATE))
            self.assertTrue(metadata["false_positive_notes"])
            self.assertTrue(metadata["rule_limitations"])
            self.assertTrue(metadata["test_fixture_refs"])

    def test_known_rule_has_stable_id_version_and_cautious_mapping(self):
        metadata = rule_metadata("Unusual process ancestry")
        self.assertEqual(metadata["rule_id"], "FL-ENDPOINT-002")
        self.assertEqual(metadata["rule_version"], "1.1.0")
        self.assertEqual(metadata["attack_techniques"], ["T1059"])
        self.assertEqual(metadata["severity"], "high")
        self.assertIn("corroboration", metadata["description"].lower())

    def test_native_sensor_rules_have_stable_versioned_metadata(self):
        expected = {
            "Repeated failed endpoint authentications": ("FL-NATIVE-AUTH-001", ["T1110"]),
            "Successful authentication after a failure burst": ("FL-NATIVE-AUTH-002", ["T1110", "T1078"]),
            "Outbound connection to a commonly abused service port": ("FL-NATIVE-NET-001", ["T1571"]),
            "Script-capable process launched from a temporary directory": ("FL-NATIVE-PROC-001", ["T1059"]),
        }
        for title, (rule_id, techniques) in expected.items():
            metadata = rule_metadata(title)
            self.assertEqual(metadata["rule_id"], rule_id)
            self.assertEqual(metadata["rule_version"], RULE_VERSION)
            self.assertEqual(metadata["attack_techniques"], techniques)
            self.assertEqual(metadata["rule_review_date"], "2026-12-08")
            self.assertEqual(metadata["rule_source"], "FIRSTLIGHT")
            self.assertTrue(metadata["rule_limitations"])
            self.assertTrue(metadata["false_positive_notes"])

    def test_unknown_title_does_not_claim_a_technique_or_precision(self):
        metadata = rule_metadata("A future unknown finding")
        self.assertEqual(metadata["rule_id"], "FL-UNMAPPED-000")
        self.assertEqual(metadata["attack_techniques"], [])
        self.assertEqual(metadata["logic_type"], "unmapped")
        self.assertTrue(metadata["false_positive_notes"])

    def test_returned_metadata_cannot_mutate_registry(self):
        metadata = rule_metadata("Unfamiliar successful login")
        metadata["attack_techniques"].append("T9999")
        metadata["false_positive_notes"].append("mutated")
        self.assertEqual(rule_metadata("Unfamiliar successful login")["attack_techniques"], ["T1078"])
        self.assertNotIn("mutated", rule_metadata("Unfamiliar successful login")["false_positive_notes"])


if __name__ == "__main__":
    unittest.main()
