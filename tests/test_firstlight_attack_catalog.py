from __future__ import annotations

import unittest

from firstlight_attack_catalog import get_technique_context, validate_attack_catalog
from firstlight_rules import _RULES, rule_metadata, validate_rule_registry


class FirstlightAttackCatalogTests(unittest.TestCase):
    def test_catalog_provenance_and_schema_are_valid(self):
        validate_attack_catalog()
        validate_rule_registry()

    def test_every_rule_mapping_resolves_to_local_context(self):
        for title, rule in _RULES.items():
            metadata = rule_metadata(title)
            self.assertEqual(
                [item["id"] for item in metadata["attack_context"]],
                rule["attack_techniques"],
                title,
            )
            for item in metadata["attack_context"]:
                self.assertTrue(item["name"])
                self.assertTrue(item["description"])
                self.assertTrue(item["url"].startswith("https://attack.mitre.org/"))

    def test_known_mapping_includes_name_tactics_and_limitations(self):
        context = rule_metadata("Mailbox forwarding or rule change")["attack_context"]
        self.assertEqual(len(context), 1)
        self.assertEqual(context[0]["id"], "T1114.003")
        self.assertEqual(context[0]["name"], "Email Forwarding Rule")
        self.assertIn("collection", context[0]["tactics"])
        self.assertIn("not proof", context[0]["description"])

    def test_unmapped_technique_is_not_invented(self):
        self.assertEqual(get_technique_context(["T9999"]), [])

    def test_returned_context_is_defensive(self):
        context = get_technique_context(["T1078"])
        context[0]["name"] = "mutated"
        self.assertEqual(get_technique_context(["T1078"])[0]["name"], "Valid Accounts")

    def test_unmapped_rule_has_empty_context(self):
        self.assertEqual(rule_metadata("unknown rule")["attack_context"], [])


if __name__ == "__main__":
    unittest.main()
