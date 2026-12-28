import unittest
from pathlib import Path

from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule


class TestSigmaRules(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.rule_files = sorted(Path("sigma_rules").rglob("*.yml"))
        cls.collection = SigmaCollection.load_ruleset(cls.rule_files)

    def test_sigma_files_exist(self):
        self.assertGreater(len(self.rule_files), 0)

    def test_at_least_15_sigma_rules(self):
        self.assertGreaterEqual(len(self.collection.rules), 15)

    def test_at_least_3_correlation_rules(self):
        correlations = [
            rule for rule in self.collection.rules
            if isinstance(rule, SigmaCorrelationRule)
        ]
        self.assertGreaterEqual(len(correlations), 3)

    def test_all_sigma_rules_parse_successfully(self):
        self.assertGreaterEqual(len(self.collection.rules), 15)

    def test_all_rules_have_unique_ids(self):
        rule_ids = [str(rule.id) for rule in self.collection.rules]
        self.assertEqual(len(rule_ids), len(set(rule_ids)))

    def test_all_rules_have_titles(self):
        for rule in self.collection.rules:
            self.assertTrue(rule.title, f"Rule {rule.id} has no title")

    def test_all_rules_have_ids(self):
        for rule in self.collection.rules:
            self.assertIsNotNone(rule.id)

    def test_all_rules_document_false_positives(self):
        for rule in self.collection.rules:
            if isinstance(rule, SigmaCorrelationRule):
                continue
            self.assertTrue(
                rule.falsepositives,
                f"Rule {rule.title} has no false-positive documentation"
            )

    def test_correlation_references_resolve(self):
        for rule in self.collection.rules:
            if isinstance(rule, SigmaCorrelationRule):
                for ref in rule.referenced_rules:
                    self.assertIsNotNone(
                        ref.rule,
                        f"Unresolved reference {ref.reference} in {rule.title}"
                    )

    def test_ssh_rules_are_included(self):
        titles = {rule.title for rule in self.collection.rules}
        self.assertIn("SSH Failed Password Authentication", titles)
        self.assertIn("SSH Brute Force From Single Source IP", titles)
        self.assertIn(
            "SSH Failed Authentication Followed by Successful Authentication",
            titles
        )

    def test_temporal_ordered_ssh_correlation_exists(self):
        correlations = [
            rule for rule in self.collection.rules
            if isinstance(rule, SigmaCorrelationRule)
        ]
        self.assertTrue(
            any(rule.type.name == "TEMPORAL_ORDERED" for rule in correlations)
        )


if __name__ == "__main__":
    unittest.main()
