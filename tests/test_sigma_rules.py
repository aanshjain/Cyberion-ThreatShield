import unittest
from pathlib import Path

from sigma.collection import SigmaCollection


class TestSigmaRules(unittest.TestCase):

    def setUp(self):
        self.rule_file = Path(
            "sigma_rules/openssh/ssh_brute_force.yml"
        )

    def test_sigma_file_exists(self):
        self.assertTrue(self.rule_file.exists())

    def test_sigma_rules_parse_successfully(self):
        collection = SigmaCollection.load_ruleset(
            [self.rule_file]
        )
        self.assertEqual(len(collection.rules), 3)

    def test_expected_rule_ids_exist(self):
        collection = SigmaCollection.load_ruleset(
            [self.rule_file]
        )

        rule_ids = {str(rule.id) for rule in collection.rules}

        self.assertEqual(
            rule_ids,
            {
                "9f1e4e3a-7b21-4d18-9a42-7d9f31c8a101",
                "9f1e4e3a-7b21-4d18-9a42-7d9f31c8a102",
		"9f1e4e3a-7b21-4d18-9a42-7d9f31c8a103",
            }
        )


if __name__ == "__main__":
    unittest.main()
