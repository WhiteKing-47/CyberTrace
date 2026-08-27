import unittest
from core.validation import validate_case_id, validate_target


class ValidationTests(unittest.TestCase):
    def test_case_id(self):
        self.assertEqual(validate_case_id("CASE-001"), "CASE-001")
        with self.assertRaises(ValueError):
            validate_case_id("../bad")

    def test_targets(self):
        self.assertEqual(validate_target("domain", "Example.COM."), "example.com")
        self.assertEqual(validate_target("IP", "192.0.2.1"), "192.0.2.1")
        self.assertEqual(validate_target("email", "A@Example.COM"), "a@example.com")
        with self.assertRaises(ValueError):
            validate_target("domain", "not a domain")


if __name__ == "__main__":
    unittest.main()
