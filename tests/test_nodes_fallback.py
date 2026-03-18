import unittest

from openguard.nodes import _fallback_reason_category


class FallbackReasonTests(unittest.TestCase):
    def test_budget_reason_has_higher_priority_than_bootstrap(self) -> None:
        category = _fallback_reason_category(["AGT_BOOT_003", "AGT_BUDGET_001"])
        self.assertEqual("budget_exhausted", category)


if __name__ == "__main__":
    unittest.main()
