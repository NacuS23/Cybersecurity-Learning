"""Day 65 Python model tests on synthetic event records only."""
import json
import unittest
from pathlib import Path

from correlation_model import correlate, category, instant

HERE = Path(__file__).parent


class TestPrivilegeCorrelation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = json.loads((HERE / "sample_events.json").read_text(encoding="utf-8"))
        cls.report = correlate(cls.rows)

    def test_record_totals(self):
        self.assertEqual(self.report["4624_records"], 7)
        self.assertEqual(self.report["4672_records"], 7)

    def test_verified_matches(self):
        self.assertEqual(self.report["matched_4672"], 3)
        self.assertEqual(sum(r["matched_events"] for r in self.report["categories_by_logon_type"]), 3)

    def test_categories(self):
        actual = {(r["category"], r["logon_type"], r["matched_events"])
                  for r in self.report["categories_by_logon_type"]}
        self.assertEqual(actual, {
            ("SYSTEM", "5", 1),
            ("LOCAL SERVICE", "5", 1),
            ("OTHER / UNCLASSIFIED", "2", 1),
        })

    def test_sid_mismatch_not_treated_as_verified(self):
        self.assertEqual(self.report["sid_mismatch"], 1)

    def test_missing_nearby_4624(self):
        self.assertEqual(self.report["no_nearby_4624"], 2)

    def test_ambiguous_matches_not_counted_as_verified(self):
        self.assertEqual(self.report["ambiguous_multiple_4624"], 1)

    def test_category_helpers(self):
        self.assertEqual(category("S-1-5-18"), "SYSTEM")
        self.assertEqual(category("S-1-5-19"), "LOCAL SERVICE")
        self.assertEqual(category("S-1-5-20"), "NETWORK SERVICE")
        self.assertEqual(category("S-1-5-21-123-456-789-1001"), "OTHER / UNCLASSIFIED")
        self.assertEqual(category(""), "MISSING SID")

    def test_unzoned_time_rejected(self):
        with self.assertRaises(ValueError):
            instant("2026-11-28T10:00:00")

    def test_fixed_window_not_overclaim(self):
        wider = correlate(self.rows, max_seconds=180)
        self.assertEqual(wider["no_nearby_4624"], 1)
        self.assertEqual(wider["matched_4672"], 4)

    def test_missing_identifier_is_separate_failure(self):
        corrupted = self.rows + [{
            "EventID": 4672, "TimeCreated": "2026-11-28T10:15:00Z",
            "Computer": "LAB-1", "SubjectLogonId": "", "SubjectUserSid": "S-1-5-18"
        }]
        report = correlate(corrupted)
        self.assertEqual(report["missing_identifiers"], 1)
        self.assertEqual(report["matched_4672"], 3)

    def test_reject_wrong_event_id(self):
        with self.assertRaises(ValueError):
            correlate([{"EventID": 1111}])

    def test_no_data(self):
        self.assertEqual(correlate([])["matched_4672"], 0)


if __name__ == "__main__":
    unittest.main()
