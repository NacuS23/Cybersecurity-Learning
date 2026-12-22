import unittest
from beacon_hunt import analyse, load

class BeaconHuntTests(unittest.TestCase):
    def setUp(self):
        self.r = {(x["host"], x["domain"]): x for x in analyse(load("evidence/fictional-dns-log.json"))}

    def test_beacon_flagged(self):
        self.assertEqual(self.r[("WS-204", "cdn-sync.example")]["flag"], "REGULAR - review")

    def test_benign_updater_also_regular(self):
        # Regularity alone does not mean malicious: the updater is flagged for review too.
        self.assertEqual(self.r[("WS-202", "updates.vendor.example")]["flag"], "REGULAR - review")

    def test_human_browsing_irregular_despite_similar_mean(self):
        x = self.r[("WS-203", "news.example")]
        self.assertEqual(x["flag"], "irregular")
        self.assertLess(abs(x["mean_gap"] - 300), 15)  # mean gap close to the beacon's, CV very different

    def test_too_few_samples_not_judged(self):
        self.assertEqual(self.r[("WS-205", "rare-site.example")]["flag"], "too few")

    def test_single_query_handled(self):
        r = analyse([{"time": "2026-12-16T09:00:00", "host": "H", "domain": "d.example"}])
        self.assertEqual(r[0]["flag"], "too few")

if __name__ == "__main__":
    unittest.main()
