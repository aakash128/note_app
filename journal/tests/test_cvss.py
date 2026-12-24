from django.test import SimpleTestCase

from journal import cvss


class CvssTests(SimpleTestCase):
    def test_known_scores(self):
        cases = {
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
            "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
            "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,  # typical reflected XSS
            "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N": 6.5,  # IDOR that only reads data
            "AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": 1.6,
            "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0.0,
        }
        for metrics, expected in cases.items():
            with self.subTest(metrics):
                self.assertEqual(cvss.base_score(cvss.PREFIX + metrics), expected)

    def test_severity_bands(self):
        cases = [
            (None, ""), (0.0, "none"), (0.1, "low"), (3.9, "low"), (4.0, "medium"),
            (6.9, "medium"), (7.0, "high"), (8.9, "high"), (9.0, "critical"),
        ]
        for score, rating in cases:
            with self.subTest(score=score):
                self.assertEqual(cvss.severity(score), rating)

    def test_bad_vectors_are_rejected(self):
        good = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        for vector in [
            "",
            good,  # no prefix
            cvss.PREFIX + "AV:N",
            cvss.PREFIX + good.replace("AV:N", "AV:X"),
            cvss.PREFIX + good + "/AV:L",
        ]:
            with self.subTest(vector), self.assertRaises(ValueError):
                cvss.parse(vector)
