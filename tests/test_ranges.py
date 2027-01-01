import unittest

import mail_guard


def spf(*terms):
    return [m for _, _, m in mail_guard.check_ranges(list(terms))]


class RangeTest(unittest.TestCase):
    def test_huge_ranges_are_found(self):
        self.assertIn("large part", spf("ip4:0.0.0.0/0")[0])
        self.assertIn("large part", spf("+ip6:::/0")[0])

    def test_ordinary_and_refused_ranges_are_fine(self):
        self.assertEqual(spf("ip4:192.0.2.0/24", "ip6:2001:db8::/32", "-ip4:0.0.0.0/0"), [])

    def test_a_typo_is_found(self):
        self.assertIn("not a valid address", spf("ip4:192.0.2.300")[0])

if __name__ == "__main__":
    unittest.main()
