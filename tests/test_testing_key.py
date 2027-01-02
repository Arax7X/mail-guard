import unittest

import mail_guard


def check(record):
    return [m for _, _, m in mail_guard.check_dkim("x.test", "s1", lambda name: [record])]


class TestingKeyTest(unittest.TestCase):
    def test_a_key_left_in_testing_is_reported(self):
        self.assertIn("t=y", check("v=DKIM1; k=ed25519; t=y:s; p=abc")[0])

    def test_other_flags_are_fine(self):
        self.assertEqual(check("v=DKIM1; k=ed25519; t=s; p=abc"), [])

if __name__ == "__main__":
    unittest.main()
