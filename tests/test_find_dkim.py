import unittest

import mail_guard


class FindDkimTest(unittest.TestCase):
    def test_a_key_under_a_usual_name_is_checked(self):
        table = {"google._domainkey.x.test": ["v=DKIM1; p="]}
        found = mail_guard.find_dkim("x.test", lambda name: table.get(name, []))
        self.assertEqual([(c, m) for _, c, m in found], [("DKIM google", "the key is revoked (empty p=)")])

    def test_no_key_at_all_is_said_carefully(self):
        found = mail_guard.find_dkim("x.test", lambda name: [])
        self.assertEqual([s for s, _, _ in found], ["low"])

if __name__ == "__main__":
    unittest.main()
