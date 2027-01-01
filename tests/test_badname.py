import unittest

import mail_guard


class BrokenNameTest(unittest.TestCase):
    def test_a_broken_name_in_a_record_has_no_records(self):
        for name in ("_dmarc..bad", "a" * 70 + ".test", ".".join(["abcdefgh"] * 40)):
            self.assertEqual(mail_guard.lookup_txt(name), [], name)

if __name__ == "__main__":
    unittest.main()
