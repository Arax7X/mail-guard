import unittest

import mail_guard


class TypedDomainTest(unittest.TestCase):
    def test_addresses_are_reduced_to_their_domain(self):
        for text in ("https://Example.com/contact", "me@example.com", " example.com. "):
            self.assertEqual(mail_guard.domain_of(text), "example.com", text)

    def test_nonsense_is_refused(self):
        for text in ("a..b", "", "two words", "https://"):
            with self.assertRaises(ValueError, msg=text):
                mail_guard.domain_of(text)

if __name__ == "__main__":
    unittest.main()
