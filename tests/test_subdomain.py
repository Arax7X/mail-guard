import unittest

import mail_guard


def problems(policy):
    table = {"mail.x.test": ["v=spf1 -all"], "_mta-sts.mail.x.test": ["v=STSv1; id=1"], "_dmarc.x.test": [policy]}
    return [m for _, _, m in mail_guard.check("mail.x.test", lookup=lambda name: table.get(name, []))]


class SubdomainTest(unittest.TestCase):
    def test_the_policy_above_applies(self):
        self.assertEqual(problems("v=DMARC1; p=reject; rua=mailto:d@x.test"), [])

    def test_the_subdomain_policy_wins(self):
        found = problems("v=DMARC1; p=reject; sp=none; rua=mailto:d@x.test")
        self.assertEqual(len(found), 1)
        self.assertIn("only watches", found[0])
        self.assertIn("inherited from x.test", found[0])

if __name__ == "__main__":
    unittest.main()
