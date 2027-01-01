import unittest

import mail_guard


def problems(record, **others):
    table = {"x.test": [record], "_dmarc.x.test": ["v=DMARC1; p=reject; rua=mailto:d@x.test"],
             "_mta-sts.x.test": ["v=STSv1; id=1"], **others}
    return [m for _, _, m in mail_guard.check("x.test", lookup=lambda name: table.get(name, []))]


class IncludeTest(unittest.TestCase):
    def test_an_include_that_leads_nowhere_is_reported(self):
        found = problems("v=spf1 include:gone.test -all")
        self.assertEqual(len(found), 1)
        self.assertIn("gone.test", found[0])

    def test_an_unused_redirect_is_not(self):
        self.assertEqual(problems("v=spf1 -all redirect=gone.test"), [])

if __name__ == "__main__":
    unittest.main()
