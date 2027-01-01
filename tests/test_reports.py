import unittest

import mail_guard


def problems(extra):
    table = {"x.test": ["v=spf1 -all"], "_mta-sts.x.test": ["v=STSv1; id=1"],
             "_dmarc.x.test": ["v=DMARC1; p=reject; rua=mailto:d@reports.example!10m"], **extra}
    return [m for _, _, m in mail_guard.check("x.test", lookup=lambda name: table.get(name, []))]


class ReportAddressTest(unittest.TestCase):
    def test_an_address_that_has_not_agreed_is_found(self):
        self.assertIn("x.test._report._dmarc.reports.example", problems({})[0])

    def test_an_agreed_address_is_fine(self):
        self.assertEqual(problems({"x.test._report._dmarc.reports.example": ["v=DMARC1"]}), [])

if __name__ == "__main__":
    unittest.main()
