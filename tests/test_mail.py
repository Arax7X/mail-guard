import unittest

import mail_guard


def dns(table):
    return lambda name: table.get(name, [])


GOOD = {"x.test": ["v=spf1 ip4:192.0.2.1 -all"],
        "_dmarc.x.test": ["v=DMARC1; p=reject; rua=mailto:d@x.test"],
        "_mta-sts.x.test": ["v=STSv1; id=1"]}


def problems(table, selectors=()):
    return [m for _, _, m in mail_guard.check("x.test", selectors, dns(table))]


class MailTest(unittest.TestCase):
    def test_good_domain(self):
        self.assertEqual(problems(GOOD), [])

    def test_nothing_published(self):
        self.assertEqual(len(problems({})), 3)

    def test_allow_everyone(self):
        self.assertIn("+all", problems({**GOOD, "x.test": ["v=spf1 +all"]})[0])

    def test_too_many_lookups(self):
        table = {**GOOD, "x.test": ["v=spf1 " + " ".join(f"a:h{i}.test" for i in range(11)) + " -all"]}
        self.assertIn("11 DNS lookups", problems(table)[0])

    def test_include_loop_stops(self):
        table = {**GOOD, "x.test": ["v=spf1 include:y.test -all"], "y.test": ["v=spf1 include:x.test -all"]}
        self.assertEqual(problems(table), [])

    def test_watch_only_policy(self):
        table = {**GOOD, "_dmarc.x.test": ["v=DMARC1; p=none; rua=mailto:d@x.test"]}
        self.assertIn("only watches", problems(table)[0])

    def test_dkim(self):
        self.assertIn("no key", problems(GOOD, ["s1"])[0])
        table = {**GOOD, "s1._domainkey.x.test": ["v=DKIM1; k=rsa; p=" + "QUFB" * 54]}
        self.assertIn("1024", problems(table, ["s1"])[0])


if __name__ == "__main__":
    unittest.main()
