import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import mail_guard


class FileTest(unittest.TestCase):
    def test_every_domain_in_the_file_is_checked(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "domains.txt"
            path.write_text("# ours\na.test\n\nb.test # shop\n", encoding="utf-8")
            seen = []
            with mock.patch.object(mail_guard, "check", lambda domain, selectors: seen.append(domain) or []), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(mail_guard.main(["c.test", "--file", str(path)]), 0)
        self.assertEqual(seen, ["c.test", "a.test", "b.test"])

if __name__ == "__main__":
    unittest.main()
