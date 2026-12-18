import os
import tempfile
import unittest

import subnet_scout


class UsedListParsingTests(unittest.TestCase):
    def test_text_file_accepts_inline_comments(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as used:
            used.write("192.168.10.1 # router\n")
            used.write("192.168.10.2, server\n")
            used.write("# ignored\n")
            path = used.name

        try:
            self.assertEqual(
                list(subnet_scout.iter_used(path)),
                ["192.168.10.1", "192.168.10.2"],
            )
        finally:
            os.unlink(path)

    def test_headerless_csv_skips_leading_comments(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as used:
            used.write("# exported addresses\n")
            used.write("\n")
            used.write("192.168.10.1 # gateway\n")
            used.write("192.168.10.2\n")
            path = used.name

        try:
            self.assertEqual(
                list(subnet_scout.iter_used(path)),
                ["192.168.10.1", "192.168.10.2"],
            )
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
