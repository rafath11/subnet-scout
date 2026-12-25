import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO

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


class JsonOutputTests(unittest.TestCase):
    def test_json_output_reports_counts_and_addresses(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as used:
            used.write("192.168.10.1\n")
            used.write("192.168.10.5\n")
            used.write("10.0.0.1\n")
            path = used.name

        stdout = StringIO()
        stderr = StringIO()
        try:
            with redirect_stdout(stdout), redirect_stderr(stderr):
                status = subnet_scout.main(
                    [
                        "192.168.10.0/29",
                        "--used",
                        path,
                        "--show-used",
                        "--json",
                    ]
                )

            result = json.loads(stdout.getvalue())
            self.assertEqual(status, 0)
            self.assertEqual(result["subnet"], "192.168.10.0/29")
            self.assertEqual(result["usable_hosts"], 6)
            self.assertEqual(result["used"], 2)
            self.assertEqual(result["free"], 4)
            self.assertEqual(result["outside"], ["10.0.0.1"])
            self.assertEqual(
                result["used_addresses"],
                ["192.168.10.1", "192.168.10.5"],
            )
            self.assertEqual(
                result["free_addresses"],
                [
                    "192.168.10.2",
                    "192.168.10.3",
                    "192.168.10.4",
                    "192.168.10.6",
                ],
            )
            self.assertEqual(result["free_addresses_truncated"], 0)
            self.assertEqual(stderr.getvalue(), "")
        finally:
            os.unlink(path)

    def test_json_output_reports_bad_cidr_as_json_error(self):
        stdout = StringIO()
        stderr = StringIO()

        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = subnet_scout.main(
                ["not-a-cidr", "--used", "missing.txt", "--json"]
            )

        result = json.loads(stdout.getvalue())
        self.assertEqual(status, 2)
        self.assertIn("bad CIDR", result["error"])
        self.assertEqual(stderr.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
