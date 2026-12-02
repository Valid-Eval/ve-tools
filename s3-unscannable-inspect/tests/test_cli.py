"""CLI tests against a fake boto3 session. No AWS call is made."""
import contextlib
import io
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from s3_unscannable_inspect import cli  # noqa: E402

PDF = b"%PDF-1.7\n1 0 obj\n<< /S /JavaScript >>\nendobj\ntrailer\n<< >>\nstartxref\n0\n%%EOF\n"


class FakeS3:
    def __init__(self, objects):
        self.objects = objects  # key -> (bytes, status)
        self.gets = 0

    def list_object_versions(self, **kw):
        return {"Versions": [{"Key": k, "VersionId": "v1", "IsLatest": True} for k in self.objects],
                "IsTruncated": False}

    def get_object_tagging(self, Bucket, Key, VersionId=None):
        return {"TagSet": [{"Key": cli.TAG, "Value": self.objects[Key][1]}]}

    def head_object(self, Bucket, Key, VersionId=None):
        return {"ContentLength": len(self.objects[Key][0]), "ResponseMetadata": {}, "Metadata": {"secret": "x"}}

    def get_object(self, Bucket, Key, VersionId=None):
        self.gets += 1
        return {"Body": io.BytesIO(self.objects[Key][0])}


class FakeSession:
    def __init__(self, s3, account="111122223333"):
        self.s3, self.account = s3, account

    def client(self, name):
        if name == "sts":
            return type("Sts", (), {"get_caller_identity": lambda _s: {"Account": self.account}})()
        return self.s3


def run(argv, s3, account="111122223333"):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(["--bucket", "b", "--expected-account", "111122223333"] + argv, FakeSession(s3, account))
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_scan_selects_status_and_analyzes(self):
        s3 = FakeS3({"a.pdf": (PDF, "UNSUPPORTED"), "b.pdf": (PDF, "NO_THREATS_FOUND")})
        code, out, _ = run(["--static-check"], s3)
        self.assertEqual(code, 0)
        self.assertIn("a.pdf", out)
        self.assertNotIn("b.pdf", out)
        self.assertNotIn("secret", out)  # user metadata is not printed
        self.assertIn("active_content:javascript", out)

    def test_status_option(self):
        s3 = FakeS3({"a.pdf": (PDF, "UNSUPPORTED"), "b.pdf": (PDF, "FAILED")})
        _, out, _ = run(["--status", "FAILED"], s3)
        self.assertIn("b.pdf", out)
        self.assertNotIn("a.pdf", out)

    def test_without_static_check_nothing_is_downloaded(self):
        s3 = FakeS3({"a.pdf": (PDF, "UNSUPPORTED")})
        run([], s3)
        self.assertEqual(s3.gets, 0)

    def test_account_mismatch_exit_3_and_no_s3_calls(self):
        s3 = FakeS3({"a.pdf": (PDF, "UNSUPPORTED")})
        code, out, err = run(["--static-check"], s3, account="999999999999")
        self.assertEqual(code, 3)
        self.assertEqual(out, "")
        self.assertEqual(s3.gets, 0)

    def test_too_large_exit_4_single_and_scan(self):
        s3 = FakeS3({"a.pdf": (PDF, "UNSUPPORTED")})
        code, out, _ = run(["--static-check", "--max-bytes", "10", "--key", "a.pdf"], s3)
        self.assertEqual(code, 4)
        self.assertIn("static_check_skipped", out)
        self.assertEqual(s3.gets, 0)
        code, _, _ = run(["--static-check", "--max-bytes", "10"], s3)
        self.assertEqual(code, 4)

    def test_download_is_bounded_even_if_head_lies(self):
        class Lying(FakeS3):
            def head_object(self, **kw):
                return {"ContentLength": 1}
        code, out, _ = run(["--static-check", "--max-bytes", "10", "--key", "a.pdf"], Lying({"a.pdf": (PDF, "UNSUPPORTED")}))
        self.assertEqual(code, 4)
        self.assertIn("download exceeded", out)

    def test_usage_errors_exit_2(self):
        s3 = FakeS3({})
        self.assertEqual(run(["--version-id", "x"], s3)[0], 2)
        self.assertEqual(run(["--key", "k", "--limit", "5"], s3)[0], 2)
        self.assertEqual(run(["--max-bytes", "0"], s3)[0], 2)
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as c:
                cli.main(["--bucket", "b"])  # missing --expected-account
        self.assertEqual(c.exception.code, 2)

    def test_redact_keys(self):
        s3 = FakeS3({"secret-name.pdf": (PDF, "UNSUPPORTED")})
        _, out, _ = run(["--redact-keys"], s3)
        self.assertNotIn("secret-name", out)
        self.assertIn("sha256:", out)

    def test_limit(self):
        s3 = FakeS3({"a.pdf": (PDF, "UNSUPPORTED"), "b.pdf": (PDF, "UNSUPPORTED")})
        _, out, _ = run(["--limit", "1"], s3)
        self.assertIn("a.pdf", out)
        self.assertNotIn("b.pdf", out)

    def test_aws_error_exit_1(self):
        class Boom(FakeS3):
            def list_object_versions(self, **kw):
                raise RuntimeError("denied")
        self.assertEqual(run([], Boom({}))[0], 1)

    def test_analysis_module_does_not_import_boto3(self):
        import subprocess
        r = subprocess.run([sys.executable, "-c",
                            "import sys; sys.path.insert(0, %r); import s3_unscannable_inspect.analysis, sys; "
                            "sys.exit('boto3' in sys.modules)" % os.path.join(os.path.dirname(__file__), "..")])
        self.assertEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
