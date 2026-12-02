"""Unit tests for the pure analysis module, using synthetic PDFs built in memory."""
import io
import os
import sys
import unittest
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from s3_unscannable_inspect.analysis import Limits, analyze_pdf, deep_check, static_check  # noqa: E402

JS = "javascript (/JS or /JavaScript)"


def stream_obj(num, dict_extra, payload):
    return (b"%d 0 obj\n<< %s /Length %d >>\nstream\n" % (num, dict_extra, len(payload))
            + payload + b"\nendstream\nendobj\n")


def make_pdf(objs, trailer=True):
    body = b"%PDF-1.7\n" + b"".join(objs)
    if trailer:
        body += b"trailer\n<< /Root 1 0 R >>\nstartxref\n0\n%%EOF\n"
    return body


def flate(data):
    return zlib.compress(data)


def embedded(payload, subtype=b"/application#2Fpdf"):
    return stream_obj(9, b"/Type /EmbeddedFile /Subtype " + subtype + b" /Filter /FlateDecode", flate(payload))


class AnalysisTests(unittest.TestCase):
    def test_plain_pdf_has_no_active_content(self):
        r = analyze_pdf(make_pdf([stream_obj(2, b"/Filter /FlateDecode", flate(b"BT (hello) Tj ET"))]))
        self.assertEqual(r["flags"], [])
        self.assertEqual(r["deep_check"]["streams_inflated"], 1)

    def test_embedded_zip_is_identified_by_magic(self):
        zbuf = b"PK\x03\x04" + b"\x00" * 30
        r = analyze_pdf(make_pdf([embedded(zbuf, b"/application#2Fzip")]))
        e = r["deep_check"]["embedded_files"][0]
        self.assertEqual(e["detected_type"], "zip (or Office OOXML / jar / apk)")
        self.assertEqual(e["magic_hex"], "504b030400000000")
        self.assertIn("embedded_file:zip (or Office OOXML / jar / apk)", r["flags"])
        self.assertNotIn("nested", e)

    def test_javascript_hidden_in_object_stream(self):
        objstm = b"4 0 << /S /JavaScript /JS (app.alert(1)) /AA << >> >>"
        r = analyze_pdf(make_pdf([stream_obj(3, b"/Type /ObjStm /N 1 /First 4 /Filter /FlateDecode", flate(objstm))]))
        # Invisible to a raw byte search of the file...
        self.assertEqual(r["static_check"][JS], 0)
        self.assertEqual(r["static_check"]["object_streams (/ObjStm)"], 1)
        # ...visible after in-memory inflation.
        self.assertGreaterEqual(r["deep_check"]["markers_inside_streams"][JS], 1)
        self.assertIn("active_content:javascript", r["flags"])
        self.assertIn("active_content:additional_actions", r["flags"])

    def test_nested_pdf_with_javascript_is_recursed(self):
        inner = make_pdf([b"5 0 obj\n<< /S /JavaScript /JS (x) >>\nendobj\n"])
        r = analyze_pdf(make_pdf([embedded(inner)]))
        e = r["deep_check"]["embedded_files"][0]
        self.assertEqual(e["detected_type"], "pdf")
        self.assertIn("active_content:javascript", e["nested"]["flags"])
        self.assertIn("nested_active_content:javascript", r["flags"])

    def test_nested_untrailed_encrypted_pdf(self):
        inner = make_pdf([b"1 0 obj\n<< /Encrypt << /Filter /Standard /V 4 /R 4 >> >>\nendobj\n"], trailer=False)
        r = analyze_pdf(make_pdf([embedded(inner)]))
        self.assertEqual(r["flags"].count("nested_encrypted"), 1)
        self.assertIn("nested_no_trailer_or_startxref", r["flags"])
        self.assertNotIn("encrypted", r["flags"])  # outer is clean

    def test_recursion_depth_is_bounded(self):
        doc = make_pdf([b"1 0 obj\n<< /S /JavaScript >>\nendobj\n"])
        for _ in range(5):
            doc = make_pdf([embedded(doc)])
        r = analyze_pdf(doc, Limits(max_depth=2))
        d = r["deep_check"]["embedded_files"][0]  # depth 0 -> nested depth 1 -> nested depth 2 -> skipped
        d = d["nested"]["deep_check"]["embedded_files"][0]
        d = d["nested"]["deep_check"]["embedded_files"][0]
        self.assertEqual(d["nested_skipped"], "max recursion depth reached")

    def test_non_zlib_stream_gets_diagnostics(self):
        bad = b"\x00\x01notzlib" * 4
        r = analyze_pdf(make_pdf([stream_obj(2, b"/Filter /FlateDecode", bad)]))
        dc = r["deep_check"]
        self.assertEqual(dc["streams_not_inflatable"], 1)
        diag = dc["stream_diagnostics"][0]
        self.assertEqual(diag["filter"], "/FlateDecode")
        self.assertEqual(diag["first2_hex"], "0001")
        self.assertEqual(diag["stream_bytes"], len(bad))
        self.assertTrue(diag["zlib_error"])
        self.assertIn("undecodable_streams", r["flags"])

    def test_non_flate_filter_is_reported_not_decoded(self):
        r = analyze_pdf(make_pdf([stream_obj(2, b"/Filter /DCTDecode", b"\xff\xd8\xff\xe0")]))
        diag = r["deep_check"]["stream_diagnostics"][0]
        self.assertEqual(diag["filter"], "/DCTDecode")

    def test_encrypt_present(self):
        pdf = make_pdf([b"1 0 obj\n<< /Filter /Standard /V 4 /R 4 >>\nendobj\n"])
        pdf = pdf.replace(b"trailer\n<< ", b"trailer\n<< /Encrypt 1 0 R ")
        r = analyze_pdf(pdf)
        self.assertIn("encrypted", r["flags"])
        self.assertEqual(r["static_check"]["encrypt_ref"], "1 0 R")
        self.assertIn("/Filter /Standard", r["static_check"]["standard_security_handler"])

    def test_missing_trailer_and_header_flags(self):
        r = analyze_pdf(b"hello world, not a pdf")
        self.assertIn("no_pdf_header", r["flags"])
        self.assertIn("no_trailer_or_startxref", r["flags"])

    def test_inflation_cap_is_enforced(self):
        big = flate(b"A" * 100000)
        r = analyze_pdf(make_pdf([stream_obj(2, b"/Filter /FlateDecode", big)]), Limits(max_inflate_bytes=1000))
        self.assertEqual(r["deep_check"]["streams_truncated_at_cap"], 1)
        self.assertIn("analysis_limits_hit", r["flags"])

    def test_total_inflation_budget_is_enforced(self):
        s = [stream_obj(i, b"/Filter /FlateDecode", flate(b"A" * 5000)) for i in range(2, 6)]
        r = analyze_pdf(make_pdf(s), Limits(max_inflate_bytes=5000, max_total_inflate_bytes=7000))
        self.assertGreaterEqual(r["deep_check"]["streams_skipped_budget"], 1)
        self.assertIn("analysis_limits_hit", r["flags"])

    def test_stream_count_is_bounded(self):
        s = [stream_obj(i, b"", b"x") for i in range(2, 12)]
        r = analyze_pdf(make_pdf(s), Limits(max_streams=3))
        self.assertEqual(r["deep_check"]["streams"], 3)
        self.assertEqual(r["deep_check"]["streams_over_limit"], 7)

    def test_attachment_extensions_only(self):
        pdf = make_pdf([b"1 0 obj\n<< /Type /Filespec /F (invoice.EXE) /UF (a.zip) >>\nendobj\n"])
        self.assertEqual(deep_check(pdf)["attachment_extensions"], ["exe", "zip"])

    def test_empty_input(self):
        r = analyze_pdf(b"")
        self.assertEqual(r["static_check"]["bytes"], 0)


if __name__ == "__main__":
    unittest.main()
