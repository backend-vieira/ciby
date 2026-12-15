import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ciby.approval import ApprovalPolicy, deny_all
from ciby.audit import AuditLog
from ciby.engagement import Authorization, Engagement
from ciby.exceptions import ApprovalDenied, ScopeViolation
from ciby.findings import FindingsStore, Severity
from ciby.scope import Scope
from ciby.tools.hardening import ErrorDisclosureProbe, SRICheck, TLSConfigCheck


def make_eng(tmp, approvals=None):
    eng = Engagement(
        name="t",
        scope=Scope.from_dict({"domains": ["acme.example"]}),
        authorization=Authorization(authorized=True, reference="ROE"),
        audit=AuditLog(Path(tmp) / "a.jsonl", engagement="t"),
        approvals=approvals or ApprovalPolicy(callback=lambda r: True),
    )
    eng.findings = FindingsStore(Path(tmp) / "f.db")
    return eng


def fake_response(url="https://acme.example:443/", status=200, headers=None, body=""):
    return {"url": url, "status": status, "headers": headers or {}, "set_cookie": [], "body": body}


class TestTLSConfigCheck(unittest.TestCase):
    def test_weak_protocol_accepted_is_high_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            with patch("ciby.tools.hardening._accepts_weak_tls", side_effect=[True, False]), \
                 patch("ciby.tools.hardening._cert_days_to_expiry", return_value=120), \
                 patch("ciby.tools.hardening._negotiated_protocol", return_value="TLSv1.3"):
                res = TLSConfigCheck().execute(eng, "https://acme.example/")
            self.assertEqual(res.data["weak_protocols_accepted"], ["TLSv1"])
            findings = eng.findings.list()
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].severity, Severity.HIGH)
            self.assertEqual(findings[0].cwe, "CWE-327")

    def test_expired_cert_is_critical(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            with patch("ciby.tools.hardening._accepts_weak_tls", return_value=False), \
                 patch("ciby.tools.hardening._cert_days_to_expiry", return_value=-5), \
                 patch("ciby.tools.hardening._negotiated_protocol", return_value="TLSv1.3"):
                res = TLSConfigCheck().execute(eng, "https://acme.example/")
            findings = eng.findings.list()
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].severity, Severity.CRITICAL)
            self.assertEqual(findings[0].cwe, "CWE-324")

    def test_healthy_tls_no_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            with patch("ciby.tools.hardening._accepts_weak_tls", return_value=False), \
                 patch("ciby.tools.hardening._cert_days_to_expiry", return_value=200), \
                 patch("ciby.tools.hardening._negotiated_protocol", return_value="TLSv1.3"):
                res = TLSConfigCheck().execute(eng, "https://acme.example/")
            self.assertEqual(eng.findings.list(), [])

    def test_non_https_target_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            res = TLSConfigCheck().execute(eng, "http://acme.example/")
            self.assertIn("skipped", res.data)

    def test_out_of_scope_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            with self.assertRaises(ScopeViolation):
                TLSConfigCheck().execute(eng, "https://evil.com/")


class TestSRICheck(unittest.TestCase):
    def test_cross_origin_script_without_integrity_is_finding(self):
        body = '<html><head><script src="https://cdn.other.example/lib.js"></script></head></html>'
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            with patch("ciby.tools.hardening.http_request",
                       return_value=fake_response(body=body)):
                res = SRICheck().execute(eng, "https://acme.example/")
            self.assertEqual(res.data["cross_origin_scripts_missing_integrity"],
                              ["https://cdn.other.example/lib.js"])
            findings = eng.findings.list()
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].cwe, "CWE-1104")

    def test_script_with_integrity_no_finding(self):
        body = (
            '<script src="https://cdn.other.example/lib.js" '
            'integrity="sha384-abc" crossorigin="anonymous"></script>'
        )
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            with patch("ciby.tools.hardening.http_request",
                       return_value=fake_response(body=body)):
                res = SRICheck().execute(eng, "https://acme.example/")
            self.assertEqual(res.data["cross_origin_scripts_missing_integrity"], [])
            self.assertEqual(eng.findings.list(), [])

    def test_same_origin_script_ignored(self):
        body = '<script src="/static/app.js"></script>'
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            with patch("ciby.tools.hardening.http_request",
                       return_value=fake_response(body=body)):
                res = SRICheck().execute(eng, "https://acme.example/")
            self.assertEqual(res.data["cross_origin_scripts_missing_integrity"], [])


class TestErrorDisclosureProbe(unittest.TestCase):
    def test_python_traceback_leak_is_finding(self):
        def fake(target, *, path=None, timeout=8.0, extra_headers=None):
            return fake_response(status=500, body="Traceback (most recent call last):\n...")

        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            with patch("ciby.tools.hardening.http_request", side_effect=fake):
                res = ErrorDisclosureProbe().execute(eng, "https://acme.example/app")
            findings = eng.findings.list()
            self.assertGreaterEqual(len(findings), 1)
            self.assertEqual(findings[0].cwe, "CWE-209")
            self.assertEqual(findings[0].severity, Severity.MEDIUM)

    def test_generic_404_no_leak_no_finding(self):
        def fake(target, *, path=None, timeout=8.0, extra_headers=None):
            return fake_response(status=404, body="not found")

        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            with patch("ciby.tools.hardening.http_request", side_effect=fake):
                res = ErrorDisclosureProbe().execute(eng, "https://acme.example/app")
            self.assertEqual(eng.findings.list(), [])

    def test_requires_approval(self):
        def fake(target, *, path=None, timeout=8.0, extra_headers=None):
            return fake_response(status=404, body="")

        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp, approvals=ApprovalPolicy(callback=deny_all))
            with patch("ciby.tools.hardening.http_request", side_effect=fake):
                with self.assertRaises(ApprovalDenied):
                    ErrorDisclosureProbe().execute(eng, "https://acme.example/app")

    def test_out_of_scope_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            with self.assertRaises(ScopeViolation):
                ErrorDisclosureProbe().execute(eng, "https://evil.com/app")


if __name__ == "__main__":
    unittest.main()
