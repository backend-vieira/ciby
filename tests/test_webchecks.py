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
from ciby.tools.webchecks import (
    CookieFlagsCheck, CorsMisconfigCheck, GitExposureCheck,
    SecurityHeadersCheck, _parse_cookie_flags,
)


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


def fake_response(url="https://acme.example:443/", status=200, headers=None,
                   set_cookie=None, body=""):
    return {
        "url": url, "status": status, "headers": headers or {},
        "set_cookie": set_cookie or [], "body": body,
    }


class TestParseCookieFlags(unittest.TestCase):
    def test_all_flags_present(self):
        flags = _parse_cookie_flags("sid=abc; Secure; HttpOnly; SameSite=Strict")
        self.assertEqual(flags, {"secure": True, "httponly": True, "samesite": True})

    def test_no_flags(self):
        flags = _parse_cookie_flags("sid=abc")
        self.assertEqual(flags, {"secure": False, "httponly": False, "samesite": False})


class TestSecurityHeadersCheck(unittest.TestCase):
    def test_missing_headers_recorded_as_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            with patch("ciby.tools.webchecks.http_request",
                       return_value=fake_response(headers={})):
                res = SecurityHeadersCheck().execute(eng, "https://acme.example/")
            self.assertEqual(len(res.data["missing"]), 5)
            self.assertEqual(res.data["findings_recorded"], 5)
            self.assertEqual(len(eng.findings.list()), 5)

    def test_all_present_no_findings(self):
        headers = {
            "strict-transport-security": "max-age=1", "content-security-policy": "default-src 'self'",
            "x-content-type-options": "nosniff", "x-frame-options": "DENY",
            "referrer-policy": "no-referrer",
        }
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            with patch("ciby.tools.webchecks.http_request",
                       return_value=fake_response(headers=headers)):
                res = SecurityHeadersCheck().execute(eng, "https://acme.example/")
            self.assertEqual(res.data["missing"], [])
            self.assertEqual(eng.findings.list(), [])

    def test_out_of_scope_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            with self.assertRaises(ScopeViolation):
                SecurityHeadersCheck().execute(eng, "https://evil.com/")


class TestCookieFlagsCheck(unittest.TestCase):
    def test_cookie_missing_secure_is_medium(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            with patch("ciby.tools.webchecks.http_request",
                       return_value=fake_response(set_cookie=["sid=abc; HttpOnly"])):
                res = CookieFlagsCheck().execute(eng, "https://acme.example/")
            self.assertEqual(res.data["findings_recorded"], 1)
            f = eng.findings.list()[0]
            self.assertEqual(f.severity, Severity.MEDIUM)
            self.assertEqual(f.cwe, "CWE-614")

    def test_fully_flagged_cookie_no_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            cookie = "sid=abc; Secure; HttpOnly; SameSite=Strict"
            with patch("ciby.tools.webchecks.http_request",
                       return_value=fake_response(set_cookie=[cookie])):
                res = CookieFlagsCheck().execute(eng, "https://acme.example/")
            self.assertEqual(res.data.get("findings_recorded", 0), 0)
            self.assertEqual(eng.findings.list(), [])


class TestGitExposureCheck(unittest.TestCase):
    def test_exposed_git_head_is_high_finding(self):
        def fake(target, *, path=None, timeout=8.0, extra_headers=None):
            if path == "/.git/HEAD":
                return fake_response(status=200, body="ref: refs/heads/main\n")
            return fake_response(status=404, body="not found")

        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            with patch("ciby.tools.webchecks.http_request", side_effect=fake):
                res = GitExposureCheck().execute(eng, "https://acme.example/")
            self.assertEqual(res.data["findings_recorded"], 1)
            f = eng.findings.list()[0]
            self.assertEqual(f.severity, Severity.HIGH)
            self.assertEqual(f.cwe, "CWE-540")

    def test_nothing_exposed_no_findings(self):
        def fake(target, *, path=None, timeout=8.0, extra_headers=None):
            return fake_response(status=404, body="not found")

        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            with patch("ciby.tools.webchecks.http_request", side_effect=fake):
                res = GitExposureCheck().execute(eng, "https://acme.example/")
            self.assertEqual(res.data.get("findings_recorded", 0), 0)

    def test_requires_approval(self):
        def fake(target, *, path=None, timeout=8.0, extra_headers=None):
            return fake_response(status=404, body="")

        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp, approvals=ApprovalPolicy(callback=deny_all))
            with patch("ciby.tools.webchecks.http_request", side_effect=fake):
                with self.assertRaises(ApprovalDenied):
                    GitExposureCheck().execute(eng, "https://acme.example/")


class TestCorsMisconfigCheck(unittest.TestCase):
    def test_reflected_origin_with_credentials_is_high(self):
        def fake(target, *, path=None, timeout=10.0, extra_headers=None):
            origin = extra_headers["Origin"]
            return fake_response(headers={
                "access-control-allow-origin": origin,
                "access-control-allow-credentials": "true",
            })

        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            with patch("ciby.tools.webchecks.http_request", side_effect=fake):
                res = CorsMisconfigCheck().execute(eng, "https://acme.example/")
            self.assertTrue(res.data["reflects_arbitrary_origin"])
            findings = eng.findings.list()
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].severity, Severity.HIGH)
            self.assertEqual(findings[0].cwe, "CWE-942")

    def test_wildcard_with_credentials_is_critical(self):
        def fake(target, *, path=None, timeout=10.0, extra_headers=None):
            return fake_response(headers={
                "access-control-allow-origin": "*",
                "access-control-allow-credentials": "true",
            })

        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            with patch("ciby.tools.webchecks.http_request", side_effect=fake):
                res = CorsMisconfigCheck().execute(eng, "https://acme.example/")
            self.assertTrue(res.data["wildcard_with_credentials"])
            severities = {f.severity for f in eng.findings.list()}
            self.assertIn(Severity.CRITICAL, severities)

    def test_no_cors_headers_no_findings(self):
        def fake(target, *, path=None, timeout=10.0, extra_headers=None):
            return fake_response(headers={})

        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            with patch("ciby.tools.webchecks.http_request", side_effect=fake):
                res = CorsMisconfigCheck().execute(eng, "https://acme.example/")
            self.assertEqual(eng.findings.list(), [])


if __name__ == "__main__":
    unittest.main()
