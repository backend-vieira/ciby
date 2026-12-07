import tempfile
import unittest
from pathlib import Path

from ciby.approval import ApprovalPolicy
from ciby.audit import AuditLog
from ciby.engagement import Authorization, Engagement
from ciby.exceptions import ScopeViolation
from ciby.scope import Scope
from ciby.tools import osint
from ciby.tools.osint import DomainBreachCheck, SubdomainEnum


def make_engagement(tmp):
    return Engagement(
        name="t",
        scope=Scope.from_dict({"domains": ["acme.example"]}),
        authorization=Authorization(authorized=True, reference="ROE-1"),
        audit=AuditLog(Path(tmp) / "a.jsonl", engagement="t"),
        approvals=ApprovalPolicy(callback=lambda r: True),
    )


class TestSubdomainEnum(unittest.TestCase):
    def test_out_of_scope_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_engagement(tmp)
            with self.assertRaises(ScopeViolation):
                SubdomainEnum().execute(eng, "google.com")

    def test_filters_results_to_authorized_domain(self):
        fake = [
            {"name_value": "www.acme.example\n*.acme.example"},
            {"name_value": "api.acme.example"},
            {"name_value": "evil.com"},  # deve ser descartado
        ]
        orig = osint._http_get_json
        osint._http_get_json = lambda url, timeout=20.0: fake
        try:
            with tempfile.TemporaryDirectory() as tmp:
                eng = make_engagement(tmp)
                res = SubdomainEnum().execute(eng, "acme.example")
        finally:
            osint._http_get_json = orig
        self.assertTrue(res.ok)
        subs = res.data["subdomains"]
        self.assertIn("www.acme.example", subs)
        self.assertIn("api.acme.example", subs)
        self.assertNotIn("evil.com", subs)


class FakeProvider:
    def check_domain(self, domain):
        return {"configured": True, "breaches": 3, "domain_checked": domain}


class TestDomainBreachCheck(unittest.TestCase):
    def test_unconfigured_returns_instruction_not_fake_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_engagement(tmp)
            res = DomainBreachCheck().execute(eng, "acme.example")
            self.assertTrue(res.ok)
            self.assertFalse(res.data["configured"])

    def test_injected_provider_and_email_domain_extraction(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_engagement(tmp)
            tool = DomainBreachCheck(provider=FakeProvider())
            res = tool.execute(eng, "ceo@acme.example")
            self.assertTrue(res.data["configured"])
            self.assertEqual(res.data["domain"], "acme.example")
            self.assertEqual(res.data["breaches"], 3)

    def test_breach_check_out_of_scope_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_engagement(tmp)
            with self.assertRaises(ScopeViolation):
                DomainBreachCheck().execute(eng, "someone@gmail.com")


if __name__ == "__main__":
    unittest.main()
