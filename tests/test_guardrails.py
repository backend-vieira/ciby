import tempfile
import unittest
from pathlib import Path

from ciby.approval import ApprovalPolicy, Risk, deny_all
from ciby.audit import AuditLog
from ciby.engagement import Authorization, Engagement
from ciby.exceptions import ApprovalDenied, AuthorizationError, ScopeViolation
from ciby.scope import Scope
from ciby.tools.base import Tool


class DummyActive(Tool):
    name = "dummy_active"
    risk = Risk.ACTIVE
    description = "ferramenta de teste"

    def _run(self, target, **params):
        return {"touched": target, "params": params}


class DummyPassive(Tool):
    name = "dummy_passive"
    risk = Risk.PASSIVE
    description = "coleta passiva de teste"

    def _run(self, target, **params):
        return {"seen": target}


def make_engagement(tmp, approvals):
    return Engagement(
        name="t",
        scope=Scope.from_dict({"domains": ["acme.example"]}),
        authorization=Authorization(authorized=True, reference="ROE-1"),
        audit=AuditLog(Path(tmp) / "a.jsonl", engagement="t"),
        approvals=approvals,
    )


class TestGuardrails(unittest.TestCase):
    def test_unauthorized_engagement_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(AuthorizationError):
                Engagement(
                    name="t",
                    scope=Scope.from_dict({"domains": ["acme.example"]}),
                    authorization=Authorization(authorized=False),
                    audit=AuditLog(Path(tmp) / "a.jsonl", engagement="t"),
                )

    def test_out_of_scope_blocked_and_audited(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_engagement(tmp, ApprovalPolicy(callback=lambda r: True))
            with self.assertRaises(ScopeViolation):
                DummyActive().execute(eng, "evil.com")
            log = (Path(tmp) / "a.jsonl").read_text()
            self.assertIn("scope_violation", log)

    def test_active_requires_approval(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_engagement(tmp, ApprovalPolicy(callback=deny_all))
            with self.assertRaises(ApprovalDenied):
                DummyActive().execute(eng, "acme.example")

    def test_passive_auto_approved(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_engagement(tmp, ApprovalPolicy(callback=deny_all))
            res = DummyPassive().execute(eng, "acme.example")
            self.assertTrue(res.ok)
            self.assertEqual(res.data["seen"], "acme.example")

    def test_approved_active_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_engagement(tmp, ApprovalPolicy(callback=lambda r: True))
            res = DummyActive().execute(eng, "acme.example", foo="bar")
            self.assertTrue(res.ok)
            self.assertEqual(res.data["touched"], "acme.example")

    def test_audit_chain_integrity(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_engagement(tmp, ApprovalPolicy(callback=lambda r: True))
            DummyActive().execute(eng, "acme.example")
            self.assertTrue(eng.audit.verify())
            # adultera o log e confirma que a verificação quebra
            p = Path(tmp) / "a.jsonl"
            lines = p.read_text().splitlines()
            lines[0] = lines[0].replace('"ok"', '"tampered"')
            p.write_text("\n".join(lines) + "\n")
            self.assertFalse(eng.audit.verify())

    def test_dry_run_denies_everything(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_engagement(
                tmp, ApprovalPolicy(callback=lambda r: True, dry_run=True)
            )
            with self.assertRaises(ApprovalDenied):
                DummyPassive().execute(eng, "acme.example")


if __name__ == "__main__":
    unittest.main()
