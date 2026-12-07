import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path

from ciby.approval import ApprovalPolicy, Risk
from ciby.audit import AuditLog
from ciby.engagement import Authorization, Engagement
from ciby.exceptions import AuthorizationError
from ciby.scope import Scope
from ciby.tools.base import Tool


class PassiveTool(Tool):
    name = "p"
    risk = Risk.PASSIVE
    description = "t"

    def _run(self, target, **params):
        return {"ok": target}


def eng_with_window(tmp, start, end):
    return Engagement(
        name="t",
        scope=Scope.from_dict({"domains": ["acme.example"]}),
        authorization=Authorization(
            authorized=True, reference="ROE", start=start, end=end
        ),
        audit=AuditLog(Path(tmp) / "a.jsonl", engagement="t"),
        approvals=ApprovalPolicy(callback=lambda r: True),
    )


class TestWindow(unittest.TestCase):
    def test_before_window_blocks_engagement_start(self):
        future = (date.today() + timedelta(days=5)).isoformat()
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(AuthorizationError):
                eng_with_window(tmp, future, future)

    def test_after_window_blocks_action_and_audits(self):
        past = (date.today() - timedelta(days=5)).isoformat()
        with tempfile.TemporaryDirectory() as tmp:
            # engagement iniciada com janela já ativa, depois "expira"
            today = date.today().isoformat()
            eng = eng_with_window(tmp, past, today)
            # força expiração mudando o end para ontem
            eng.authorization.end = (date.today() - timedelta(days=1)).isoformat()
            with self.assertRaises(AuthorizationError):
                PassiveTool().execute(eng, "acme.example")
            self.assertIn("window_violation", (Path(tmp) / "a.jsonl").read_text())

    def test_active_window_allows(self):
        past = (date.today() - timedelta(days=1)).isoformat()
        future = (date.today() + timedelta(days=1)).isoformat()
        with tempfile.TemporaryDirectory() as tmp:
            eng = eng_with_window(tmp, past, future)
            res = PassiveTool().execute(eng, "acme.example")
            self.assertTrue(res.ok)

    def test_no_dates_allows(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = eng_with_window(tmp, "", "")
            res = PassiveTool().execute(eng, "acme.example")
            self.assertTrue(res.ok)

    def test_invalid_date_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(AuthorizationError):
                eng_with_window(tmp, "07/12/2026", "")


if __name__ == "__main__":
    unittest.main()
