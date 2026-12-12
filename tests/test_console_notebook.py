import io
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

from ciby import console
from ciby.approval import ApprovalPolicy, Noise, Risk
from ciby.audit import AuditLog
from ciby.engagement import Authorization, Engagement
from ciby.findings import Finding, FindingsStore, Severity
from ciby.notebook import EngagementNotebook
from ciby.scope import Scope
from ciby.tools.base import AutoFindingsTool, Tool


class LoudTool(AutoFindingsTool):
    name = "loud_tool"
    risk = Risk.ACTIVE
    noise = Noise.HIGH
    description = "ferramenta ruidosa de teste"

    def _run(self, target, **params):
        return {"touched": target}

    def to_findings(self, target, data):
        return [Finding(
            title="Achado de teste", severity=Severity.CRITICAL,
            target=target, cvss=9.1, recommendation="Corrigir já.",
        )]


class QuietTool(Tool):
    name = "quiet_tool"
    risk = Risk.PASSIVE
    noise = Noise.LOW
    description = "ferramenta discreta de teste"

    def _run(self, target, **params):
        return {"ok": target}


def make_eng(tmp, notebook=None):
    eng = Engagement(
        name="t",
        scope=Scope.from_dict({"domains": ["acme.example"]}),
        authorization=Authorization(authorized=True, reference="ROE"),
        audit=AuditLog(Path(tmp) / "a.jsonl", engagement="t"),
        approvals=ApprovalPolicy(callback=lambda r: True),
        notebook=notebook,
    )
    eng.findings = FindingsStore(Path(tmp) / "f.db")
    return eng


class TestConsole(unittest.TestCase):
    def test_show_finding_prints_to_stderr_with_severity(self):
        f = Finding(title="SQLi", severity=Severity.CRITICAL, target="x", cvss=9.8)
        buf = io.StringIO()
        with redirect_stderr(buf):
            console.show_finding(f)
        out = buf.getvalue()
        self.assertIn("VULNERABILIDADE ENCONTRADA", out)
        self.assertIn("CRÍTICA", out)
        self.assertIn("SQLi", out)
        self.assertIn("9.8", out)

    def test_alert_noise_prints_warning(self):
        buf = io.StringIO()
        with redirect_stderr(buf):
            console.alert_noise("nmap_scan", "acme.example", Noise.HIGH, "desc")
        out = buf.getvalue()
        self.assertIn("ALERTA DE DETECÇÃO", out)
        self.assertIn("ALTO", out)
        self.assertIn("nmap_scan", out)


class TestNotebook(unittest.TestCase):
    def test_creates_file_with_header(self):
        with tempfile.TemporaryDirectory() as tmp:
            nb = EngagementNotebook(Path(tmp) / "nb.md", engagement_name="eng-x")
            text = nb.path.read_text()
            self.assertIn("Caderno de campo", text)
            self.assertIn("eng-x", text)

    def test_log_step_appends(self):
        with tempfile.TemporaryDirectory() as tmp:
            nb = EngagementNotebook(Path(tmp) / "nb.md")
            nb.log_step(tool="nmap_scan", target="acme.example", risk="active", status="ok")
            text = nb.path.read_text()
            self.assertIn("nmap_scan", text)
            self.assertIn("acme.example", text)
            self.assertIn("ok", text)

    def test_log_finding_appends_details(self):
        with tempfile.TemporaryDirectory() as tmp:
            nb = EngagementNotebook(Path(tmp) / "nb.md")
            f = Finding(title="SQLi crítico", severity=Severity.CRITICAL,
                       target="x", cvss=9.8, cwe="CWE-89",
                       recommendation="Prepared statements.")
            nb.log_finding(f)
            text = nb.path.read_text()
            self.assertIn("SQLi crítico", text)
            self.assertIn("CVSS:** 9.8", text)
            self.assertIn("CWE-89", text)

    def test_log_alert_appends(self):
        with tempfile.TemporaryDirectory() as tmp:
            nb = EngagementNotebook(Path(tmp) / "nb.md")
            nb.log_alert(tool="nuclei_scan", target="x", noise="high", message="muitas requisições")
            text = nb.path.read_text()
            self.assertIn("ALERTA DE RUÍDO", text)
            self.assertIn("nuclei_scan", text)

    def test_grows_across_multiple_actions(self):
        with tempfile.TemporaryDirectory() as tmp:
            nb = EngagementNotebook(Path(tmp) / "nb.md")
            for i in range(5):
                nb.log_step(tool="t", target=f"host{i}", risk="passive", status="ok")
            text = nb.path.read_text()
            for i in range(5):
                self.assertIn(f"host{i}", text)


class TestIntegration(unittest.TestCase):
    def test_choke_point_alerts_before_approval_and_logs_notebook(self):
        with tempfile.TemporaryDirectory() as tmp:
            nb = EngagementNotebook(Path(tmp) / "nb.md")
            eng = make_eng(tmp, notebook=nb)
            buf = io.StringIO()
            with redirect_stderr(buf):
                LoudTool().execute(eng, "acme.example")
            out = buf.getvalue()
            self.assertIn("ALERTA DE DETECÇÃO", out)
            self.assertIn("VULNERABILIDADE ENCONTRADA", out)
            text = nb.path.read_text()
            self.assertIn("loud_tool", text)         # passo registrado
            self.assertIn("Achado de teste", text)    # finding registrado
            self.assertIn("ALERTA DE RUÍDO", text)    # alerta registrado

    def test_quiet_tool_no_alert(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            buf = io.StringIO()
            with redirect_stderr(buf):
                QuietTool().execute(eng, "acme.example")
            self.assertNotIn("ALERTA DE DETECÇÃO", buf.getvalue())

    def test_no_notebook_configured_does_not_break(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp, notebook=None)
            res = LoudTool().execute(eng, "acme.example")
            self.assertTrue(res.ok)


if __name__ == "__main__":
    unittest.main()
