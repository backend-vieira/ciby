import tempfile
import unittest
from pathlib import Path

from ciby.approval import ApprovalPolicy, Risk, deny_all
from ciby.audit import AuditLog
from ciby.engagement import Authorization, Engagement
from ciby.exceptions import ApprovalDenied, ScopeViolation
from ciby.findings import FindingsStore, Severity
from ciby.scope import Scope
from ciby.tools.external import GobusterDir, NmapScan, NucleiScan

NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
 <host>
  <ports>
   <port protocol="tcp" portid="22">
    <state state="open"/>
    <service name="ssh" product="OpenSSH" version="8.9"/>
   </port>
   <port protocol="tcp" portid="80">
    <state state="open"/>
    <service name="http" product="nginx" version="1.24"/>
   </port>
   <port protocol="tcp" portid="81">
    <state state="closed"/>
   </port>
  </ports>
 </host>
</nmaprun>"""

NUCLEI_JSONL = (
    '{"template-id":"CVE-2021-1234","matched-at":"https://acme.example/x",'
    '"host":"acme.example","info":{"name":"Teste XSS","severity":"high",'
    '"description":"XSS refletido","remediation":"Sanitizar entrada",'
    '"classification":{"cwe-id":["CWE-79"]}}}\n'
)


def make_eng(tmp, approvals=None, with_findings=False):
    eng = Engagement(
        name="t",
        scope=Scope.from_dict({"domains": ["acme.example"]}),
        authorization=Authorization(authorized=True, reference="ROE"),
        audit=AuditLog(Path(tmp) / "a.jsonl", engagement="t"),
        approvals=approvals or ApprovalPolicy(callback=lambda r: True),
    )
    if with_findings:
        eng.findings = FindingsStore(Path(tmp) / "f.db")
    return eng


def fake_runner(output):
    def run(args, timeout):
        return 0, output, ""
    return run


class TestNmap(unittest.TestCase):
    def test_parses_open_ports_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            res = NmapScan(runner=fake_runner(NMAP_XML)).execute(eng, "acme.example")
            self.assertTrue(res.ok)
            ports = {p["port"] for p in res.data["ports"]}
            self.assertEqual(ports, {22, 80})  # 81 está closed
            self.assertEqual(res.data["ports"][0]["product"], "OpenSSH")

    def test_no_dangerous_script_flag(self):
        tool = NmapScan(runner=fake_runner(NMAP_XML))
        args = tool.build_args("acme.example")
        self.assertNotIn("--script", args)
        self.assertIn("-sV", args)

    def test_active_requires_approval(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp, approvals=ApprovalPolicy(callback=deny_all))
            with self.assertRaises(ApprovalDenied):
                NmapScan(runner=fake_runner(NMAP_XML)).execute(eng, "acme.example")

    def test_out_of_scope_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            with self.assertRaises(ScopeViolation):
                NmapScan(runner=fake_runner(NMAP_XML)).execute(eng, "evil.com")


class TestNuclei(unittest.TestCase):
    def test_excludes_dangerous_tags(self):
        args = NucleiScan(runner=fake_runner("")).build_args("https://acme.example")
        i = args.index("-exclude-tags")
        self.assertIn("dos", args[i + 1])
        self.assertIn("intrusive", args[i + 1])

    def test_invalid_severity_sanitized(self):
        args = NucleiScan(runner=fake_runner("")).build_args(
            "https://acme.example", severity="high,rm-rf,critical"
        )
        i = args.index("-severity")
        self.assertEqual(args[i + 1], "high,critical")  # "rm-rf" descartado

    def test_findings_auto_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp, with_findings=True)
            res = NucleiScan(runner=fake_runner(NUCLEI_JSONL)).execute(
                eng, "https://acme.example"
            )
            self.assertTrue(res.ok)
            self.assertEqual(res.data["findings_recorded"], 1)
            f = eng.findings.list()[0]
            self.assertEqual(f.severity, Severity.HIGH)
            self.assertEqual(f.title, "Teste XSS")
            self.assertEqual(f.cwe, "CWE-79")


class TestGobuster(unittest.TestCase):
    def test_requires_wordlist(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            res = GobusterDir(runner=fake_runner("")).execute(eng, "https://acme.example")
            self.assertFalse(res.ok)
            self.assertIn("wordlist", res.error)

    def test_parses_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            wl = Path(tmp) / "wl.txt"
            wl.write_text("admin\nlogin\n")
            eng = make_eng(tmp)
            out = "/admin (Status: 200)\n/login (Status: 302)\n"
            res = GobusterDir(runner=fake_runner(out)).execute(
                eng, "https://acme.example", wordlist=str(wl)
            )
            self.assertTrue(res.ok)
            self.assertEqual(res.data["count"], 2)


if __name__ == "__main__":
    unittest.main()
