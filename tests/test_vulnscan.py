import tempfile
import unittest
from pathlib import Path

from ciby.approval import ApprovalPolicy
from ciby.audit import AuditLog
from ciby.engagement import Authorization, Engagement
from ciby.findings import FindingsStore, Severity
from ciby.scope import Scope
from ciby.tools.vulnscan import (
    CVELookup,
    NVDProvider,
    UnconfiguredVulnProvider,
    correlate_nmap,
    severity_from_cvss,
)

NVD_RESPONSE = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2023-44487",
                "descriptions": [{"lang": "en", "value": "HTTP/2 Rapid Reset"}],
                "metrics": {
                    "cvssMetricV31": [
                        {"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}
                    ]
                },
            }
        }
    ]
}


def make_eng(tmp, with_findings=True):
    eng = Engagement(
        name="t",
        scope=Scope.from_dict({"domains": ["acme.example"]}),
        authorization=Authorization(authorized=True, reference="ROE"),
        audit=AuditLog(Path(tmp) / "a.jsonl", engagement="t"),
        approvals=ApprovalPolicy(callback=lambda r: True),
    )
    if with_findings:
        eng.findings = FindingsStore(Path(tmp) / "f.db")
    return eng


class TestSeverity(unittest.TestCase):
    def test_cvss_mapping(self):
        self.assertEqual(severity_from_cvss(9.8), Severity.CRITICAL)
        self.assertEqual(severity_from_cvss(7.5), Severity.HIGH)
        self.assertEqual(severity_from_cvss(5.0), Severity.MEDIUM)
        self.assertEqual(severity_from_cvss(2.0), Severity.LOW)
        self.assertEqual(severity_from_cvss(None), Severity.INFO)


class TestNVDProvider(unittest.TestCase):
    def test_parses_cves_and_sends_apikey(self):
        calls = {}

        def fake_http(url, headers, timeout=30.0):
            calls["url"] = url
            calls["headers"] = headers
            return NVD_RESPONSE

        prov = NVDProvider(api_key="KEY123", http=fake_http)
        res = prov.lookup("nginx", "1.24")
        self.assertTrue(res["configured"])
        self.assertEqual(res["cves"][0]["id"], "CVE-2023-44487")
        self.assertEqual(res["cves"][0]["cvss"], 7.5)
        self.assertIn("nginx", calls["url"])
        self.assertEqual(calls["headers"]["apiKey"], "KEY123")

    def test_network_error_graceful(self):
        def boom(url, headers, timeout=30.0):
            raise OSError("sem rede")

        res = NVDProvider(http=boom).lookup("nginx", "1.24")
        self.assertEqual(res["cves"], [])
        self.assertIn("error", res)


class TestCVELookup(unittest.TestCase):
    def test_unconfigured_no_fake_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            res = CVELookup().execute(eng, "acme.example", product="nginx")
            self.assertTrue(res.ok)
            self.assertFalse(res.data["configured"])
            self.assertEqual(eng.findings.list(), [])

    def test_records_findings_from_cves(self):
        def fake_http(url, headers, timeout=30.0):
            return NVD_RESPONSE

        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            tool = CVELookup(provider=NVDProvider(http=fake_http))
            res = tool.execute(eng, "acme.example", product="nginx", version="1.24")
            self.assertEqual(res.data["findings_recorded"], 1)
            f = eng.findings.list()[0]
            self.assertEqual(f.severity, Severity.HIGH)
            self.assertEqual(f.cvss, 7.5)
            self.assertIn("CVE-2023-44487", f.title)


class TestCorrelateNmap(unittest.TestCase):
    def test_extracts_services(self):
        def fake_http(url, headers, timeout=30.0):
            return NVD_RESPONSE

        nmap_data = {"ports": [
            {"port": 80, "product": "nginx", "version": "1.24"},
            {"port": 22, "product": "", "version": ""},  # sem produto, ignorado
        ]}
        out = correlate_nmap(nmap_data, NVDProvider(http=fake_http))
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["product"], "nginx")
        self.assertEqual(out[0]["cves"][0]["id"], "CVE-2023-44487")


if __name__ == "__main__":
    unittest.main()
