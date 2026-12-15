import tempfile
import unittest
from pathlib import Path

from ciby.approval import ApprovalPolicy
from ciby.audit import AuditLog
from ciby.engagement import Authorization, Engagement
from ciby.exceptions import ScopeViolation
from ciby.findings import FindingsStore, Severity
from ciby.scope import Scope
from ciby.tools.supplychain import (
    DependencyScan, OSVProvider, UnconfiguredDependencyProvider,
    parse_package_json, parse_requirements_txt,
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


class TestParseRequirementsTxt(unittest.TestCase):
    def test_parses_pinned_versions(self):
        text = "flask==2.0.1\n# comment\nrequests==2.25.0\nnumpy\n"
        pkgs = parse_requirements_txt(text)
        self.assertEqual(pkgs, [("flask", "2.0.1"), ("requests", "2.25.0")])

    def test_strips_extras_and_markers(self):
        text = "foo[extra]==1.2.3; python_version>='3.8'\n"
        pkgs = parse_requirements_txt(text)
        self.assertEqual(pkgs, [("foo", "1.2.3")])


class TestParsePackageJson(unittest.TestCase):
    def test_parses_dependencies_and_dev(self):
        text = '{"dependencies": {"lodash": "^4.17.21"}, "devDependencies": {"jest": "~29.0.0"}}'
        pkgs = parse_package_json(text)
        self.assertIn(("lodash", "4.17.21"), pkgs)
        self.assertIn(("jest", "29.0.0"), pkgs)

    def test_invalid_json_returns_empty(self):
        self.assertEqual(parse_package_json("not json"), [])


class FakeVulnerableProvider:
    def lookup_batch(self, packages, ecosystem):
        out = []
        for name, version in packages:
            vulns = []
            if name == "flask":
                vulns.append({"id": "GHSA-xxxx", "summary": "RCE conhecida", "severity": "CRITICAL"})
            out.append({"package": name, "version": version, "vulns": vulns})
        return out


class TestDependencyScan(unittest.TestCase):
    def test_vulnerable_dependency_recorded_as_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            tool = DependencyScan(provider=FakeVulnerableProvider())
            res = tool.execute(
                eng, "https://acme.example/",
                manifest="flask==2.0.1\nrequests==2.25.0\n", format="requirements",
            )
            self.assertEqual(res.data["vulnerable_packages"], 1)
            self.assertEqual(res.data["findings_recorded"], 1)
            f = eng.findings.list()[0]
            self.assertEqual(f.severity, Severity.CRITICAL)
            self.assertEqual(f.cwe, "GHSA-xxxx")

    def test_no_vulnerabilities_no_findings(self):
        class CleanProvider:
            def lookup_batch(self, packages, ecosystem):
                return [{"package": n, "version": v, "vulns": []} for n, v in packages]

        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            tool = DependencyScan(provider=CleanProvider())
            res = tool.execute(eng, "https://acme.example/", manifest="flask==2.0.1\n")
            self.assertEqual(res.data["vulnerable_packages"], 0)
            self.assertEqual(eng.findings.list(), [])

    def test_unconfigured_provider_returns_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            tool = DependencyScan(provider=UnconfiguredDependencyProvider())
            res = tool.execute(eng, "https://acme.example/", manifest="flask==2.0.1\n")
            self.assertEqual(res.data["results"], [])

    def test_invalid_format_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            tool = DependencyScan(provider=UnconfiguredDependencyProvider())
            res = tool.execute(eng, "https://acme.example/", manifest="x", format="toml")
            self.assertFalse(res.ok)

    def test_out_of_scope_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp)
            tool = DependencyScan(provider=UnconfiguredDependencyProvider())
            with self.assertRaises(ScopeViolation):
                tool.execute(eng, "https://evil.com/", manifest="flask==2.0.1\n")

    def test_is_passive_no_approval_needed(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp, approvals=ApprovalPolicy(callback=lambda r: False))
            tool = DependencyScan(provider=UnconfiguredDependencyProvider())
            res = tool.execute(eng, "https://acme.example/", manifest="flask==2.0.1\n")
            self.assertTrue(res.ok)


class TestOSVProvider(unittest.TestCase):
    def test_lookup_batch_parses_results(self):
        def fake_http(url, payload, timeout=30.0):
            return {"results": [{"vulns": [
                {"id": "OSV-1", "summary": "algo ruim", "database_specific": {"severity": "HIGH"}},
            ]}]}

        provider = OSVProvider(http=fake_http)
        out = provider.lookup_batch([("flask", "2.0.1")], "PyPI")
        self.assertEqual(out[0]["vulns"][0]["id"], "OSV-1")
        self.assertEqual(out[0]["vulns"][0]["severity"], "HIGH")

    def test_empty_packages_no_request(self):
        calls = []

        def fake_http(url, payload, timeout=30.0):
            calls.append(payload)
            return {"results": []}

        provider = OSVProvider(http=fake_http)
        self.assertEqual(provider.lookup_batch([], "PyPI"), [])
        self.assertEqual(calls, [])

    def test_http_error_returns_error_entries(self):
        def fake_http(url, payload, timeout=30.0):
            raise RuntimeError("boom")

        provider = OSVProvider(http=fake_http)
        out = provider.lookup_batch([("flask", "2.0.1")], "PyPI")
        self.assertEqual(out[0]["package"], "flask")
        self.assertIn("error", out[0])


if __name__ == "__main__":
    unittest.main()
