import tempfile
import unittest
from pathlib import Path

from ciby.engagement import Authorization
from ciby.findings import Finding, FindingsStore, Severity
from ciby.report import render_markdown, write_report


def seed(store):
    store.add(Finding(title="SQLi no login", severity=Severity.CRITICAL,
                      target="app.acme.example", cvss=9.8,
                      recommendation="Usar prepared statements."))
    store.add(Finding(title="Header ausente", severity=Severity.LOW,
                      target="acme.example"))


class TestFindings(unittest.TestCase):
    def test_add_list_and_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = FindingsStore(Path(tmp) / "f.db")
            seed(store)
            items = store.list()
            self.assertEqual(len(items), 2)
            # mais severo primeiro
            self.assertEqual(items[0].severity, Severity.CRITICAL)
            self.assertEqual(store.counts()["critical"], 1)
            self.assertEqual(store.counts()["low"], 1)

    def test_persistence_across_instances(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "f.db"
            s1 = FindingsStore(p)
            seed(s1)
            s1.close()
            s2 = FindingsStore(p)
            self.assertEqual(len(s2.list()), 2)


class TestReport(unittest.TestCase):
    def test_markdown_has_summary_and_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = FindingsStore(Path(tmp) / "f.db")
            seed(store)
            auth = Authorization(authorized=True, reference="ROE-1",
                                 client="ACME")
            md = render_markdown("eng", auth, store.list(), store.counts())
            self.assertIn("Sumário executivo", md)
            self.assertIn("SQLi no login", md)
            self.assertIn("CVSS 9.8", md)
            self.assertIn("ACME", md)

    def test_write_report_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = FindingsStore(Path(tmp) / "f.db")
            seed(store)
            auth = Authorization(authorized=True, reference="ROE-1")
            out = write_report(Path(tmp) / "r.md", engagement_name="eng",
                               authorization=auth, store=store)
            self.assertTrue(out.exists())
            self.assertIn("Relatório de Pentest", out.read_text())


if __name__ == "__main__":
    unittest.main()
