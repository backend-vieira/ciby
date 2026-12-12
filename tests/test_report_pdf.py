import tempfile
import unittest
from pathlib import Path

from ciby.engagement import Authorization
from ciby.findings import Finding, FindingsStore, Severity
from ciby.report import write_report
from ciby.report_pdf import render_pdf


def seed(store):
    store.add(Finding(title="SQLi no login", severity=Severity.CRITICAL,
                      target="app.acme.example", cvss=9.8,
                      recommendation="Prepared statements."))
    store.add(Finding(title="Sem HSTS", severity=Severity.LOW, target="acme.example"))


class TestReportPDF(unittest.TestCase):
    def test_generates_valid_pdf_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = FindingsStore(Path(tmp) / "f.db")
            seed(store)
            auth = Authorization(authorized=True, reference="ROE-1", client="ACME")
            out = render_pdf(
                Path(tmp) / "r.pdf", engagement_name="eng", authorization=auth,
                findings=store.list(), counts=store.counts(),
            )
            self.assertTrue(out.exists())
            data = out.read_bytes()
            self.assertTrue(data.startswith(b"%PDF"))
            self.assertGreater(len(data), 500)

    def test_empty_findings_still_generates(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = FindingsStore(Path(tmp) / "f.db")
            auth = Authorization(authorized=True, reference="ROE-1")
            out = render_pdf(
                Path(tmp) / "r.pdf", engagement_name="eng", authorization=auth,
                findings=[], counts=store.counts(),
            )
            self.assertTrue(out.read_bytes().startswith(b"%PDF"))

    def test_write_report_dispatches_by_extension(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = FindingsStore(Path(tmp) / "f.db")
            seed(store)
            auth = Authorization(authorized=True, reference="ROE-1")
            pdf_out = write_report(Path(tmp) / "r.pdf", engagement_name="eng",
                                   authorization=auth, store=store)
            self.assertTrue(pdf_out.read_bytes().startswith(b"%PDF"))

            md_out = write_report(Path(tmp) / "r.md", engagement_name="eng",
                                  authorization=auth, store=store)
            self.assertIn("Relatório de Pentest", md_out.read_text())


if __name__ == "__main__":
    unittest.main()
