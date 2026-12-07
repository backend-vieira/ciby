import json
import unittest

from ciby.integrations.notebooklm import NotebookLMClient, NotebookLMError


class FakeHttp:
    """HTTP falso: grava as chamadas e devolve respostas programadas."""

    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, headers, body))
        status, payload = self.responses.pop(0)
        return status, json.dumps(payload) if not isinstance(payload, str) else payload


class TestNotebookLMClient(unittest.TestCase):
    def test_requires_token(self):
        with self.assertRaises(NotebookLMError):
            NotebookLMClient("")

    def test_list_notebooks_and_auth_header(self):
        http = FakeHttp([(200, {"notebooks": [{"notebookId": "n1", "title": "Eng ACME"}]})])
        c = NotebookLMClient("tok123", http=http)
        nbs = c.list_notebooks()
        self.assertEqual(nbs[0]["notebookId"], "n1")
        # usa Bearer e a versão v1
        method, url, headers, body = http.calls[0]
        self.assertEqual(method, "GET")
        self.assertTrue(url.endswith("/v1/notebooks"))
        self.assertEqual(headers["Authorization"], "Bearer tok123")

    def test_list_sources(self):
        http = FakeHttp([(200, {"sources": [{"sourceId": "s1"}]})])
        c = NotebookLMClient("t", http=http)
        srcs = c.list_sources("n1")
        self.assertEqual(srcs[0]["sourceId"], "s1")
        self.assertTrue(http.calls[0][1].endswith("/v1/notebooks/n1/sources"))

    def test_add_web_source_posts_payload(self):
        http = FakeHttp([(200, {"sourceId": "s9"})])
        c = NotebookLMClient("t", http=http)
        c.add_web_source("n1", "https://example.com/report.html")
        method, url, headers, body = http.calls[0]
        self.assertEqual(method, "POST")
        self.assertIn("report.html", body.decode())

    def test_403_workspace_message(self):
        http = FakeHttp([(403, {"error": "forbidden"})])
        c = NotebookLMClient("t", http=http)
        with self.assertRaises(NotebookLMError) as ctx:
            c.list_notebooks()
        self.assertIn("CONTA PESSOAL", str(ctx.exception))

    def test_404_message(self):
        http = FakeHttp([(404, {"error": "not found"})])
        c = NotebookLMClient("t", http=http)
        with self.assertRaises(NotebookLMError) as ctx:
            c.get_notebook("nX")
        self.assertIn("404", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
