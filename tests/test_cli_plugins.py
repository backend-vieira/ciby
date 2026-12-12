"""Cobre a parte de CLI do sistema de plugins: 'tools-list' e 'tool-run'
devem expor qualquer ferramenta registrada (nativa ou de plugins_dir) sem
precisar de um subcomando próprio para ela."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from ciby.cli import main

_VALID_PLUGIN = '''
from ciby.approval import Risk
from ciby.tools.base import Tool


class EchoTool(Tool):
    name = "echo_tool"
    risk = Risk.PASSIVE
    description = "ferramenta de plugin de teste"

    def _run(self, target, **params):
        return {"echo": target, "params": params}


TOOLS = [EchoTool()]
'''


class TestCliPlugins(unittest.TestCase):
    def _write_config(self, tmp: str, *, plugins_dir: str | None = None) -> str:
        cfg_path = Path(tmp, "engagement.json")
        cfg = {
            "name": "t",
            "scope": {"domains": ["example.com"]},
            "authorization": {
                "authorized": True, "client": "Acme", "reference": "ROE-1",
            },
            "notebook": False,
            "findings_db": False,
            "audit_log": str(Path(tmp, "audit.jsonl")),
        }
        if plugins_dir:
            cfg["plugins_dir"] = plugins_dir
        cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
        return str(cfg_path)

    def test_tools_list_shows_native_tools(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._write_config(tmp)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = main(["-c", cfg, "tools-list"])
            self.assertEqual(rc, 0)
            self.assertIn("dns_lookup", out.getvalue())

    def test_tools_list_shows_plugin_tools(self):
        with tempfile.TemporaryDirectory() as tmp:
            plugins_dir = Path(tmp, "plugins")
            plugins_dir.mkdir()
            Path(plugins_dir, "echo.py").write_text(_VALID_PLUGIN, encoding="utf-8")
            cfg = self._write_config(tmp, plugins_dir=str(plugins_dir))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = main(["-c", cfg, "tools-list"])
            self.assertEqual(rc, 0)
            self.assertIn("echo_tool", out.getvalue())
            self.assertIn("dns_lookup", out.getvalue())  # nativas continuam lá

    def test_tool_run_executes_plugin_tool_by_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            plugins_dir = Path(tmp, "plugins")
            plugins_dir.mkdir()
            Path(plugins_dir, "echo.py").write_text(_VALID_PLUGIN, encoding="utf-8")
            cfg = self._write_config(tmp, plugins_dir=str(plugins_dir))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = main(["-c", cfg, "--yes", "tool-run", "echo_tool", "example.com"])
            self.assertEqual(rc, 0)
            result = json.loads(out.getvalue())
            self.assertTrue(result["ok"])
            self.assertEqual(result["data"]["echo"], "example.com")

    def test_tool_run_unknown_tool_fails_clearly(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._write_config(tmp)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = main(["-c", cfg, "tool-run", "ferramenta_que_nao_existe", "example.com"])
            self.assertEqual(rc, 2)
            self.assertIn("não encontrada", err.getvalue())

    def test_tool_run_respects_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._write_config(tmp)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = main(["-c", cfg, "tool-run", "dns_lookup", "fora-de-escopo.test"])
            self.assertEqual(rc, 2)
            self.assertIn("recusado", err.getvalue())

    def test_tool_run_param_flag_is_parsed(self):
        with tempfile.TemporaryDirectory() as tmp:
            plugins_dir = Path(tmp, "plugins")
            plugins_dir.mkdir()
            Path(plugins_dir, "echo.py").write_text(_VALID_PLUGIN, encoding="utf-8")
            cfg = self._write_config(tmp, plugins_dir=str(plugins_dir))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = main([
                    "-c", cfg, "--yes", "tool-run", "echo_tool", "example.com",
                    "--param", "chave=valor",
                ])
            self.assertEqual(rc, 0)
            result = json.loads(out.getvalue())
            self.assertEqual(result["data"]["params"], {"chave": "valor"})


if __name__ == "__main__":
    unittest.main()
