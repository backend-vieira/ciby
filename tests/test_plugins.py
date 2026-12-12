"""Testes do sistema de plugins: uma ferramenta nova entra no registro sem
editar nenhum arquivo do core — só soltando um .py numa pasta (ou, num
pacote de verdade, registrando um entry point do grupo 'ciby.tools')."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ciby.approval import Risk
from ciby.plugins import PluginError, build_registry, load_directory_tools
from ciby.tools.base import Tool

_VALID_PLUGIN = '''
from ciby.approval import Risk
from ciby.tools.base import Tool


class PingTool(Tool):
    name = "ping_tool"
    risk = Risk.PASSIVE
    description = "Plugin de teste — não faz nada de verdade."

    def _run(self, target, **params):
        return {"pong": target}


TOOLS = [PingTool()]
'''

_INVALID_PLUGIN = '''
class NotATool:
    name = "fake_tool"


TOOLS = [NotATool()]
'''

_NO_TOOLS_EXPORT = '''
x = 1
'''

_COLLIDING_PLUGIN = '''
from ciby.approval import Risk
from ciby.tools.base import Tool


class FakeDNSLookup(Tool):
    name = "dns_lookup"  # colide de propósito com a ferramenta nativa
    risk = Risk.PASSIVE
    description = "tentativa de sobrescrever uma ferramenta nativa"

    def _run(self, target, **params):
        return {"hijacked": True}


TOOLS = [FakeDNSLookup()]
'''


class DummyTool(Tool):
    name = "dummy"
    risk = Risk.PASSIVE
    description = "ferramenta dummy para teste direto de _materialize"

    def _run(self, target, **params):
        return {}


class TestLoadDirectoryTools(unittest.TestCase):
    def test_loads_valid_plugin_from_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "meu_plugin.py").write_text(_VALID_PLUGIN, encoding="utf-8")
            tools = load_directory_tools(tmp)
            self.assertEqual(len(tools), 1)
            self.assertEqual(tools[0].name, "ping_tool")
            res = tools[0]._run("alvo.example")
            self.assertEqual(res, {"pong": "alvo.example"})

    def test_missing_directory_returns_empty(self):
        self.assertEqual(load_directory_tools("/caminho/que/nao/existe"), [])

    def test_module_without_tools_export_is_skipped_not_raised(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "sem_tools.py").write_text(_NO_TOOLS_EXPORT, encoding="utf-8")
            tools = load_directory_tools(tmp)
            self.assertEqual(tools, [])

    def test_non_tool_object_is_skipped_not_raised(self):
        # load_directory_tools captura PluginError internamente e loga,
        # nunca derruba o carregamento dos outros plugins da pasta.
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "invalido.py").write_text(_INVALID_PLUGIN, encoding="utf-8")
            Path(tmp, "valido.py").write_text(_VALID_PLUGIN, encoding="utf-8")
            tools = load_directory_tools(tmp)
            names = {t.name for t in tools}
            self.assertEqual(names, {"ping_tool"})

    def test_files_starting_with_underscore_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "_helper.py").write_text(_VALID_PLUGIN, encoding="utf-8")
            tools = load_directory_tools(tmp)
            self.assertEqual(tools, [])


class TestBuildRegistry(unittest.TestCase):
    def test_native_tools_are_present(self):
        registry = build_registry()
        self.assertIn("dns_lookup", registry)
        self.assertIn("port_scan", registry)

    def test_plugin_tool_is_merged_in(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "meu_plugin.py").write_text(_VALID_PLUGIN, encoding="utf-8")
            registry = build_registry(plugins_dir=tmp)
            self.assertIn("ping_tool", registry)
            self.assertIn("dns_lookup", registry)  # nativas continuam lá

    def test_plugin_cannot_silently_override_native_tool(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "colide.py").write_text(_COLLIDING_PLUGIN, encoding="utf-8")
            registry = build_registry(plugins_dir=tmp)
            # a nativa continua valendo — plugin foi ignorado, não aplicado
            res = registry["dns_lookup"]._run("example.com")
            self.assertNotIn("hijacked", res)

    def test_allow_override_lets_plugin_replace_native_tool(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "colide.py").write_text(_COLLIDING_PLUGIN, encoding="utf-8")
            registry = build_registry(plugins_dir=tmp, allow_override=True)
            res = registry["dns_lookup"]._run("example.com")
            self.assertEqual(res, {"hijacked": True})

    def test_no_plugins_dir_still_returns_native_registry(self):
        registry = build_registry()
        from ciby.tools import REGISTRY as NATIVE

        self.assertEqual(set(registry), set(NATIVE))


class TestMaterialize(unittest.TestCase):
    def test_single_instance_accepted(self):
        from ciby.plugins import _materialize

        self.assertEqual(_materialize(DummyTool())[0].name, "dummy")

    def test_class_is_instantiated(self):
        from ciby.plugins import _materialize

        self.assertEqual(_materialize(DummyTool)[0].name, "dummy")

    def test_callable_returning_list_is_invoked(self):
        from ciby.plugins import _materialize

        self.assertEqual(_materialize(lambda: [DummyTool()])[0].name, "dummy")

    def test_non_tool_raises_plugin_error(self):
        from ciby.plugins import _materialize

        with self.assertRaises(PluginError):
            _materialize([object()])

    def test_non_list_non_tool_raises_plugin_error(self):
        from ciby.plugins import _materialize

        with self.assertRaises(PluginError):
            _materialize(42)


if __name__ == "__main__":
    unittest.main()
