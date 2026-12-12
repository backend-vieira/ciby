import os
import tempfile
import unittest
from pathlib import Path

from ciby.config import load_config
from ciby.engagement import Engagement
from ciby.notebook import EngagementNotebook


def base_config(tmp, name="eng-cfg", extra=None):
    cfg = {
        "name": name,
        "authorization": {"authorized": True, "reference": "ROE-1"},
        "scope": {"domains": ["acme.example"]},
        "audit_log": str(Path(tmp) / "audit.jsonl"),
    }
    cfg.update(extra or {})
    return cfg


class TestNotebookFromConfig(unittest.TestCase):
    def test_notebook_created_by_default(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = base_config(tmp)
            cwd = os.getcwd()
            os.chdir(tmp)  # caminho padrão é relativo ('notebook/<nome>.md')
            try:
                eng = Engagement.from_config(cfg)
                self.assertIsInstance(eng.notebook, EngagementNotebook)
                self.assertTrue(eng.notebook.path.exists())
            finally:
                os.chdir(cwd)

    def test_notebook_disabled_with_false(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = base_config(tmp, extra={"notebook": False})
            eng = Engagement.from_config(cfg)
            self.assertIsNone(eng.notebook)

    def test_notebook_custom_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            custom = str(Path(tmp) / "custom_notebook.md")
            cfg = base_config(tmp, extra={"notebook": custom})
            eng = Engagement.from_config(cfg)
            self.assertEqual(str(eng.notebook.path), custom)


if __name__ == "__main__":
    unittest.main()
