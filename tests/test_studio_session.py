"""Testes da persistência de sessão do studio: a engagement carregada volta
sozinha na próxima vez que o studio abrir ("de onde você parou")."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ciby.studio.session import SessionStore


class TestSessionStore(unittest.TestCase):
    def test_load_without_file_returns_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SessionStore(Path(tmp, "sessao.json"))
            self.assertIsNone(store.load())

    def test_save_then_load_roundtrips(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SessionStore(Path(tmp, "sessao.json"))
            store.save("name: x\n", auto_approve_active=True)
            data = store.load()
            self.assertEqual(data["config_text"], "name: x\n")
            self.assertTrue(data["auto_approve_active"])

    def test_save_sets_restrictive_permissions(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "sessao.json")
            store = SessionStore(path)
            store.save("name: x\n")
            mode = path.stat().st_mode & 0o777
            self.assertEqual(mode, 0o600)

    def test_clear_removes_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "sessao.json")
            store = SessionStore(path)
            store.save("name: x\n")
            self.assertTrue(path.exists())
            store.clear()
            self.assertFalse(path.exists())

    def test_clear_on_missing_file_does_not_raise(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SessionStore(Path(tmp, "nao-existe.json"))
            store.clear()  # não deve levantar

    def test_load_with_corrupted_json_returns_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "sessao.json")
            path.write_text("{ isso não é json", encoding="utf-8")
            store = SessionStore(path)
            self.assertIsNone(store.load())

    def test_creates_parent_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "aninhado", "sessao.json")
            store = SessionStore(path)
            store.save("name: x\n")
            self.assertTrue(path.exists())


class TestStudioStateRestoreSession(unittest.TestCase):
    def _config(self, tmp) -> str:
        return f"""
name: restaurada
scope:
  domains: [example.com]
authorization:
  authorized: true
  client: Acme
  reference: ROE-1
notebook: false
findings_db: false
audit_log: "{tmp}/audit.jsonl"
"""

    def test_restore_session_reloads_saved_engagement(self):
        from ciby.studio.state import StudioState

        with tempfile.TemporaryDirectory() as tmp:
            session_path = Path(tmp, "sessao.json")
            store = SessionStore(session_path)

            first = StudioState(session_store=store)
            first.load_engagement(self._config(tmp))
            self.assertEqual(first.engagement.name, "restaurada")

            second = StudioState(session_store=store)
            self.assertIsNone(second.engagement)
            restored = second.restore_session()
            self.assertTrue(restored)
            self.assertIsNotNone(second.engagement)
            self.assertEqual(second.engagement.name, "restaurada")

    def test_restore_session_without_store_does_nothing(self):
        from ciby.studio.state import StudioState

        state = StudioState(session_store=None)
        self.assertFalse(state.restore_session())

    def test_restore_session_without_saved_file_does_nothing(self):
        from ciby.studio.state import StudioState

        with tempfile.TemporaryDirectory() as tmp:
            store = SessionStore(Path(tmp, "nunca-salvo.json"))
            state = StudioState(session_store=store)
            self.assertFalse(state.restore_session())

    def test_restore_session_with_broken_config_does_not_raise(self):
        from ciby.studio.state import StudioState

        with tempfile.TemporaryDirectory() as tmp:
            session_path = Path(tmp, "sessao.json")
            store = SessionStore(session_path)
            store.save("isto: [não é uma engagement válida")  # YAML até parseia, falta authorization
            state = StudioState(session_store=store)
            # não deve levantar — só retorna False e segue com o studio vazio
            self.assertFalse(state.restore_session())
            self.assertIsNone(state.engagement)


if __name__ == "__main__":
    unittest.main()
