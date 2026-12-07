import json
import tempfile
import unittest
from pathlib import Path

from ciby.integrations.nlm_auth import TokenStore
from ciby.integrations.notebooklm import NotebookLMError


class TestTokenStore(unittest.TestCase):
    def test_save_and_load_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = TokenStore(Path(tmp) / "sub" / "nlm_token.json")
            self.assertFalse(store.exists())
            store.save(json.dumps({"token": "x", "refresh_token": "r"}))
            self.assertTrue(store.exists())
            info = store.load_info()
            self.assertEqual(info["token"], "x")
            self.assertEqual(info["refresh_token"], "r")

    def test_load_missing_gives_clear_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = TokenStore(Path(tmp) / "nope.json")
            with self.assertRaises(NotebookLMError) as ctx:
                store.load_info()
            self.assertIn("nlm-login", str(ctx.exception))

    def test_token_file_permissions_are_restrictive(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "nlm_token.json"
            TokenStore(p).save("{}")
            mode = p.stat().st_mode & 0o777
            self.assertEqual(mode, 0o600)


if __name__ == "__main__":
    unittest.main()
