"""Persistência da sessão do studio: ao carregar uma engagement, o texto da
config fica salvo localmente — na próxima vez que ``ciby studio`` for
aberto, ela é restaurada automaticamente, sem precisar colar a config de
novo. "De onde você parou": os dados em si (findings, caderno, auditoria)
já são arquivos próprios que não se perdem; o que faltava persistir era só
qual engagement estava carregada.

Mesmo padrão já usado em ``ciby/integrations/nlm_auth.py`` para o token do
NotebookLM: um arquivo em ``~/.ciby/``, com permissão 600.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

DEFAULT_SESSION_PATH = Path.home() / ".ciby" / "studio_session.json"


# Salva/restaura qual engagement estava carregada no studio, entre reinícios
class SessionStore:
    # Guarda o caminho do arquivo de sessão (padrão: ~/.ciby/studio_session.json)
    def __init__(self, path: str | Path = DEFAULT_SESSION_PATH):
        self.path = Path(path)

    # Grava o texto da config carregada + a flag de auto-aprovação, com
    # permissão 600 (pode conter dados do contrato/ROE)
    def save(self, config_text: str, *, auto_approve_active: bool = False) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(
            json.dumps(
                {"config_text": config_text, "auto_approve_active": auto_approve_active}
            ),
            encoding="utf-8",
        )
        try:
            self.path.chmod(0o600)  # pode conter dados do contrato/ROE
        except OSError:
            pass

    # Lê a sessão salva; devolve None se não existir ou estiver corrompida
    # (nunca levanta exceção — um arquivo quebrado não pode travar o startup)
    def load(self) -> dict[str, Any] | None:
        if not self.path.exists():
            return None
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None

    # Apaga a sessão salva (botão "Esquecer esta engagement" no studio)
    def clear(self) -> None:
        try:
            self.path.unlink()
        except OSError:
            pass
