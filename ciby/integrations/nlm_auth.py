"""Login OAuth do NotebookLM (Gemini Notebook) — faça uma vez, use sempre.

Fluxo:
  1. Você cria uma credencial OAuth (tipo "Desktop app") no Google Cloud e baixa
     o arquivo client_secrets.json. (Ter o app do Gemini NÃO basta — o código
     precisa dessa credencial.)
  2. `ciby nlm-login --client-secrets client_secrets.json` abre o navegador,
     você autoriza, e o token (com refresh_token) é salvo em ~/.ciby/nlm_token.json.
  3. Depois, `ciby nlm-sources <id>` etc. usam o token salvo e o renovam sozinhos.

Só conta PESSOAL do Google (Workspace é recusado pela API).

As libs do Google são importadas sob demanda, então o resto do ciby funciona
sem elas instaladas.
"""

from __future__ import annotations

import json
from pathlib import Path

from ciby.integrations.notebooklm import OAUTH_SCOPE, NotebookLMError

DEFAULT_TOKEN_PATH = Path.home() / ".ciby" / "nlm_token.json"


class TokenStore:
    """Persistência simples do token OAuth em JSON (stdlib, testável)."""

    # Guarda o caminho onde o token fica salvo (padrão: ~/.ciby/nlm_token.json)
    def __init__(self, path: str | Path = DEFAULT_TOKEN_PATH):
        self.path = Path(path)

    # True se já existe um token salvo neste caminho
    def exists(self) -> bool:
        return self.path.exists()

    # Grava o token no disco com permissão 600 (só o dono lê) — é um segredo
    def save(self, authorized_user_json: str) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(authorized_user_json, encoding="utf-8")
        try:
            self.path.chmod(0o600)  # token é segredo
        except OSError:
            pass

    # Lê o token salvo; levanta erro claro se 'ciby nlm-login' nunca rodou
    def load_info(self) -> dict:
        if not self.exists():
            raise NotebookLMError(
                f"Sem token salvo em {self.path}. Rode 'ciby nlm-login' primeiro."
            )
        return json.loads(self.path.read_text(encoding="utf-8"))


def login(client_secrets_path: str | Path,
          token_path: str | Path = DEFAULT_TOKEN_PATH) -> Path:
    """Executa o fluxo OAuth de app instalado e salva o token."""
    try:
        from google_auth_oauthlib.flow import InstalledAppFlow
    except ImportError as exc:  # pragma: no cover
        raise NotebookLMError(
            "Instale as libs: pip install google-auth google-auth-oauthlib"
        ) from exc

    if not Path(client_secrets_path).exists():
        raise NotebookLMError(
            f"client_secrets.json não encontrado: {client_secrets_path}"
        )
    flow = InstalledAppFlow.from_client_secrets_file(
        str(client_secrets_path), scopes=[OAUTH_SCOPE]
    )
    creds = flow.run_local_server(port=0)
    store = TokenStore(token_path)
    store.save(creds.to_json())
    return store.path


def get_access_token(token_path: str | Path = DEFAULT_TOKEN_PATH) -> str:
    """Carrega o token salvo, renova se expirado, e devolve o access token."""
    try:
        from google.auth.transport.requests import Request
        from google.oauth2.credentials import Credentials
    except ImportError as exc:  # pragma: no cover
        raise NotebookLMError(
            "Instale as libs: pip install google-auth google-auth-oauthlib"
        ) from exc

    info = TokenStore(token_path).load_info()
    creds = Credentials.from_authorized_user_info(info, scopes=[OAUTH_SCOPE])
    if not creds.valid:
        if creds.expired and creds.refresh_token:
            creds.refresh(Request())
            TokenStore(token_path).save(creds.to_json())
        else:
            raise NotebookLMError(
                "Token inválido e sem refresh. Rode 'ciby nlm-login' de novo."
            )
    return creds.token
