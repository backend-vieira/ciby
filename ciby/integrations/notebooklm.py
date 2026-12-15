"""Integração com a API oficial do Gemini Notebook (ex-NotebookLM).

Permite PUXAR dados do NotebookLM pro ciby: listar notebooks, ler um notebook e
suas fontes; e EMPURRAR: adicionar o relatório da engagement como fonte.

Estado da API (public preview / pre-GA, final de 2026):
  - Serviço REST: https://notebook.googleapis.com , versão v1
  - Autenticação: OAuth 2.0 (Bearer). NÃO aceita API key.
  - Somente CONTA PESSOAL do Google. Workspace → 403. Conta que nunca entrou no
    NotebookLM → 404 ao criar notebook.
  - Também existe um MCP remoto oficial em notebook.googleapis.com/mcp .

⚠️ VERIFIQUE antes de produção: por ser pre-GA, os caminhos e o escopo OAuth
podem mudar. Confirme em https://developers.google.com/notebook/reference/rest
   - OAUTH_SCOPE abaixo é o valor esperado; ajuste se a doc divergir.
   - Os métodos de leitura (list/get) são estáveis na forma REST do Google.

Projeto: a camada HTTP é injetável (``http=``) para testar sem rede nem token.
"""

from __future__ import annotations

import json
import os
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

BASE_URL = "https://notebook.googleapis.com"
API_VERSION = "v1"
# Escopo OAuth esperado — CONFIRMAR na doc oficial (pode mudar em pre-GA).
OAUTH_SCOPE = "https://www.googleapis.com/auth/notebook"
_CA_BUNDLE = "/root/.ccr/ca-bundle.crt"

from ciby.exceptions import CibyError

HttpFn = Callable[[str, str, dict, bytes | None], tuple[int, str]]


# Erro específico desta integração (herda de CibyError)
class NotebookLMError(CibyError):
    pass


# Monta o contexto TLS usando o CA bundle do proxy do ambiente, se existir
def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if os.path.exists(_CA_BUNDLE):
        try:
            ctx.load_verify_locations(_CA_BUNDLE)
        except Exception:  # noqa: BLE001
            pass
    return ctx


# Implementação padrão da camada HTTP (usa urllib) — pode ser trocada por
# uma função fake nos testes, sem precisar de rede nem token de verdade
def _default_http(method: str, url: str, headers: dict, body: bytes | None):
    req = urllib.request.Request(url, method=method, headers=headers, data=body)
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ssl_context()) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")


class NotebookLMClient:
    """Cliente mínimo da API do Gemini Notebook, focado em leitura (pull)."""

    def __init__(
        self,
        token: str,
        *,
        base_url: str = BASE_URL,
        version: str = API_VERSION,
        http: HttpFn | None = None,
    ):
        # Exige um token OAuth não vazio — a API não aceita API key
        if not token:
            raise NotebookLMError(
                "Token OAuth ausente. Obtenha um token com o escopo "
                f"{OAUTH_SCOPE!r} (conta pessoal do Google)."
            )
        self.token = token
        self.base = f"{base_url.rstrip('/')}/{version}"
        self._http = http or _default_http

    # -- baixo nível -------------------------------------------------------

    # Monta e envia a requisição HTTP com o Bearer token, e traduz os
    # erros HTTP mais comuns (403/404) em mensagens claras pro usuário
    def _request(self, method: str, path: str, params: dict | None = None,
                 payload: dict | None = None) -> Any:
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/json",
        }
        body = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        status, text = self._http(method, url, headers, body)
        if status == 403:
            raise NotebookLMError(
                "403 — a API do Gemini Notebook só aceita CONTA PESSOAL do "
                "Google; contas Workspace são recusadas."
            )
        if status == 404:
            raise NotebookLMError(
                "404 — recurso não encontrado, ou a conta nunca acessou o "
                "NotebookLM. Entre uma vez no produto e tente de novo."
            )
        if status >= 400:
            raise NotebookLMError(f"HTTP {status}: {text[:300]}")
        return json.loads(text) if text.strip() else {}

    # -- PULL (leitura) ----------------------------------------------------

    # Lista todos os notebooks da conta autenticada
    def list_notebooks(self) -> list[dict]:
        data = self._request("GET", "/notebooks")
        return data.get("notebooks", data) if isinstance(data, dict) else data

    # Busca os metadados de um notebook específico pelo id
    def get_notebook(self, notebook_id: str) -> dict:
        return self._request("GET", f"/notebooks/{notebook_id}")

    # Lista as fontes (documentos/URLs) já adicionadas a um notebook
    def list_sources(self, notebook_id: str) -> list[dict]:
        data = self._request("GET", f"/notebooks/{notebook_id}/sources")
        return data.get("sources", data) if isinstance(data, dict) else data

    # -- PUSH (enviar o relatório como fonte) ------------------------------

    def add_web_source(self, notebook_id: str, url: str) -> dict:
        """Adiciona uma URL como fonte do notebook (ex.: relatório publicado)."""
        return self._request(
            "POST", f"/notebooks/{notebook_id}/sources",
            payload={"webSource": {"url": url}},
        )


def client_from_env(http: HttpFn | None = None) -> NotebookLMClient:
    """Cria o cliente a partir de CIBY_NLM_TOKEN (token OAuth)."""
    return NotebookLMClient(os.environ.get("CIBY_NLM_TOKEN", ""), http=http)
