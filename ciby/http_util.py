"""Funções HTTP mínimas usando só a biblioteca padrão."""

import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field

USER_AGENT = "ciby-pentest/1.0"


@dataclass
class Resposta:
    url: str
    status: int
    cabecalhos: list[tuple[str, str]] = field(default_factory=list)
    corpo: bytes = b""

    def cabecalho(self, nome: str) -> str | None:
        nome = nome.lower()
        for k, v in self.cabecalhos:
            if k.lower() == nome:
                return v
        return None

    def todos(self, nome: str) -> list[str]:
        nome = nome.lower()
        return [v for k, v in self.cabecalhos if k.lower() == nome]


class _SemRedirecionar(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def requisitar(url: str, timeout: float = 10.0, seguir_redirecionamento: bool = True,
               max_bytes: int = 65536, verificar_tls: bool = True) -> Resposta:
    ctx = ssl.create_default_context()
    if not verificar_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    handlers = [urllib.request.HTTPSHandler(context=ctx)]
    if not seguir_redirecionamento:
        handlers.append(_SemRedirecionar())
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with opener.open(req, timeout=timeout) as r:
            return Resposta(r.geturl(), r.status, list(r.headers.items()), r.read(max_bytes))
    except urllib.error.HTTPError as e:
        corpo = e.read(max_bytes) if e.fp else b""
        return Resposta(url, e.code, list(e.headers.items()) if e.headers else [], corpo)


def normalizar_url(alvo: str) -> str:
    if "://" not in alvo:
        alvo = "https://" + alvo
    return alvo.rstrip("/")
