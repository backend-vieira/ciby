"""Hardening adicional derivado do OWASP Top 10:2025 — categorias que dão
para testar de fora (black-box) sem conhecer o fluxo de login/sessão do
cliente: A04 (Falhas Criptográficas), A08 (Falhas de Integridade de Software
e Dados) e A10 (Manuseio Incorreto de Condições Excepcionais).

A06 (Design Inseguro), A07 (Falhas de Autenticação) e A09 (Falhas de
Registro e Alerta) ficam de fora deste módulo de propósito: são categorias
que só dá para avaliar com contexto que um scanner externo não tem (fluxo de
login real, o que o sistema de log do cliente de fato grava/alerta, decisões
de arquitetura) — testar "de fora" nelas tende a ser ruído ou feature
perigosa demais (ex.: tentativa de login = força bruta de credencial).
"""

from __future__ import annotations

import datetime
import re
import socket
import ssl
from typing import Any
from urllib.parse import urljoin, urlparse

from ciby.approval import Noise, Risk
from ciby.findings import Finding, Severity
from ciby.scope import _extract_host
from ciby.tools.base import AutoFindingsTool
from ciby.tools.webchecks import _split_url, http_request

_CA_BUNDLE = "/root/.ccr/ca-bundle.crt"

# -- A04: TLS fraco / certificado -----------------------------------------

#: versões de protocolo consideradas fracas/obsoletas — se o servidor ainda
#: aceitar alguma delas, é uma falha criptográfica real (CWE-327).
_WEAK_TLS_VERSIONS = [
    ("TLSv1", getattr(ssl, "TLSVersion", None) and ssl.TLSVersion.TLSv1),
    ("TLSv1.1", getattr(ssl, "TLSVersion", None) and ssl.TLSVersion.TLSv1_1),
]


# Faz um handshake TLS normal e devolve a versão de protocolo negociada
# (ex.: "TLSv1.3") — o que o servidor usaria numa conexão comum
def _negotiated_protocol(host: str, port: int, timeout: float = 8.0) -> str | None:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return tls.version()


# Conecta via TLS, lê o certificado apresentado e calcula quantos dias
# faltam até a data de expiração (negativo = já expirado)
def _cert_days_to_expiry(host: str, port: int, timeout: float = 8.0) -> int | None:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            cert = tls.getpeercert()
    not_after = cert.get("notAfter")
    if not not_after:
        return None
    expiry = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
    return (expiry - datetime.datetime.utcnow()).days


# Força o handshake a usar só uma versão específica de TLS (ex.: TLSv1.0)
# e vê se o servidor aceita — True significa que a versão fraca ainda está ligada
def _accepts_weak_tls(host: str, port: int, version, timeout: float = 8.0) -> bool:
    if version is None:
        return False
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = version
        ctx.maximum_version = version
    except (ValueError, OSError):
        return False  # o OpenSSL local nem compila suporte a essa versão
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host):
                return True
    except (ssl.SSLError, OSError, socket.timeout):
        return False


# Checa TLS fraco (1.0/1.1 ainda aceito) e proximidade da expiração do certificado
class TLSConfigCheck(AutoFindingsTool):
    name = "tls_config_check"
    risk = Risk.PASSIVE  # handshakes TLS normais, nenhum payload de aplicação
    noise = Noise.LOW
    description = (
        "Confere se o alvo ainda aceita versões obsoletas de TLS (1.0/1.1) "
        "e quantos dias faltam para o certificado expirar — OWASP A04:2025."
    )

    # Pula alvos não-HTTPS; para os demais, testa cada versão fraca de TLS,
    # lê a validade do certificado e a versão negociada normalmente
    def _run(self, target: str, **params: Any) -> dict[str, Any]:
        scheme, host, port, _path = _split_url(target)
        if scheme != "https":
            return {"host": host, "port": port, "skipped": "alvo não é HTTPS"}

        weak_accepted = [
            name for name, version in _WEAK_TLS_VERSIONS
            if _accepts_weak_tls(host, port, version)
        ]
        try:
            days_to_expiry = _cert_days_to_expiry(host, port)
        except Exception as exc:  # noqa: BLE001
            days_to_expiry = None
            cert_error = repr(exc)
        else:
            cert_error = None
        try:
            negotiated = _negotiated_protocol(host, port)
        except Exception:  # noqa: BLE001
            negotiated = None

        return {
            "host": host, "port": port, "negotiated_protocol": negotiated,
            "weak_protocols_accepted": weak_accepted,
            "cert_days_to_expiry": days_to_expiry, "cert_error": cert_error,
        }

    # Um Finding HIGH por versão fraca de TLS aceita, mais um Finding de
    # certificado expirado (CRITICAL) ou expirando em menos de 30 dias (HIGH)
    def to_findings(self, target: str, data: dict[str, Any]) -> list[Finding]:
        host = _extract_host(target)
        out = []
        for proto in data.get("weak_protocols_accepted", []):
            out.append(Finding(
                title=f"Servidor ainda aceita {proto}",
                severity=Severity.HIGH,
                target=host,
                description=f"O handshake TLS forçando {proto} foi aceito pelo servidor.",
                evidence=f"Conexão TLS bem-sucedida com versão máxima/mínima fixada em {proto}.",
                recommendation=(
                    "Desabilitar TLS 1.0/1.1 no servidor/balanceador; exigir TLS 1.2+."
                ),
                cwe="CWE-327",
            ))
        days = data.get("cert_days_to_expiry")
        if days is not None and days < 30:
            sev = Severity.CRITICAL if days < 0 else Severity.HIGH
            out.append(Finding(
                title="Certificado TLS expirado" if days < 0 else "Certificado TLS expirando em breve",
                severity=sev,
                target=host,
                description=(
                    f"O certificado já expirou há {-days} dia(s)." if days < 0
                    else f"Faltam {days} dia(s) para o certificado expirar."
                ),
                evidence=f"cert_days_to_expiry={days}",
                recommendation="Renovar o certificado TLS (ou automatizar a renovação, ex.: ACME/Let's Encrypt).",
                cwe="CWE-324",
            ))
        return out


# -- A08: integridade de recursos de terceiros ----------------------------

_SCRIPT_SRC_RE = re.compile(
    r'<script\b[^>]*\bsrc=["\']([^"\']+)["\'][^>]*>', re.IGNORECASE
)
_INTEGRITY_RE = re.compile(r'\bintegrity=', re.IGNORECASE)


# Procura <script> carregados de outro domínio sem o atributo 'integrity'
class SRICheck(AutoFindingsTool):
    name = "sri_check"
    risk = Risk.PASSIVE  # só lê o HTML normal da página
    noise = Noise.LOW
    description = (
        "Lista <script> carregados de domínio de terceiros sem atributo "
        "'integrity' (Subresource Integrity) — OWASP A08:2025."
    )

    # Varre a página por tags <script src="...">, resolve a URL completa
    # e marca as que vêm de outro domínio E não têm 'integrity'
    def _run(self, target: str, **params: Any) -> dict[str, Any]:
        res = http_request(target)
        own_host = _extract_host(res["url"])
        missing = []
        for tag_match in re.finditer(r'<script\b[^>]*>', res["body"], re.IGNORECASE):
            tag = tag_match.group(0)
            src_match = re.search(r'\bsrc=["\']([^"\']+)["\']', tag, re.IGNORECASE)
            if not src_match:
                continue
            src = urljoin(res["url"], src_match.group(1))
            src_host = urlparse(src).hostname or ""
            if src_host and src_host != own_host and not _INTEGRITY_RE.search(tag):
                missing.append(src)
        return {"url": res["url"], "cross_origin_scripts_missing_integrity": missing}

    # Um Finding MEDIUM por script de terceiro sem 'integrity'
    def to_findings(self, target: str, data: dict[str, Any]) -> list[Finding]:
        host = _extract_host(target)
        out = []
        for src in data.get("cross_origin_scripts_missing_integrity", []):
            out.append(Finding(
                title="Script de terceiro sem Subresource Integrity",
                severity=Severity.MEDIUM,
                target=host,
                description=(
                    f"'{src}' é carregado de outro domínio sem atributo "
                    "'integrity' — se esse CDN/terceiro for comprometido, o "
                    "código injetado roda direto na página, sem checagem."
                ),
                evidence=f"<script src=\"{src}\"> sem 'integrity'.",
                recommendation=(
                    "Adicionar atributo 'integrity' (hash SHA-384) e "
                    "'crossorigin' a todo <script>/<link> de terceiro."
                ),
                cwe="CWE-1104",
            ))
        return out


# -- A10: vazamento de erro / manuseio de condição excepcional ------------

#: assinaturas de stack trace / erro verboso por stack tecnológica comum —
#: curta e fixa de propósito, baixo falso positivo.
_ERROR_SIGNATURES = [
    (re.compile(r"Traceback \(most recent call last\)"), "Python"),
    (re.compile(r"at java\.[\w.]+\(") , "Java"),
    (re.compile(r"Fatal error:.*on line \d+", re.IGNORECASE), "PHP"),
    (re.compile(r"Server Error in '.*' Application", re.IGNORECASE), "ASP.NET"),
    (re.compile(r"Whitelabel Error Page"), "Spring Boot"),
    (re.compile(r"you have an error in your sql syntax", re.IGNORECASE), "SQL"),
    (re.compile(r"at Module\._compile"), "Node.js"),
]

#: caminhos/paths que tendem a disparar erro não tratado num endpoint real
#: sem alterar nenhum dado — cada um testa um tipo diferente de condição
#: excepcional (parâmetro ausente, tipo inválido, caractere de controle).
_PROBES = ["?__ciby_probe=%00", "?id=ciby_nao_e_um_numero", "/%2e%2e%2f%2e%2e"]


# Envia entradas inesperadas e procura assinaturas de stack trace na resposta
class ErrorDisclosureProbe(AutoFindingsTool):
    name = "error_disclosure_probe"
    risk = Risk.ACTIVE  # envia requisições fora do fluxo normal da aplicação
    noise = Noise.LOW
    description = (
        "Envia algumas requisições com entrada inesperada (parâmetro nulo, "
        "tipo inválido, sequência de path incomum) e confere se a resposta "
        "vaza stack trace/erro verboso em vez de falhar de forma controlada "
        "— OWASP A10:2025."
    )

    # Testa cada probe da lista _PROBES (parâmetro nulo, tipo inválido,
    # path incomum) e procura na resposta alguma assinatura de erro
    # verboso conhecida (_ERROR_SIGNATURES)
    def _run(self, target: str, **params: Any) -> dict[str, Any]:
        scheme, host, port, path = _split_url(target)
        results = []
        for probe in _PROBES:
            probe_path = path.rstrip("/") + probe if probe.startswith("/") else path + probe
            try:
                res = http_request(target, path=probe_path, timeout=8.0)
            except Exception as exc:  # noqa: BLE001
                results.append({"probe": probe, "error": repr(exc)})
                continue
            matched_stack = next(
                (name for rx, name in _ERROR_SIGNATURES if rx.search(res["body"])), None
            )
            results.append({
                "probe": probe, "status": res["status"],
                "leaked_stack": matched_stack,
            })
        return {"results": results}

    # Um Finding MEDIUM por probe cuja resposta vazou stack trace
    def to_findings(self, target: str, data: dict[str, Any]) -> list[Finding]:
        host = _extract_host(target)
        out = []
        for item in data.get("results", []):
            stack = item.get("leaked_stack")
            if not stack:
                continue
            out.append(Finding(
                title=f"Vazamento de erro verboso ({stack})",
                severity=Severity.MEDIUM,
                target=host,
                description=(
                    f"A requisição com entrada inesperada ('{item['probe']}') "
                    f"retornou um stack trace de {stack} em vez de uma "
                    "resposta de erro genérica."
                ),
                evidence=f"HTTP {item['status']} contendo assinatura de erro de {stack}.",
                recommendation=(
                    "Capturar exceções no nível certo e devolver uma mensagem "
                    "de erro genérica ao cliente; logar o detalhe só no "
                    "servidor, nunca na resposta HTTP."
                ),
                cwe="CWE-209",
            ))
        return out


#: ferramentas de hardening adicional — A04/A08/A10
HARDENING_TOOLS: list = [TLSConfigCheck(), SRICheck(), ErrorDisclosureProbe()]
