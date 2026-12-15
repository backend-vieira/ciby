"""Checagens de configuração web e controle de acesso — OWASP Top 10:2025
A01 (Controle de Acesso Quebrado) e A02 (Configuração Insegura).

Tudo aqui é DETECÇÃO passiva ou ativa-não-destrutiva (nenhuma exploração de
verdade, ao contrário de ``ciby/tools/exploit.py``): checar cabeçalhos,
flags de cookie, exposição de `.git`/backup, e reflexão de `Origin` em CORS.
Python puro, sem binário externo — mesmo padrão de ``ciby/tools/recon.py``.
"""

from __future__ import annotations

import http.client
import os
import secrets
import ssl
from typing import Any
from urllib.parse import urlparse

from ciby.approval import Noise, Risk
from ciby.findings import Finding, Severity
from ciby.scope import _extract_host
from ciby.tools.base import AutoFindingsTool

_CA_BUNDLE = "/root/.ccr/ca-bundle.crt"


# Monta o contexto TLS confiando na CA local do proxy, se existir
def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if os.path.exists(_CA_BUNDLE):
        try:
            ctx.load_verify_locations(_CA_BUNDLE)
        except Exception:  # noqa: BLE001
            pass
    return ctx


# Decompõe a URL/host do alvo em (esquema, host, porta, caminho) —
# assume HTTPS e porta padrão quando o alvo vem sem esquema explícito
def _split_url(target: str) -> tuple[str, str, int, str]:
    parsed = urlparse(target if "://" in target else f"https://{target}")
    scheme = parsed.scheme or "https"
    host = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    return scheme, host, port, path


def http_request(
    target: str, *, path: str | None = None, extra_headers: dict | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """GET puro-Python que devolve status, headers (lowercase) e corpo —
    compartilhado pelas checagens deste módulo."""
    scheme, host, port, default_path = _split_url(target)
    use_path = path if path is not None else default_path
    headers = {"User-Agent": "ciby-webcheck"}
    if extra_headers:
        headers.update(extra_headers)

    if scheme == "https":
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=_ssl_context())
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", use_path, headers=headers)
        resp = conn.getresponse()
        body = resp.read(200_000).decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        cookie_headers = [v for k, v in resp.getheaders() if k.lower() == "set-cookie"]
        return {
            "url": f"{scheme}://{host}:{port}{use_path}",
            "status": resp.status, "headers": resp_headers,
            "set_cookie": cookie_headers, "body": body,
        }
    finally:
        conn.close()


# -- A02: cabeçalhos de segurança ---------------------------------------

#: header -> (CWE, severidade se ausente, recomendação)
_SECURITY_HEADERS = {
    "strict-transport-security": (
        "CWE-319", Severity.MEDIUM,
        "Adicionar 'Strict-Transport-Security' para forçar HTTPS em visitas futuras.",
    ),
    "content-security-policy": (
        "CWE-1021", Severity.MEDIUM,
        "Adicionar uma Content-Security-Policy restritiva para mitigar XSS/clickjacking.",
    ),
    "x-content-type-options": (
        "CWE-16", Severity.LOW,
        "Adicionar 'X-Content-Type-Options: nosniff' para evitar MIME sniffing.",
    ),
    "x-frame-options": (
        "CWE-1021", Severity.MEDIUM,
        "Adicionar 'X-Frame-Options: DENY' (ou CSP frame-ancestors) contra clickjacking.",
    ),
    "referrer-policy": (
        "CWE-200", Severity.LOW,
        "Adicionar 'Referrer-Policy' para não vazar URLs internas a terceiros.",
    ),
}


# Confere quais cabeçalhos de segurança HTTP comuns estão ausentes na resposta
class SecurityHeadersCheck(AutoFindingsTool):
    name = "security_headers_check"
    risk = Risk.PASSIVE  # só lê a resposta HTTP normal, sem payload nem path extra
    noise = Noise.LOW
    description = (
        "Confere a presença de cabeçalhos de segurança HTTP comuns "
        "(HSTS, CSP, X-Frame-Options, ...) — OWASP A02:2025."
    )

    # Faz um GET normal e lista quais cabeçalhos da lista _SECURITY_HEADERS
    # não vieram na resposta
    def _run(self, target: str, **params: Any) -> dict[str, Any]:
        res = http_request(target)
        missing = [h for h in _SECURITY_HEADERS if h not in res["headers"]]
        return {"url": res["url"], "status": res["status"], "missing": missing}

    # Um Finding por cabeçalho ausente, com a severidade/CWE/recomendação já
    # pré-definida em _SECURITY_HEADERS
    def to_findings(self, target: str, data: dict[str, Any]) -> list[Finding]:
        host = _extract_host(target)
        out = []
        for header in data.get("missing", []):
            cwe, sev, rec = _SECURITY_HEADERS[header]
            out.append(Finding(
                title=f"Cabeçalho de segurança ausente: {header}",
                severity=sev,
                target=host,
                description=f"A resposta de {data['url']} não envia o cabeçalho '{header}'.",
                evidence=f"GET {data['url']} → sem '{header}' nos headers de resposta.",
                recommendation=rec,
                cwe=cwe,
            ))
        return out


# -- A02: flags de cookie -------------------------------------------------


# Extrai se um cabeçalho Set-Cookie tem as flags Secure/HttpOnly/SameSite
def _parse_cookie_flags(set_cookie: str) -> dict[str, bool]:
    low = set_cookie.lower()
    return {
        "secure": "secure" in [p.strip() for p in low.split(";")],
        "httponly": "httponly" in [p.strip() for p in low.split(";")],
        "samesite": "samesite=" in low,
    }


# Confere, cookie por cookie, se faltam as flags Secure/HttpOnly/SameSite
class CookieFlagsCheck(AutoFindingsTool):
    name = "cookie_flags_check"
    risk = Risk.PASSIVE
    noise = Noise.LOW
    description = (
        "Confere as flags Secure/HttpOnly/SameSite de cada cookie que o "
        "alvo envia — OWASP A02:2025."
    )

    # Faz um GET normal e extrai as flags de cada cookie que o servidor mandar
    def _run(self, target: str, **params: Any) -> dict[str, Any]:
        res = http_request(target)
        cookies = []
        for raw in res["set_cookie"]:
            name = raw.split("=", 1)[0].strip()
            flags = _parse_cookie_flags(raw)
            cookies.append({"name": name, "raw": raw, **flags})
        return {"url": res["url"], "cookies": cookies}

    # Um Finding por cookie com flag(s) faltando — severidade MEDIUM se
    # faltar Secure ou HttpOnly, LOW se só faltar SameSite
    def to_findings(self, target: str, data: dict[str, Any]) -> list[Finding]:
        host = _extract_host(target)
        out = []
        for c in data.get("cookies", []):
            missing = [f for f in ("secure", "httponly", "samesite") if not c[f]]
            if not missing:
                continue
            out.append(Finding(
                title=f"Cookie '{c['name']}' sem flag(s): {', '.join(missing)}",
                severity=Severity.MEDIUM if "secure" in missing or "httponly" in missing else Severity.LOW,
                target=host,
                description=(
                    f"O cookie '{c['name']}' foi enviado sem: {', '.join(missing)}."
                ),
                evidence=c["raw"],
                recommendation=(
                    "Marcar cookies de sessão com Secure, HttpOnly e "
                    "SameSite=Lax/Strict conforme o uso."
                ),
                cwe="CWE-614" if "secure" in missing else "CWE-1004",
            ))
        return out


# -- A01: exposição de .git / arquivos sensíveis -------------------------

#: caminho -> (como confirmar, CWE, recomendação) — lista curta e fixa de propósito
_EXPOSURE_PATHS = {
    "/.git/HEAD": (
        lambda body: body.strip().startswith("ref:") or body.strip().startswith("ref: "),
        "CWE-540",
        "Remover o diretório .git das raízes web publicadas; nunca fazer deploy do repositório inteiro.",
    ),
    "/.env": (
        lambda body: "=" in body and len(body.strip()) > 0 and "<html" not in body.lower(),
        "CWE-538",
        "Nunca publicar arquivos .env nas raízes web; mover segredos para variáveis de ambiente do servidor/secret manager.",
    ),
    "/backup.zip": (
        lambda body: len(body) > 0,
        "CWE-530",
        "Remover backups das raízes web públicas; armazenar backups fora do diretório servido.",
    ),
}


# Testa uma lista curta e fixa de caminhos sensíveis (.git/HEAD, .env,
# backup.zip) para ver se algum está publicado e acessível de verdade
class GitExposureCheck(AutoFindingsTool):
    name = "git_exposure_check"
    risk = Risk.ACTIVE  # testa caminhos além do normal da aplicação
    noise = Noise.MEDIUM  # algumas requisições incomuns podem chamar atenção de um WAF
    description = (
        "Testa uma lista curta e fixa de caminhos sensíveis comuns "
        "(.git/HEAD, .env, backups) — OWASP A01:2025."
    )

    # GET em cada caminho da lista; só marca como exposto se o status for
    # 200 E o conteúdo confirmar que é mesmo o arquivo esperado (evita
    # falso positivo de página de erro 200 genérica)
    def _run(self, target: str, **params: Any) -> dict[str, Any]:
        found = []
        for path, (confirm, cwe, rec) in _EXPOSURE_PATHS.items():
            try:
                res = http_request(target, path=path, timeout=8.0)
            except Exception as exc:  # noqa: BLE001
                found.append({"path": path, "error": repr(exc)})
                continue
            exposed = res["status"] == 200 and confirm(res["body"])
            found.append({"path": path, "status": res["status"], "exposed": exposed})
        return {"checked": found}

    # Um Finding de severidade HIGH por caminho confirmado como exposto
    def to_findings(self, target: str, data: dict[str, Any]) -> list[Finding]:
        host = _extract_host(target)
        out = []
        for item in data.get("checked", []):
            if not item.get("exposed"):
                continue
            path = item["path"]
            _confirm, cwe, rec = _EXPOSURE_PATHS[path]
            out.append(Finding(
                title=f"Arquivo sensível exposto: {path}",
                severity=Severity.HIGH,
                target=host,
                description=f"'{path}' respondeu 200 com conteúdo que confirma exposição real.",
                evidence=f"GET {host}{path} → HTTP {item['status']}.",
                recommendation=rec,
                cwe=cwe,
            ))
        return out


# -- A01: CORS mal configurado --------------------------------------------


# Manda um Origin aleatório (nunca visto pelo servidor) e vê se ele é
# refletido de volta em Access-Control-Allow-Origin — sinal de CORS
# permissivo demais, pior ainda se vier junto com Allow-Credentials: true
class CorsMisconfigCheck(AutoFindingsTool):
    name = "cors_misconfig_check"
    risk = Risk.ACTIVE  # envia um Origin arbitrário, não só lê a resposta normal
    noise = Noise.LOW
    description = (
        "Envia um Origin arbitrário e confere se o alvo reflete esse Origin "
        "em Access-Control-Allow-Origin (com ou sem credentials) — OWASP A01:2025."
    )

    # Gera um Origin de teste único (token aleatório) e verifica se o
    # servidor o reflete de volta, com ou sem credentials
    def _run(self, target: str, **params: Any) -> dict[str, Any]:
        probe_origin = f"https://ciby-cors-probe-{secrets.token_hex(4)}.example"
        res = http_request(target, extra_headers={"Origin": probe_origin})
        acao = res["headers"].get("access-control-allow-origin", "")
        acac = res["headers"].get("access-control-allow-credentials", "").lower() == "true"
        reflected = acao == probe_origin or acao == "*"
        return {
            "url": res["url"], "probe_origin": probe_origin,
            "allow_origin": acao, "allow_credentials": acac,
            "reflects_arbitrary_origin": reflected and acao != "*",
            "wildcard_with_credentials": acao == "*" and acac,
        }

    # Até dois findings: Origin refletido arbitrariamente, e/ou o caso mais
    # grave de wildcard '*' combinado com credentials na mesma resposta
    def to_findings(self, target: str, data: dict[str, Any]) -> list[Finding]:
        host = _extract_host(target)
        out = []
        if data.get("reflects_arbitrary_origin"):
            out.append(Finding(
                title="CORS reflete Origin arbitrário",
                severity=Severity.HIGH if data.get("allow_credentials") else Severity.MEDIUM,
                target=host,
                description=(
                    "O servidor reflete qualquer valor de Origin em "
                    "Access-Control-Allow-Origin"
                    + (" COM Access-Control-Allow-Credentials: true." if data.get("allow_credentials") else ".")
                ),
                evidence=f"Origin de teste '{data['probe_origin']}' refletido em Access-Control-Allow-Origin.",
                recommendation=(
                    "Usar uma allowlist explícita de origens confiáveis em vez de "
                    "refletir o header Origin recebido."
                ),
                cwe="CWE-942",
            ))
        if data.get("wildcard_with_credentials"):
            out.append(Finding(
                title="CORS: wildcard '*' combinado com credentials",
                severity=Severity.CRITICAL,
                target=host,
                description=(
                    "Access-Control-Allow-Origin: * combinado com "
                    "Access-Control-Allow-Credentials: true — navegadores não "
                    "deveriam permitir isso, mas indica configuração perigosa/"
                    "inconsistente que vale corrigir."
                ),
                evidence="allow_origin='*' e allow_credentials=true na mesma resposta.",
                recommendation="Nunca combinar '*' com credentials; usar allowlist explícita.",
                cwe="CWE-942",
            ))
        return out


#: checagens de controle de acesso e configuração — A01/A02
WEBCHECK_TOOLS: list = [
    SecurityHeadersCheck(), CookieFlagsCheck(), GitExposureCheck(), CorsMisconfigCheck(),
]
