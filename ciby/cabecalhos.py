"""Verifica cabeçalhos de segurança HTTP e flags de cookies."""

from .achado import Achado
from .http_util import Resposta, requisitar

CABECALHOS_ESPERADOS = {
    "Strict-Transport-Security": ("media", "Sem HSTS, o navegador pode ser forçado a usar HTTP (downgrade)."),
    "Content-Security-Policy": ("media", "Sem CSP, ataques de XSS têm mais impacto."),
    "X-Frame-Options": ("baixa", "Sem proteção contra clickjacking (ou use CSP frame-ancestors)."),
    "X-Content-Type-Options": ("baixa", "Sem 'nosniff', o navegador pode adivinhar o tipo do conteúdo."),
    "Referrer-Policy": ("baixa", "URLs completas podem vazar para outros sites no cabeçalho Referer."),
    "Permissions-Policy": ("info", "Não restringe recursos como câmera, microfone e geolocalização."),
}

CABECALHOS_VAZAMENTO = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"]


def avaliar(resp: Resposta) -> list[Achado]:
    achados = []
    https = resp.url.lower().startswith("https://")

    for nome, (sev, motivo) in CABECALHOS_ESPERADOS.items():
        if nome == "Strict-Transport-Security" and not https:
            continue
        if nome == "X-Frame-Options" and "frame-ancestors" in (resp.cabecalho("Content-Security-Policy") or ""):
            continue
        if resp.cabecalho(nome) is None:
            achados.append(Achado("cabecalhos", sev, f"Cabeçalho ausente: {nome}", motivo))

    hsts = resp.cabecalho("Strict-Transport-Security")
    if hsts:
        try:
            max_age = int(hsts.lower().split("max-age=")[1].split(";")[0].strip())
            if max_age < 15552000:
                achados.append(Achado("cabecalhos", "baixa", "HSTS com max-age curto",
                                      f"max-age={max_age} (recomendado: pelo menos 6 meses = 15552000)."))
        except (IndexError, ValueError):
            achados.append(Achado("cabecalhos", "baixa", "HSTS mal formado", hsts))

    csp = resp.cabecalho("Content-Security-Policy") or ""
    if "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
        achados.append(Achado("cabecalhos", "baixa", "CSP permite 'unsafe-inline' ou 'unsafe-eval'",
                              "Isso enfraquece bastante a proteção contra XSS."))

    for nome in CABECALHOS_VAZAMENTO:
        valor = resp.cabecalho(nome)
        if valor and any(c.isdigit() for c in valor):
            achados.append(Achado("cabecalhos", "baixa", f"{nome} revela versão do software",
                                  f"{nome}: {valor}"))
        elif valor:
            achados.append(Achado("cabecalhos", "info", f"{nome} revela tecnologia usada", f"{nome}: {valor}"))

    acao = resp.cabecalho("Access-Control-Allow-Origin")
    if acao == "*" and (resp.cabecalho("Access-Control-Allow-Credentials") or "").lower() == "true":
        achados.append(Achado("cabecalhos", "alta", "CORS inseguro",
                              "Allow-Origin '*' combinado com Allow-Credentials 'true'."))
    elif acao == "*":
        achados.append(Achado("cabecalhos", "info", "CORS aberto para qualquer origem",
                              "Access-Control-Allow-Origin: * (ok para conteúdo público)."))

    for cookie in resp.todos("Set-Cookie"):
        nome = cookie.split("=", 1)[0].strip()
        partes = [p.strip().lower() for p in cookie.split(";")[1:]]
        faltando = []
        if https and "secure" not in partes:
            faltando.append("Secure")
        if "httponly" not in partes:
            faltando.append("HttpOnly")
        if not any(p.startswith("samesite") for p in partes):
            faltando.append("SameSite")
        if faltando:
            achados.append(Achado("cabecalhos", "baixa", f"Cookie '{nome}' sem {', '.join(faltando)}",
                                  "Cookies de sessão devem ter Secure, HttpOnly e SameSite."))
    return achados


def executar(url: str, timeout: float = 10.0) -> list[Achado]:
    achados = []
    resp = requisitar(url, timeout=timeout)
    achados.append(Achado("cabecalhos", "info", f"HTTP {resp.status} em {resp.url}"))
    achados.extend(avaliar(resp))

    if url.lower().startswith("https://"):
        http_url = "http://" + url.split("://", 1)[1]
        try:
            r = requisitar(http_url, timeout=timeout, seguir_redirecionamento=False)
            local = r.cabecalho("Location") or ""
            if not (300 <= r.status < 400 and local.lower().startswith("https://")):
                achados.append(Achado("cabecalhos", "media", "HTTP não redireciona para HTTPS",
                                      f"{http_url} respondeu {r.status}."))
        except OSError:
            pass  # porta 80 fechada: tudo certo
    return achados
