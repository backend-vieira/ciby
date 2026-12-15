"""OSINT restrito ao escopo da engagement.

IMPORTANTE — princípio de projeto: estas ferramentas operam sobre o DOMÍNIO do
alvo autorizado (o cliente que te contratou), nunca sobre uma pessoa física
arbitrária. O alvo passa pela mesma cerca de escopo da base ``Tool.execute``:
se o domínio não está no contrato, a ação é recusada. Não existe aqui busca por
CPF, nome ou telefone de indivíduos — isso é vigilância, não pentest, e está
fora do projeto por decisão de design.

Ferramentas:
  - SubdomainEnum    (passive) : subdomínios via Certificate Transparency (crt.sh)
  - DomainBreachCheck(passive) : contas do domínio do cliente em vazamentos
                                  conhecidos (provedor plugável; sem provedor
                                  configurado, retorna instrução — nunca dado falso)
"""

from __future__ import annotations

import json
import os
import ssl
import urllib.request
from typing import Any, Protocol

from ciby.approval import Risk
from ciby.scope import _domain_matches, _extract_host
from ciby.tools.base import Tool

_CA_BUNDLE = "/root/.ccr/ca-bundle.crt"


# Monta o contexto TLS confiando na CA local do proxy, se existir
def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    # Em ambientes com proxy TLS (ex.: container do Claude Code), confia na CA local.
    if os.path.exists(_CA_BUNDLE):
        try:
            ctx.load_verify_locations(_CA_BUNDLE)
        except Exception:  # noqa: BLE001
            pass
    return ctx


# GET simples que devolve o corpo já decodificado como JSON
def _http_get_json(url: str, timeout: float = 20.0) -> Any:
    req = urllib.request.Request(url, headers={"User-Agent": "ciby-osint"})
    # urllib respeita HTTP_PROXY/HTTPS_PROXY do ambiente automaticamente.
    with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
    return json.loads(raw)


# Enumera subdomínios de um domínio via Certificate Transparency (dado público)
class SubdomainEnum(Tool):
    name = "subdomain_enum"
    risk = Risk.PASSIVE  # consulta logs públicos de CT, não toca o alvo
    description = (
        "Enumera subdomínios de um domínio autorizado via Certificate "
        "Transparency (crt.sh). Dado público; não interage com o alvo."
    )

    # Consulta o crt.sh (logs públicos de Certificate Transparency) e filtra
    # só os nomes que de fato pertencem ao domínio autorizado
    def _run(self, target: str, **params: Any) -> dict[str, Any]:
        domain = _extract_host(target)
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        try:
            data = _http_get_json(url)
        except Exception as exc:  # noqa: BLE001
            return {"domain": domain, "subdomains": [], "error": repr(exc)}

        found: set[str] = set()
        for entry in data if isinstance(data, list) else []:
            name_value = entry.get("name_value", "")
            for name in name_value.splitlines():
                name = name.strip().lstrip("*.").lower()
                # Mantém apenas o que de fato pertence ao domínio autorizado.
                if name and _domain_matches(name, domain):
                    found.add(name)
        return {
            "domain": domain,
            "subdomains": sorted(found),
            "count": len(found),
        }


# -- checagem de vazamentos (plugável) ------------------------------------


# Protocolo de um provedor de checagem de vazamentos — plugável, pra não
# depender de nenhum serviço específico embutido no core
class BreachProvider(Protocol):
    # assinatura que qualquer provedor real (plugável) precisa implementar
    def check_domain(self, domain: str) -> dict[str, Any]: ...


class UnconfiguredBreachProvider:
    """Provedor padrão: não inventa dados. Explica como configurar um real."""

    # Sem provedor real configurado, devolve instrução em vez de dado falso
    def check_domain(self, domain: str) -> dict[str, Any]:
        return {
            "configured": False,
            "message": (
                "Nenhum provedor de vazamentos configurado. Configure um "
                "provedor que exija COMPROVAÇÃO DE POSSE do domínio (ex.: HIBP "
                "Domain Search), coerente com a autorização da engagement, e "
                "injete-o em DomainBreachCheck(provider=...)."
            ),
        }


# Verifica vazamentos de contas do DOMÍNIO (nunca de uma pessoa específica)
class DomainBreachCheck(Tool):
    name = "domain_breach_check"
    risk = Risk.PASSIVE
    description = (
        "Verifica se contas do DOMÍNIO autorizado aparecem em vazamentos "
        "conhecidos. Opera por domínio (não por pessoa). Requer provedor que "
        "comprove posse do domínio."
    )

    # Usa o provedor injetado, ou o padrão (que não inventa dados) se nenhum for dado
    def __init__(self, provider: BreachProvider | None = None):
        self.provider = provider or UnconfiguredBreachProvider()

    # Extrai o domínio do alvo (ou do e-mail, se vier um) e consulta o provedor
    def _run(self, target: str, **params: Any) -> dict[str, Any]:
        host = _extract_host(target)
        # Se vier um e-mail, o domínio dele precisa ser o alvo (já em escopo).
        domain = host.split("@")[-1] if "@" in host else host
        result = self.provider.check_domain(domain)
        return {"domain": domain, **result}


#: ferramentas de OSINT desta engagement
OSINT_TOOLS: list[Tool] = [SubdomainEnum(), DomainBreachCheck()]
