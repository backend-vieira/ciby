"""Inteligência de vulnerabilidades — correlação de serviços com CVEs.

Pega um produto+versão (ex.: "nginx" "1.24") descoberto pelo nmap e consulta
uma base de CVEs. É DETECÇÃO por versão, não exploração: só identifica e
documenta vulnerabilidades conhecidas, virando findings automaticamente.

Provedores (plugáveis):
  - NVDProvider: NVD, a base oficial do NIST (services.nvd.nist.gov). Pública;
    uma API key (opcional, grátis) aumenta o limite de requisições.
  - UnconfiguredVulnProvider (padrão): não inventa dados; explica como ativar.

A severidade do finding vem do CVSS do CVE. A camada HTTP é injetável para
testar sem rede.
"""

from __future__ import annotations

import json
import os
import ssl
import urllib.parse
import urllib.request
from typing import Any, Protocol

from ciby.approval import Risk
from ciby.findings import Finding, Severity
from ciby.scope import _extract_host
from ciby.tools.base import AutoFindingsTool

_CA_BUNDLE = "/root/.ccr/ca-bundle.crt"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


# Converte uma nota CVSS (0-10) na Severity correspondente do ciby
def severity_from_cvss(score: float | None) -> Severity:
    if score is None:
        return Severity.INFO
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFO


# Monta o contexto TLS confiando na CA local do proxy, se existir
def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if os.path.exists(_CA_BUNDLE):
        try:
            ctx.load_verify_locations(_CA_BUNDLE)
        except Exception:  # noqa: BLE001
            pass
    return ctx


# GET simples que devolve o corpo já decodificado como JSON
def _http_get_json(url: str, headers: dict, timeout: float = 30.0) -> Any:
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


# Protocolo de um provedor de CVE — plugável, mesmo padrão do BreachProvider
class VulnProvider(Protocol):
    # assinatura que qualquer provedor real (plugável) precisa implementar
    def lookup(self, product: str, version: str) -> dict: ...


class UnconfiguredVulnProvider:
    """Padrão: não consulta nada. Explica como ativar um provedor real."""

    # Sem provedor real configurado, devolve instrução em vez de dado falso
    def lookup(self, product: str, version: str) -> dict:
        return {
            "configured": False,
            "cves": [],
            "message": (
                "Nenhum provedor de CVE configurado. Use NVDProvider "
                "(services.nvd.nist.gov, público) — opcionalmente com uma API "
                "key grátis do NVD para limite maior."
            ),
        }


class NVDProvider:
    """Consulta a NVD (NIST) por palavra-chave produto+versão."""

    # Guarda a API key opcional (limite maior de requisições) e o tamanho da página de resultados
    def __init__(self, api_key: str | None = None, http=None, results: int = 20):
        self.api_key = api_key
        self._http = http or _http_get_json
        self.results = min(max(int(results), 1), 2000)

    # Consulta a NVD por "produto versão" como palavra-chave e devolve os
    # CVEs encontrados, cada um já com a nota CVSS extraída
    def lookup(self, product: str, version: str) -> dict:
        if not product:
            return {"configured": True, "cves": [], "error": "produto vazio"}
        keyword = f"{product} {version}".strip()
        params = {"keywordSearch": keyword, "resultsPerPage": self.results}
        url = NVD_URL + "?" + urllib.parse.urlencode(params)
        headers = {"User-Agent": "ciby-vuln"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        try:
            data = self._http(url, headers)
        except Exception as exc:  # noqa: BLE001
            return {"configured": True, "cves": [], "error": repr(exc)}

        cves = []
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cve_id = cve.get("id", "")
            desc = ""
            for d in cve.get("descriptions", []):
                if d.get("lang") == "en":
                    desc = d.get("value", "")
                    break
            score, sev = _nvd_score(cve.get("metrics", {}))
            cves.append({
                "id": cve_id,
                "cvss": score,
                "severity": sev,
                "summary": desc,
            })
        return {"configured": True, "cves": cves, "count": len(cves)}


# Extrai (nota, severidade) do bloco de métricas da NVD, preferindo a
# versão mais nova do CVSS disponível (v3.1 > v3.0 > v2)
def _nvd_score(metrics: dict) -> tuple[float | None, str]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key)
        if arr:
            data = arr[0].get("cvssData", {})
            return data.get("baseScore"), data.get("baseSeverity", "")
    return None, ""


# Ferramenta registrada: correlaciona produto+versão com CVEs e vira findings
class CVELookup(AutoFindingsTool):
    name = "cve_lookup"
    risk = Risk.PASSIVE  # consulta base pública de CVE; não toca o alvo
    description = (
        "Correlaciona um serviço (produto+versão) com CVEs conhecidos e "
        "registra cada um como finding, com severidade pelo CVSS."
    )

    # Usa o provedor injetado, ou o padrão (que não inventa dados) se nenhum for dado
    def __init__(self, provider: VulnProvider | None = None):
        self.provider = provider or UnconfiguredVulnProvider()

    # Consulta o provedor de CVE para o produto+versão informados
    def _run(self, target: str, product: str = "", version: str = "",
             **params: Any) -> dict[str, Any]:
        result = self.provider.lookup(product, version)
        return {"product": product, "version": version, **result}

    # Converte cada CVE encontrado num Finding, com severidade pelo CVSS
    def to_findings(self, target: str, data: dict[str, Any]) -> list[Finding]:
        host = _extract_host(target)
        product = data.get("product", "")
        version = data.get("version", "")
        out = []
        for cve in data.get("cves", []):
            sev = severity_from_cvss(cve.get("cvss"))
            out.append(Finding(
                title=f"{cve['id']} — {product} {version}".strip(),
                severity=sev,
                target=host,
                description=cve.get("summary", ""),
                evidence=f"Serviço identificado: {product} {version}",
                recommendation=f"Avaliar e atualizar {product}; ver {cve['id']}.",
                cvss=cve.get("cvss"),
                cwe=cve["id"],
            ))
        return out


def correlate_nmap(nmap_data: dict, provider: VulnProvider) -> list[dict]:
    """Extrai (produto, versão) das portas do nmap e consulta CVEs de cada."""
    out = []
    for port in nmap_data.get("ports", []):
        product = port.get("product", "")
        version = port.get("version", "")
        if product:
            res = provider.lookup(product, version)
            out.append({"port": port.get("port"), "product": product,
                        "version": version, **res})
    return out


#: ferramentas de vulnerabilidade
VULN_TOOLS = [CVELookup()]
