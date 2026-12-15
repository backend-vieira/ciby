"""Falhas na cadeia de suprimentos de software — OWASP A03:2025.

Lê um manifest de dependências (requirements.txt estilo "pip freeze", ou o
bloco "dependencies"/"devDependencies" de um package.json) e correlaciona
cada pacote+versão com vulnerabilidades conhecidas via OSV.dev (Open Source
Vulnerabilities, api.osv.dev — público, sem necessidade de chave).

Mesmo padrão de ``ciby/tools/vulnscan.py``: camada HTTP injetável, provedor
plugável, nunca inventa dados sem provedor configurado.
"""

from __future__ import annotations

import json
import os
import re
import ssl
import urllib.request
from typing import Any, Protocol

from ciby.approval import Risk
from ciby.findings import Finding, Severity
from ciby.scope import _extract_host
from ciby.tools.base import AutoFindingsTool

_CA_BUNDLE = "/root/.ccr/ca-bundle.crt"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"

#: pacotes por manifest — cap alto o bastante pra projeto real, baixo o
#: bastante pra nunca virar uma varredura descontrolada de milhares de pacotes
_MAX_PACKAGES = 200


# Monta o contexto TLS confiando na CA local do proxy, se existir
def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if os.path.exists(_CA_BUNDLE):
        try:
            ctx.load_verify_locations(_CA_BUNDLE)
        except Exception:  # noqa: BLE001
            pass
    return ctx


# POST com corpo JSON que devolve a resposta já decodificada como JSON
def _http_post_json(url: str, payload: dict, timeout: float = 30.0) -> Any:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "ciby-supplychain"},
    )
    with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context()) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


# -- parsers de manifest ---------------------------------------------------


def parse_requirements_txt(text: str) -> list[tuple[str, str]]:
    """Formato 'pip freeze': linhas 'nome==versão'. Ignora extras/comentários/
    linhas sem versão fixa (não dá pra consultar vulnerabilidade sem versão)."""
    out = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or "==" not in line:
            continue
        name, _, version = line.partition("==")
        name = re.split(r"[\[;]", name, 1)[0].strip()
        version = version.split(";", 1)[0].strip()
        if name and version:
            out.append((name, version))
    return out[:_MAX_PACKAGES]


def parse_package_json(text: str) -> list[tuple[str, str]]:
    """Lê 'dependencies' + 'devDependencies' de um package.json. Versões com
    range (^, ~, etc.) têm o prefixo removido — é uma aproximação: a versão
    exata instalada está no lockfile, não no manifest."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    out = []
    for key in ("dependencies", "devDependencies"):
        for name, version in (data.get(key) or {}).items():
            clean = re.sub(r"^[^\d]*", "", str(version)).strip()
            if name and clean:
                out.append((name, clean))
    return out[:_MAX_PACKAGES]


_PARSERS = {
    "requirements": ("PyPI", parse_requirements_txt),
    "package_json": ("npm", parse_package_json),
}


# Protocolo de um provedor de vulnerabilidades de dependência — plugável
class VulnDependencyProvider(Protocol):
    # assinatura que qualquer provedor real (plugável) precisa implementar
    def lookup_batch(self, packages: list[tuple[str, str]], ecosystem: str) -> list[dict]: ...


class UnconfiguredDependencyProvider:
    # Sem provedor real configurado, não inventa dado: devolve lista vazia
    def lookup_batch(self, packages: list[tuple[str, str]], ecosystem: str) -> list[dict]:
        return []


class OSVProvider:
    """Consulta api.osv.dev em lote (uma requisição para todos os pacotes)."""

    # Usa o http injetado (facilita testes) ou o POST real a api.osv.dev
    def __init__(self, http=None):
        self._http = http or _http_post_json

    # Manda todos os pacotes numa única requisição em lote ao OSV.dev e
    # devolve, para cada um, a lista de vulnerabilidades conhecidas (se houver)
    def lookup_batch(self, packages: list[tuple[str, str]], ecosystem: str) -> list[dict]:
        if not packages:
            return []
        queries = [
            {"package": {"name": name, "ecosystem": ecosystem}, "version": version}
            for name, version in packages
        ]
        try:
            data = self._http(OSV_BATCH_URL, {"queries": queries})
        except Exception as exc:  # noqa: BLE001
            return [{"package": n, "version": v, "error": repr(exc)} for n, v in packages]

        out = []
        for (name, version), result in zip(packages, data.get("results", [])):
            vulns = []
            for v in result.get("vulns", []) or []:
                vulns.append({
                    "id": v.get("id", ""),
                    "summary": v.get("summary", "") or v.get("details", "")[:300],
                    "severity": _osv_severity(v),
                })
            out.append({"package": name, "version": version, "vulns": vulns})
        return out


# Extrai a severidade de uma vulnerabilidade OSV (muitas vêm de GitHub
# Advisory e carregam esse campo); sem ela, assume MEDIUM por cautela
def _osv_severity(vuln: dict) -> str:
    sev = ((vuln.get("database_specific") or {}).get("severity") or "").upper()
    if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        return sev
    return "MEDIUM"  # OSV confirmou a vulnerabilidade mas sem severidade explícita


_SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW,
}


# Ferramenta registrada: lê o manifest e correlaciona cada pacote com OSV.dev
class DependencyScan(AutoFindingsTool):
    name = "dependency_scan"
    risk = Risk.PASSIVE  # só consulta uma base pública por nome+versão; não toca o alvo
    description = (
        "Lê um manifest de dependências (requirements.txt ou package.json) e "
        "correlaciona cada pacote+versão com vulnerabilidades conhecidas via "
        "OSV.dev — OWASP A03:2025 (Falhas na Cadeia de Suprimentos)."
    )

    # Usa o provedor injetado, ou o padrão (que não inventa dado) se nenhum for dado
    def __init__(self, provider: VulnDependencyProvider | None = None):
        self.provider = provider or UnconfiguredDependencyProvider()

    # Faz o parse do manifest (requirements.txt ou package.json) e consulta
    # o provedor em lote para todos os pacotes extraídos de uma vez
    def _run(
        self, target: str, manifest: str = "", format: str = "requirements",
        **params: Any,
    ) -> dict[str, Any]:
        if format not in _PARSERS:
            raise RuntimeError(
                f"format inválido: {format!r}. Use um de: {', '.join(_PARSERS)}."
            )
        ecosystem, parser = _PARSERS[format]
        packages = parser(manifest)
        results = self.provider.lookup_batch(packages, ecosystem)
        vuln_count = sum(1 for r in results if r.get("vulns"))
        return {
            "format": format, "ecosystem": ecosystem,
            "packages_checked": len(packages), "vulnerable_packages": vuln_count,
            "results": results,
        }

    # Converte cada vulnerabilidade de cada pacote num Finding
    def to_findings(self, target: str, data: dict[str, Any]) -> list[Finding]:
        host = _extract_host(target)
        out = []
        for item in data.get("results", []):
            pkg, version = item.get("package", ""), item.get("version", "")
            for vuln in item.get("vulns", []):
                sev = _SEVERITY_MAP.get(vuln.get("severity", "MEDIUM"), Severity.MEDIUM)
                out.append(Finding(
                    title=f"{vuln['id']} — {pkg} {version}",
                    severity=sev,
                    target=host,
                    description=vuln.get("summary", ""),
                    evidence=f"Dependência declarada: {pkg}=={version}.",
                    recommendation=f"Atualizar '{pkg}' para uma versão sem {vuln['id']}.",
                    cwe=vuln["id"],
                ))
        return out


#: ferramentas de cadeia de suprimentos — A03
SUPPLYCHAIN_TOOLS: list = [DependencyScan()]
