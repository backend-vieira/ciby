"""As mesmas 6 fases que a CLI expõe, aqui como funções que retornam dict em
vez de imprimir — para o studio rodar em background e publicar o resultado
como evento. Nenhuma lógica nova: é a mesma construção de ferramentas que
``ciby/cli.py`` já faz, só sem ``print``/``sys.exit``.
"""

from __future__ import annotations

import os
from typing import Any

from ciby.engagement import Engagement
from ciby.tools import OSINT_TOOLS, RECON_TOOLS
from ciby.tools.external import GobusterDir, NmapScan, NucleiScan, make_docker_runner


# Monta o runner via Docker se pedido, senão roda local (None = padrão da ferramenta)
def _docker_runner(docker: bool, docker_network: str | None):
    if not docker:
        return None
    return make_docker_runner(network=docker_network)


# Converte um ToolResult em dict simples, pronto pra virar JSON na API/evento
def _result(res) -> dict[str, Any]:
    return {"ok": res.ok, "data": res.data, "error": res.error}


# Roda uma lista de ferramentas no mesmo alvo e junta os resultados por nome
def run_tools(eng: Engagement, tools: list, target: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for tool in tools:
        out[tool.name] = _result(tool.execute(eng, target))
    return out


# Fase de reconhecimento (DNS, portas, fingerprint HTTP)
def recon(eng: Engagement, target: str) -> dict[str, Any]:
    return run_tools(eng, RECON_TOOLS, target)


# Fase de OSINT (subdomínios, vazamentos ligados ao domínio)
def osint(eng: Engagement, target: str) -> dict[str, Any]:
    return run_tools(eng, OSINT_TOOLS, target)


# Fase de varredura: nmap + nuclei, e gobuster se um wordlist foi passado
def scan(
    eng: Engagement, target: str, *, top_ports: int = 1000,
    severity: str = "low,medium,high,critical", wordlist: str = "",
    docker: bool = False, docker_network: str | None = None,
) -> dict[str, Any]:
    runner = _docker_runner(docker, docker_network)
    jobs: list[tuple] = [
        (NmapScan(runner=runner), {"top_ports": top_ports}),
        (NucleiScan(runner=runner), {"severity": severity}),
    ]
    if wordlist:
        jobs.append((GobusterDir(runner=runner), {"wordlist": wordlist}))
    out: dict[str, Any] = {}
    for tool, params in jobs:
        out[tool.name] = _result(tool.execute(eng, target, **params))
    return out


# Exploração de SQL injection via sqlmap
def exploit_sqli(
    eng: Engagement, target: str, *, data: str = "", dump_table: str = "",
    risk_level: int = 1, level: int = 1, docker: bool = False,
    docker_network: str | None = None,
) -> dict[str, Any]:
    from ciby.tools.exploit import SqlmapScan

    runner = _docker_runner(docker, docker_network)
    res = SqlmapScan(runner=runner).execute(
        eng, target, data=data, dump_table=dump_table,
        risk_level=risk_level, level=level,
    )
    return _result(res)


# Exploração de XSS refletido num parâmetro específico
def exploit_xss(eng: Engagement, target: str, *, param: str) -> dict[str, Any]:
    from ciby.tools.exploit import XSSProbe

    return _result(XSSProbe().execute(eng, target, param=param))


# Exploração de SSRF num parâmetro específico
def exploit_ssrf(eng: Engagement, target: str, *, param: str) -> dict[str, Any]:
    from ciby.tools.exploit import SSRFProbe

    return _result(SSRFProbe().execute(eng, target, param=param))


# Pós-exploração: checagens num host já comprometido (requer Risk.INTRUSIVE)
def postexploit(
    eng: Engagement, host: str, *, check: str, ssh_user: str = "",
    ssh_key: str = "", lateral_targets: str = "", docker: bool = False,
    docker_network: str | None = None,
) -> dict[str, Any]:
    from ciby.tools.postexploit import PostExploitProbe

    runner = _docker_runner(docker, docker_network)
    res = PostExploitProbe(runner=runner).execute(
        eng, host, check=check, ssh_user=ssh_user, ssh_key=ssh_key,
        lateral_targets=lateral_targets,
    )
    return _result(res)


# Busca CVEs conhecidas pra um produto/versão via NVD
def vuln_scan(
    eng: Engagement, target: str, *, product: str = "", version: str = "",
) -> dict[str, Any]:
    from ciby.tools.vulnscan import CVELookup, NVDProvider

    provider = NVDProvider(api_key=os.environ.get("CIBY_NVD_API_KEY"))
    res = CVELookup(provider=provider).execute(
        eng, target, product=product, version=version,
    )
    return _result(res)


# Gera o relatório final (Markdown/PDF) com os achados registrados
def report(eng: Engagement, output: str) -> dict[str, Any]:
    from ciby.report import write_report

    out = write_report(
        output,
        engagement_name=eng.name,
        authorization=eng.authorization,
        store=eng.findings,
    )
    return {"path": str(out)}
