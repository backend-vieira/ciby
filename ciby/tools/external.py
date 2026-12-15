"""Scanners externos de pentest — a camada de "músculo" do ciby.

Embrulha binários consagrados (nmap, nuclei, gobuster) com segurança embutida:

  - Execução SEM shell (``subprocess`` com lista de args) — não há injeção de
    comando. O alvo já vem validado em escopo pela base ``Tool.execute``.
  - Parâmetros restritos a um allowlist por ferramenta — nada de flags arbitrárias.
  - Tags/scripts destrutivos BLOQUEADOS por padrão (nmap sem NSE perigoso,
    nuclei excluindo dos/fuzz/intrusive). Nada de DoS.
  - Timeout por ferramenta; binário ausente → erro claro (degrada com elegância).
  - Resultado dos scanners vira FINDING automaticamente (nuclei) quando a
    engagement tem um banco de findings.

O ``runner`` de comando é injetável para testar sem os binários nem rede.
"""

from __future__ import annotations

import shutil
import subprocess
import xml.etree.ElementTree as ET
from typing import Any, Callable

from ciby.approval import Noise, Risk
from ciby.findings import Finding, Severity
from ciby.scope import _extract_host
from ciby.tools.base import AutoFindingsTool, Tool

# runner(args, timeout) -> (returncode, stdout, stderr)
CommandRunner = Callable[[list[str], float], tuple[int, str, str]]

MAX_TIMEOUT = 1800.0  # teto absoluto: 30 min por comando


# Roda o comando de verdade via subprocess, SEM shell (lista de args,
# nunca uma string interpretada) — elimina injeção de comando por design
def _exec_subprocess(args: list[str], timeout: float) -> tuple[int, str, str]:
    proc = subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=min(timeout, MAX_TIMEOUT),
        shell=False,  # NUNCA shell=True
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


# Runner padrão (executa no host); outro CommandRunner pode substituí-lo
# (ex.: make_docker_runner), sempre com a mesma assinatura
def _subprocess_runner(args: list[str], timeout: float) -> tuple[int, str, str]:
    return _exec_subprocess(args, timeout)


#: imagens padrão de cada binário — SUGESTÕES: confirme a tag/imagem certa
#: para o seu ambiente antes de usar em produção.
DEFAULT_DOCKER_IMAGES: dict[str, str] = {
    "nmap": "instrumentisto/nmap:latest",
    "nuclei": "projectdiscovery/nuclei:latest",
    "gobuster": "ghcr.io/oj/gobuster:latest",
    "sqlmap": "ghcr.io/sqlmapproject/sqlmap:latest",
}

#: hardening padrão do container — sem privilégio, sem persistência, limitado
DEFAULT_DOCKER_HARDENING = [
    "--rm",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges:true",
    "--pids-limit=256",
    "--memory=512m",
    "--read-only",
    "--tmpfs", "/tmp:rw,size=64m",
]


def make_docker_runner(
    image_map: dict[str, str] | None = None,
    *,
    network: str | None = None,
    extra_run_args: list[str] | None = None,
    docker_bin: str = "docker",
    exec_fn: CommandRunner = _exec_subprocess,
) -> CommandRunner:
    """Cria um ``CommandRunner`` que roda o binário DENTRO de um container.

    Isola o scanner do host: sem privilégio, sem escrita persistente, memória
    e PIDs limitados. ``network`` por padrão usa a rede padrão do Docker (o
    scanner precisa alcançar o alvo da engagement); passe "host"/um nome de
    rede específico se precisar de uma rota particular (ex.: VPN do cliente).

    ``exec_fn`` é injetável — testável sem Docker instalado nem rede real.
    """
    images = {**DEFAULT_DOCKER_IMAGES, **(image_map or {})}

    # O CommandRunner de fato devolvido: embrulha os args originais numa
    # chamada "docker run <hardening> <imagem> <args>" e delega a exec_fn
    def run(args: list[str], timeout: float) -> tuple[int, str, str]:
        if not args:
            raise RuntimeError("Nenhum comando para executar no container.")
        binary = args[0]
        image = images.get(binary)
        if not image:
            raise RuntimeError(
                f"Nenhuma imagem Docker configurada para '{binary}'. "
                f"Passe image_map={{'{binary}': 'sua-imagem:tag'}}."
            )
        docker_args = [docker_bin, "run"] + DEFAULT_DOCKER_HARDENING
        if network:
            docker_args += ["--network", network]
        docker_args += (extra_run_args or []) + [image] + args
        return exec_fn(docker_args, timeout)

    return run


class ExternalTool(AutoFindingsTool):
    """Base para ferramentas que chamam um binário externo.

    Herda o auto-registro de findings de ``AutoFindingsTool``.
    """

    binary: str = ""
    timeout: float = 300.0

    # Usa o runner injetado (ex.: um container Docker), ou o padrão (host) se nenhum for dado
    def __init__(self, runner: CommandRunner | None = None):
        self._runner = runner or _subprocess_runner

    # subclasses implementam estes dois:
    def build_args(self, target: str, **params: Any) -> list[str]:
        raise NotImplementedError

    # subclasses implementam: transforma a saída bruta do binário em dict estruturado
    def parse(self, returncode: int, stdout: str, stderr: str) -> dict[str, Any]:
        raise NotImplementedError

    # Checa se o binário existe (só quando roda no host), monta os args,
    # executa com timeout e devolve o resultado já parseado pela subclasse
    def _run(self, target: str, **params: Any) -> dict[str, Any]:
        if self._runner is _subprocess_runner and shutil.which(self.binary) is None:
            raise RuntimeError(
                f"'{self.binary}' não está instalado. Instale-o para usar "
                f"{self.name} (ex.: apt-get install {self.binary})."
            )
        args = self.build_args(target, **params)
        try:
            rc, out, err = self._runner(args, self.timeout)
        except subprocess.TimeoutExpired:
            return {"error": f"timeout após {self.timeout}s", "args": args}
        return self.parse(rc, out, err)


# -- nmap ------------------------------------------------------------------


# Varredura de portas/serviços via nmap -sV (sem scripts NSE perigosos)
class NmapScan(ExternalTool):
    name = "nmap_scan"
    binary = "nmap"
    risk = Risk.ACTIVE
    noise = Noise.HIGH  # muitas sondas em várias portas/serviços
    description = "Varredura de portas e serviços (nmap -sV). Sem scripts perigosos."
    timeout = 600.0

    # Monta "nmap -Pn -sV -T4 -oX - [-p portas | --top-ports N] host" —
    # saída em XML para parsing estruturado, sem --script (nada de NSE arriscado)
    def build_args(self, target: str, top_ports: int = 1000,
                   ports: list[int] | None = None, **params: Any) -> list[str]:
        host = _extract_host(target)
        args = ["nmap", "-Pn", "-sV", "-T4", "-oX", "-"]
        if ports:
            safe = [str(int(p)) for p in ports if 0 < int(p) < 65536]
            args += ["-p", ",".join(safe)]
        else:
            args += ["--top-ports", str(min(max(int(top_ports), 1), 5000))]
        # SEM --script por padrão: nada de NSE intrusivo/DoS/brute/exploit.
        args.append(host)
        return args

    # Faz o parse do XML do nmap e extrai só as portas marcadas como "open"
    def parse(self, returncode: int, stdout: str, stderr: str) -> dict[str, Any]:
        if not stdout.strip():
            return {"ports": [], "error": stderr.strip()[:300] or "sem saída"}
        try:
            root = ET.fromstring(stdout)
        except ET.ParseError as exc:
            return {"ports": [], "error": f"XML inválido: {exc}"}
        ports = []
        for port in root.iter("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            ports.append({
                "port": int(port.get("portid")),
                "proto": port.get("protocol"),
                "service": svc.get("name") if svc is not None else "",
                "product": svc.get("product", "") if svc is not None else "",
                "version": svc.get("version", "") if svc is not None else "",
            })
        return {"ports": ports, "count": len(ports)}


# -- nuclei ----------------------------------------------------------------


# Detecção de vulnerabilidades via templates do nuclei, sempre excluindo
# os marcados como dos/fuzz/intrusive
class NucleiScan(ExternalTool):
    name = "nuclei_scan"
    binary = "nuclei"
    risk = Risk.ACTIVE
    noise = Noise.HIGH  # centenas de requisições com assinaturas conhecidas de WAF/IDS
    description = "Detecção de vulnerabilidades (nuclei). Exclui templates destrutivos."
    timeout = 900.0

    #: tags perigosas sempre excluídas (sem DoS/fuzzing/intrusivo)
    EXCLUDE_TAGS = "dos,fuzz,intrusive"

    # Monta "nuclei -u alvo -jsonl -silent -severity ... -exclude-tags ...
    # -rate-limit N" — saída JSONL (uma linha por match) e sempre com as
    # tags perigosas excluídas
    def build_args(self, target: str, severity: str = "low,medium,high,critical",
                   rate_limit: int = 100, **params: Any) -> list[str]:
        allowed = {"info", "low", "medium", "high", "critical"}
        sev = ",".join(s for s in severity.split(",") if s.strip() in allowed)
        return [
            "nuclei", "-u", target, "-jsonl", "-silent",
            "-severity", sev or "medium,high,critical",
            "-exclude-tags", self.EXCLUDE_TAGS,
            "-rate-limit", str(min(max(int(rate_limit), 1), 500)),
        ]

    # Faz o parse de cada linha JSONL da saída do nuclei
    def parse(self, returncode: int, stdout: str, stderr: str) -> dict[str, Any]:
        import json

        matches = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                matches.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return {"matches": matches, "count": len(matches)}

    # Converte cada match do nuclei num Finding, mapeando a severidade do
    # template (info/low/medium/high/critical) direto para Severity
    def to_findings(self, target: str, data: dict[str, Any]) -> list[Finding]:
        out = []
        for m in data.get("matches", []):
            info = m.get("info", {})
            sev_raw = (info.get("severity") or "info").lower()
            try:
                sev = Severity(sev_raw)
            except ValueError:
                sev = Severity.INFO
            out.append(Finding(
                title=info.get("name") or m.get("template-id", "nuclei finding"),
                severity=sev,
                target=m.get("matched-at") or m.get("host") or target,
                description=info.get("description", ""),
                evidence=m.get("matched-at", ""),
                recommendation=info.get("remediation", ""),
                cwe=",".join(info.get("classification", {}).get("cwe-id", []) or []),
            ))
        return out


# -- descoberta de conteúdo (gobuster) ------------------------------------


# Descoberta de diretórios/arquivos por força bruta de wordlist (gobuster dir)
class GobusterDir(ExternalTool):
    name = "gobuster_dir"
    binary = "gobuster"
    risk = Risk.ACTIVE
    noise = Noise.HIGH  # centenas/milhares de requisições, muitos 404 — bate rate-limit de WAF fácil
    description = "Descoberta de diretórios/arquivos (gobuster dir). Requer wordlist."
    timeout = 600.0

    # Exige uma wordlist existente no disco; monta "gobuster dir -u alvo -w wordlist"
    def build_args(self, target: str, wordlist: str = "", **params: Any) -> list[str]:
        if not wordlist:
            raise RuntimeError("gobuster_dir exige o parâmetro 'wordlist'.")
        import os
        if not os.path.exists(wordlist):
            raise RuntimeError(f"wordlist não encontrada: {wordlist}")
        return ["gobuster", "dir", "-u", target, "-w", wordlist, "-q", "-z"]

    # Extrai da saída do gobuster só as linhas que são caminhos encontrados
    def parse(self, returncode: int, stdout: str, stderr: str) -> dict[str, Any]:
        paths = []
        for line in stdout.splitlines():
            line = line.strip()
            if line.startswith("/"):
                paths.append(line)
        return {"paths": paths, "count": len(paths)}


#: ferramentas de scanning (músculo ofensivo)
SCAN_TOOLS: list[Tool] = [NmapScan(), NucleiScan(), GobusterDir()]
