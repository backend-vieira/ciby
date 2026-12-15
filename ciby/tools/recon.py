"""Ferramentas de recon do primeiro cut — Python puro, sem binários externos.

Implementadas:
  - DNSLookup       (passive)  : resolve A/AAAA via socket
  - PortScan        (active)   : TCP connect scan, lista curta de portas
  - HTTPFingerprint (active)   : cabeçalhos HTTP/HTTPS e título

Cada uma herda de ``Tool`` e só implementa ``_run``; escopo, aprovação e
auditoria vêm de graça da base. Para plugar nmap/nuclei depois, veja
``ExternalTool`` em ``ciby.tools.external``.
"""

from __future__ import annotations

import socket
import ssl
from typing import Any
from urllib.parse import urlparse

from ciby.approval import Noise, Risk
from ciby.scope import _extract_host
from ciby.tools.base import Tool

# Portas comuns — mantemos curto por padrão (blast radius / educação do scan).
DEFAULT_PORTS = [21, 22, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 8080, 8443]


# Resolve DNS do alvo (A/AAAA) — não toca o alvo de verdade, só o DNS
class DNSLookup(Tool):
    name = "dns_lookup"
    risk = Risk.PASSIVE
    description = "Resolve registros A/AAAA de um host (passivo)."

    # Resolve A e AAAA do host via socket.getaddrinfo (sem tocar o alvo de verdade)
    def _run(self, target: str, **params: Any) -> dict[str, Any]:
        host = _extract_host(target)
        addrs: set[str] = set()
        try:
            for fam in (socket.AF_INET, socket.AF_INET6):
                try:
                    infos = socket.getaddrinfo(host, None, fam)
                    for info in infos:
                        addrs.add(info[4][0])
                except socket.gaierror:
                    continue
        except Exception as exc:  # noqa: BLE001
            return {"host": host, "addresses": [], "error": repr(exc)}
        return {"host": host, "addresses": sorted(addrs)}


# Tenta conectar (TCP connect scan) numa lista de portas e reporta quais
# responderam abertas — nada de pacote raw, só socket.connect_ex comum
class PortScan(Tool):
    name = "port_scan"
    risk = Risk.ACTIVE
    noise = Noise.MEDIUM  # conecta em cada porta; IDS de rede pode notar
    description = "TCP connect scan em uma lista curta de portas comuns."

    # Tenta connect() em cada porta da lista e reporta quais responderam abertas
    def _run(
        self,
        target: str,
        ports: list[int] | None = None,
        timeout: float = 1.0,
        **params: Any,
    ) -> dict[str, Any]:
        host = _extract_host(target)
        ports = ports or DEFAULT_PORTS
        # trava de segurança: nada de varredura gigante sem intenção explícita
        if len(ports) > 1024:
            raise ValueError(
                "Lista de portas > 1024. Defina explicitamente para evitar scan amplo."
            )
        open_ports: list[int] = []
        for port in ports:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                try:
                    if sock.connect_ex((host, int(port))) == 0:
                        open_ports.append(int(port))
                except (socket.gaierror, OSError):
                    continue
        return {"host": host, "open_ports": open_ports, "scanned": len(ports)}


# Faz um GET simples e extrai status, cabeçalhos (server, x-powered-by)
# e o <title> da página — uma "impressão digital" rápida do alvo
class HTTPFingerprint(Tool):
    name = "http_fingerprint"
    risk = Risk.ACTIVE
    description = "Coleta status, cabeçalhos e título de um endpoint HTTP/HTTPS."

    # Faz um GET simples e extrai status, cabeçalhos e <title> da resposta
    def _run(
        self, target: str, timeout: float = 5.0, **params: Any
    ) -> dict[str, Any]:
        import http.client

        parsed = urlparse(target if "://" in target else f"http://{target}")
        host = parsed.hostname or ""
        scheme = parsed.scheme or "http"
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"

        if scheme == "https":
            ctx = ssl.create_default_context()
            conn = http.client.HTTPSConnection(
                host, port, timeout=timeout, context=ctx
            )
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)

        try:
            conn.request("GET", path, headers={"User-Agent": "ciby-recon"})
            resp = conn.getresponse()
            body = resp.read(4096).decode("utf-8", errors="replace")
            headers = {k.lower(): v for k, v in resp.getheaders()}
        finally:
            conn.close()

        title = ""
        low = body.lower()
        if "<title>" in low:
            start = low.index("<title>") + len("<title>")
            end = low.find("</title>", start)
            if end != -1:
                title = body[start:end].strip()[:200]

        return {
            "url": f"{scheme}://{host}:{port}{path}",
            "status": resp.status,
            "server": headers.get("server", ""),
            "powered_by": headers.get("x-powered-by", ""),
            "title": title,
            "headers": headers,
        }


#: registro das ferramentas disponíveis, por nome
REGISTRY: dict[str, Tool] = {
    t.name: t
    for t in (DNSLookup(), PortScan(), HTTPFingerprint())
}
