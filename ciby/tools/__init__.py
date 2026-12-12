"""Ferramentas do ciby. Toda ferramenta herda de ``Tool`` e passa pelos guardrails."""

from ciby.tools.base import Tool, ToolResult
from ciby.tools.external import GobusterDir, NmapScan, NucleiScan, SCAN_TOOLS
from ciby.tools.osint import DomainBreachCheck, SubdomainEnum, OSINT_TOOLS
from ciby.tools.recon import DNSLookup, HTTPFingerprint, PortScan

# Registro central: recon + osint + scanners. CLI e orquestrador expõem isto.
RECON_TOOLS = [DNSLookup(), PortScan(), HTTPFingerprint()]
REGISTRY: dict[str, Tool] = {
    t.name: t for t in RECON_TOOLS + OSINT_TOOLS + SCAN_TOOLS
}

__all__ = [
    "Tool",
    "ToolResult",
    "REGISTRY",
    "RECON_TOOLS",
    "OSINT_TOOLS",
    "SCAN_TOOLS",
    "DNSLookup",
    "PortScan",
    "HTTPFingerprint",
    "SubdomainEnum",
    "DomainBreachCheck",
    "NmapScan",
    "NucleiScan",
    "GobusterDir",
]
