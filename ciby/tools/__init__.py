"""Ferramentas do ciby. Toda ferramenta herda de ``Tool`` e passa pelos guardrails."""

from ciby.tools.base import AutoFindingsTool, Tool, ToolResult
from ciby.tools.exploit import SqlmapScan, SSRFProbe, XSSProbe, EXPLOIT_TOOLS
from ciby.tools.external import GobusterDir, NmapScan, NucleiScan, SCAN_TOOLS
from ciby.tools.osint import DomainBreachCheck, SubdomainEnum, OSINT_TOOLS
from ciby.tools.recon import DNSLookup, HTTPFingerprint, PortScan
from ciby.tools.vulnscan import CVELookup, VULN_TOOLS

# Registro central: recon + osint + scanners + vulns + exploit. CLI/IA expõem.
# EXPLOIT_TOOLS entra no registro (a IA pode PROPOR usar), mas Risk.INTRUSIVE
# garante que nenhuma chamada roda sem aprovação humana explícita.
RECON_TOOLS = [DNSLookup(), PortScan(), HTTPFingerprint()]
REGISTRY: dict[str, Tool] = {
    t.name: t
    for t in RECON_TOOLS + OSINT_TOOLS + SCAN_TOOLS + VULN_TOOLS + EXPLOIT_TOOLS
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
    "CVELookup",
    "VULN_TOOLS",
    "AutoFindingsTool",
    "SqlmapScan",
    "XSSProbe",
    "SSRFProbe",
    "EXPLOIT_TOOLS",
]
