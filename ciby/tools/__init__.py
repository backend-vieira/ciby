"""Ferramentas do ciby. Toda ferramenta herda de ``Tool`` e passa pelos guardrails."""

from ciby.tools.base import AutoFindingsTool, Tool, ToolResult
from ciby.tools.exploit import (
    CommandInjectionProbe, SqlmapScan, SSRFProbe, SSTIProbe, XSSProbe,
    EXPLOIT_TOOLS,
)
from ciby.tools.external import GobusterDir, NmapScan, NucleiScan, SCAN_TOOLS
from ciby.tools.hardening import (
    ErrorDisclosureProbe, SRICheck, TLSConfigCheck, HARDENING_TOOLS,
)
from ciby.tools.osint import DomainBreachCheck, SubdomainEnum, OSINT_TOOLS
from ciby.tools.postexploit import PostExploitProbe, POSTEXPLOIT_TOOLS
from ciby.tools.recon import DNSLookup, HTTPFingerprint, PortScan
from ciby.tools.supplychain import DependencyScan, OSVProvider, SUPPLYCHAIN_TOOLS
from ciby.tools.vulnscan import CVELookup, VULN_TOOLS
from ciby.tools.webchecks import (
    CookieFlagsCheck, CorsMisconfigCheck, GitExposureCheck,
    SecurityHeadersCheck, WEBCHECK_TOOLS,
)

# Registro central: recon + osint + scanners + vulns + exploit + postexploit
# + webchecks + supplychain + hardening. CLI/IA expõem tudo, mas
# Risk.INTRUSIVE (exploit/postexploit) garante que nenhuma chamada roda sem
# aprovação humana explícita.
RECON_TOOLS = [DNSLookup(), PortScan(), HTTPFingerprint()]
REGISTRY: dict[str, Tool] = {
    t.name: t
    for t in RECON_TOOLS + OSINT_TOOLS + SCAN_TOOLS + VULN_TOOLS
            + EXPLOIT_TOOLS + POSTEXPLOIT_TOOLS + WEBCHECK_TOOLS
            + SUPPLYCHAIN_TOOLS + HARDENING_TOOLS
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
    "PostExploitProbe",
    "POSTEXPLOIT_TOOLS",
    "SecurityHeadersCheck",
    "CookieFlagsCheck",
    "GitExposureCheck",
    "CorsMisconfigCheck",
    "WEBCHECK_TOOLS",
    "DependencyScan",
    "OSVProvider",
    "SUPPLYCHAIN_TOOLS",
    "SSTIProbe",
    "CommandInjectionProbe",
    "TLSConfigCheck",
    "SRICheck",
    "ErrorDisclosureProbe",
    "HARDENING_TOOLS",
]
