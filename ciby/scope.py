"""Controle de escopo — o coração de segurança do ciby.

Um alvo só é considerado *em escopo* se casar com um domínio ou faixa de IP
explicitamente autorizados E não casar com nenhuma exclusão. Exclusões sempre
vencem. A resolução é feita por nome (domínio/subdomínio) e por IP (CIDR);
não resolvemos DNS aqui para decidir escopo — isso é responsabilidade de quem
declara o escopo, para evitar que um DNS envenenado "expanda" o alvo.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from urllib.parse import urlparse


def _extract_host(target: str) -> str:
    """Extrai o host de uma URL, 'host:porta' ou host puro."""
    target = target.strip()
    if "://" in target:
        parsed = urlparse(target)
        return (parsed.hostname or "").lower()
    # e-mail: o host é o domínio depois do @
    if "@" in target:
        target = target.rsplit("@", 1)[-1]
    # host:porta (mas não IPv6 sem colchetes)
    if target.count(":") == 1 and "]" not in target:
        target = target.split(":", 1)[0]
    return target.lower()


def _as_ip(host: str):
    """Retorna um objeto ipaddress se ``host`` for um IP, senão None."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _domain_matches(host: str, domain: str) -> bool:
    """True se host == domain ou host for subdomínio de domain."""
    host = host.rstrip(".").lower()
    domain = domain.lstrip("*.").rstrip(".").lower()
    return host == domain or host.endswith("." + domain)


@dataclass
class Scope:
    """Escopo autorizado de uma engagement.

    Carregue via :meth:`from_dict` (a partir de YAML/JSON) ou construa direto.
    """

    domains: list[str] = field(default_factory=list)
    cidrs: list[str] = field(default_factory=list)
    exclude_domains: list[str] = field(default_factory=list)
    exclude_cidrs: list[str] = field(default_factory=list)

    # Constrói o Scope a partir de um dict (bloco "scope:" do engagement.yaml)
    @classmethod
    def from_dict(cls, data: dict) -> "Scope":
        data = data or {}
        return cls(
            domains=list(data.get("domains", []) or []),
            cidrs=list(data.get("cidrs", []) or []),
            exclude_domains=list(data.get("exclude_domains", []) or []),
            exclude_cidrs=list(data.get("exclude_cidrs", []) or []),
        )

    # -- consultas ---------------------------------------------------------

    # True se o IP cair em alguma das faixas CIDR dadas
    def _ip_in(self, ip, cidrs: list[str]) -> bool:
        for c in cidrs:
            try:
                net = ipaddress.ip_network(c, strict=False)
            except ValueError:
                continue
            if ip.version == net.version and ip in net:
                return True
        return False

    # True se o alvo casar com alguma exclusão (domínio ou IP) — exclusão
    # sempre vence sobre uma inclusão, mesmo que o alvo também esteja em domains/cidrs
    def is_excluded(self, target: str) -> bool:
        host = _extract_host(target)
        if not host:
            return True  # sem host identificável → tratamos como fora
        ip = _as_ip(host)
        if ip is not None:
            return self._ip_in(ip, self.exclude_cidrs)
        return any(_domain_matches(host, d) for d in self.exclude_domains)

    def is_in_scope(self, target: str) -> bool:
        """True se o alvo está autorizado. Exclusões vencem sempre."""
        host = _extract_host(target)
        if not host:
            return False
        if self.is_excluded(target):
            return False
        ip = _as_ip(host)
        if ip is not None:
            if ip.is_loopback or ip.is_unspecified:
                return False
            return self._ip_in(ip, self.cidrs)
        return any(_domain_matches(host, d) for d in self.domains)

    def check(self, target: str) -> None:
        """Levanta ``ScopeViolation`` se o alvo estiver fora do escopo."""
        from ciby.exceptions import ScopeViolation

        if not self.is_in_scope(target):
            raise ScopeViolation(
                f"Alvo fora do escopo autorizado: {target!r}. "
                f"Ação recusada. Verifique o arquivo de escopo e o ROE."
            )
