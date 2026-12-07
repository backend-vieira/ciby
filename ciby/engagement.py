"""Engagement: amarra escopo + autorização + aprovação + auditoria.

Nada roda sem uma engagement válida. A engagement só é considerada autorizada
se o campo ``authorized`` for True E houver referência de autorização (ROE /
contrato). Isso é intencionalmente chato de burlar: é o que separa um pentest
de um crime.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ciby.approval import ApprovalPolicy, Risk
from ciby.audit import AuditLog
from ciby.exceptions import AuthorizationError
from ciby.scope import Scope


@dataclass
class Authorization:
    authorized: bool = False
    client: str = ""
    reference: str = ""        # nº do contrato / ROE / ticket
    start: str = ""            # ISO date
    end: str = ""              # ISO date (janela de teste)
    contact: str = ""          # ponto de contato autorizado

    def validate(self) -> None:
        if not self.authorized:
            raise AuthorizationError(
                "Engagement NÃO autorizada (authorized=false). "
                "Defina a autorização por escrito antes de qualquer ação."
            )
        if not self.reference:
            raise AuthorizationError(
                "Falta referência de autorização (contrato/ROE). Ação recusada."
            )


@dataclass
class Engagement:
    name: str
    scope: Scope
    authorization: Authorization
    audit: AuditLog
    approvals: ApprovalPolicy = field(default_factory=ApprovalPolicy)

    def __post_init__(self) -> None:
        # Falha cedo: sem autorização, a engagement nem existe.
        self.authorization.validate()
        self.audit.record(
            action="engagement.start",
            status="ok",
            detail={
                "client": self.authorization.client,
                "reference": self.authorization.reference,
                "scope_domains": self.scope.domains,
                "scope_cidrs": self.scope.cidrs,
                "dry_run": self.approvals.dry_run,
            },
        )

    @classmethod
    def from_config(
        cls,
        config: dict[str, Any],
        *,
        audit_path: str | Path | None = None,
        approvals: ApprovalPolicy | None = None,
    ) -> "Engagement":
        name = config.get("name", "engagement")
        scope = Scope.from_dict(config.get("scope", {}))
        auth = Authorization(**(config.get("authorization", {}) or {}))
        path = audit_path or config.get("audit_log", f"audit/{name}.jsonl")
        audit = AuditLog(path, engagement=name)
        pol = approvals or ApprovalPolicy()
        if "auto_approve" in config:
            pol.auto_approve = frozenset(Risk(r) for r in config["auto_approve"])
        return cls(
            name=name,
            scope=scope,
            authorization=auth,
            audit=audit,
            approvals=pol,
        )
