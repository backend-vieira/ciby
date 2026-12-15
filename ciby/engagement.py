"""Engagement: amarra escopo + autorização + aprovação + auditoria.

Nada roda sem uma engagement válida. A engagement só é considerada autorizada
se o campo ``authorized`` for True E houver referência de autorização (ROE /
contrato). Isso é intencionalmente chato de burlar: é o que separa um pentest
de um crime.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any

from ciby.approval import ApprovalPolicy, Risk
from ciby.audit import AuditLog
from ciby.exceptions import AuthorizationError
from ciby.scope import Scope


# Dados de autorização do pentest (contrato/ROE) — sem isso, nada roda
@dataclass
class Authorization:
    authorized: bool = False
    client: str = ""
    reference: str = ""        # nº do contrato / ROE / ticket
    start: str = ""            # ISO date
    end: str = ""              # ISO date (janela de teste)
    contact: str = ""          # ponto de contato autorizado

    def validate(self) -> None:
        # Levanta AuthorizationError se faltar autorização por escrito ou
        # a referência do contrato/ROE — chamado sempre que a engagement nasce
        if not self.authorized:
            raise AuthorizationError(
                "Engagement NÃO autorizada (authorized=false). "
                "Defina a autorização por escrito antes de qualquer ação."
            )
        if not self.reference:
            raise AuthorizationError(
                "Falta referência de autorização (contrato/ROE). Ação recusada."
            )

    def window_status(self, today: date | None = None) -> str:
        """'before' | 'active' | 'after' conforme a janela start/end.

        Datas ausentes não limitam aquele lado. Formato inválido = recusa.
        """
        today = today or date.today()
        try:
            if self.start and today < date.fromisoformat(self.start):
                return "before"
            if self.end and today > date.fromisoformat(self.end):
                return "after"
        except ValueError as exc:
            raise AuthorizationError(
                f"Data de janela inválida (use AAAA-MM-DD): {exc}"
            ) from exc
        return "active"

    def check_window(self, today: date | None = None) -> None:
        # Levanta AuthorizationError se hoje estiver fora da janela
        # autorizada (antes do início ou depois do fim da engagement)
        status = self.window_status(today)
        if status == "before":
            raise AuthorizationError(
                f"Fora da janela autorizada: a engagement começa em {self.start}. "
                "Ação recusada."
            )
        if status == "after":
            raise AuthorizationError(
                f"Fora da janela autorizada: a engagement terminou em {self.end}. "
                "Ação recusada."
            )


# A engagement em si: amarra escopo, autorização, auditoria e aprovação —
# toda ferramenta recebe uma instância desta classe para rodar
@dataclass
class Engagement:
    name: str
    scope: Scope
    authorization: Authorization
    audit: AuditLog
    approvals: ApprovalPolicy = field(default_factory=ApprovalPolicy)
    #: banco de findings opcional; se definido, scanners registram achados nele
    findings: Any = None
    #: limitador de taxa opcional; se definido, controla o blast radius por alvo
    rate_limiter: Any = None
    #: caderno de campo opcional; se definido, registra passos e achados ao vivo
    notebook: Any = None
    #: barramento de eventos opcional; se definido, o choke point publica
    #: cada passo/alerta/achado/aprovação em tempo real (usado pelo studio)
    events: Any = None

    # Falha cedo: sem autorização ou fora da janela, a engagement nem inicia.
    def __post_init__(self) -> None:
        self.authorization.validate()
        self.authorization.check_window()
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

    # Constrói a engagement inteira a partir de um dict (YAML/JSON carregado):
    # escopo, autorização, auditoria, política de aprovação, rate limiter,
    # caderno de campo e banco de findings — tudo num só lugar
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

        from ciby.ratelimit import RateLimiter

        limiter = RateLimiter.from_dict(config.get("rate_limit"))

        # caderno de campo: ligado por padrão (ao contrário do rate limiter,
        # que é opt-in) — registra passos e achados ao vivo durante o trabalho.
        # Desligue com `notebook: false` no config.
        notebook = None
        nb_cfg = config.get("notebook", True)
        if nb_cfg is not False:
            from ciby.notebook import EngagementNotebook

            nb_path = nb_cfg if isinstance(nb_cfg, str) else f"notebook/{name}.md"
            notebook = EngagementNotebook(nb_path, engagement_name=name)

        # banco de findings: também ligado por padrão — sem isso, nenhuma
        # ferramenta (incluindo a IA via `ciby run`) consegue registrar nem
        # mostrar vulnerabilidades automaticamente. Desligue com `findings: false`.
        findings = None
        fd_cfg = config.get("findings_db", True)
        if fd_cfg is not False:
            from ciby.findings import FindingsStore

            fd_path = fd_cfg if isinstance(fd_cfg, str) else f"findings/{name}.db"
            findings = FindingsStore(fd_path)

        return cls(
            name=name,
            scope=scope,
            authorization=auth,
            audit=audit,
            approvals=pol,
            rate_limiter=limiter,
            notebook=notebook,
            findings=findings,
        )
