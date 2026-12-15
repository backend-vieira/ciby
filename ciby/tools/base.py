"""Classe base das ferramentas — o ponto único de passagem (choke point).

REGRA DE OURO: nenhuma ferramenta é executada direto. Tudo passa por
``Tool.execute()``, que, nesta ordem:
  0. verifica a janela de tempo (AuthorizationError → aborta e audita)
  1. verifica o escopo        (ScopeViolation → aborta e audita)
  1b. verifica o rate limit    (RateLimitExceeded → aborta e audita; opcional)
  2. pede aprovação           (ApprovalDenied  → aborta e audita)
  3. audita o início
  4. roda ``_run`` (a lógica específica da ferramenta)
  5. audita o resultado (ok/erro)

Subclasses implementam APENAS ``_run`` e não podem pular os guardrails.
O orquestrador de IA chama ``execute`` igual a um humano — os trilhos valem
para os dois.
"""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from typing import Any

from ciby import console
from ciby.approval import ApprovalRequest, Noise, Risk
from ciby.engagement import Engagement
from ciby.exceptions import ApprovalDenied, AuthorizationError, ScopeViolation
from ciby.ratelimit import RateLimitExceeded


# Resultado de uma execução: sucesso (ok=True + data) ou falha (ok=False + error)
@dataclass
class ToolResult:
    tool: str
    target: str
    ok: bool
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


# Classe base de toda ferramenta do ciby — define o choke point em execute()
class Tool(abc.ABC):
    #: nome estável usado em auditoria e no schema de tool-calling
    name: str = "tool"
    #: nível de risco — define se precisa de aprovação humana
    risk: Risk = Risk.ACTIVE
    #: nível de ruído — quão provável é disparar IDS/IPS/WAF/SIEM do alvo
    noise: Noise = Noise.LOW
    #: descrição curta (também vira a descrição no schema do LLM)
    description: str = ""

    @abc.abstractmethod
    def _run(self, target: str, **params: Any) -> dict[str, Any]:
        """Lógica específica. Recebe alvo já validado em escopo."""

    # O ponto único de passagem: toda ação roda SÓ através deste método,
    # na ordem documentada no topo do arquivo (janela → escopo → rate
    # limit → alerta de ruído → aprovação → audita → roda → audita resultado)
    def execute(
        self, engagement: Engagement, target: str, **params: Any
    ) -> ToolResult:
        aud = engagement.audit

        # 0) janela de tempo autorizada
        try:
            engagement.authorization.check_window()
        except AuthorizationError as exc:
            aud.record(
                action="tool.execute",
                status="window_violation",
                target=target,
                tool=self.name,
                risk=self.risk.value,
                detail={"reason": str(exc)},
            )
            if engagement.events is not None:
                engagement.events.publish(
                    "refused", tool=self.name, target=target,
                    reason="window_violation", detail=str(exc),
                )
            raise

        # 1) escopo
        try:
            engagement.scope.check(target)
        except ScopeViolation as exc:
            aud.record(
                action="tool.execute",
                status="scope_violation",
                target=target,
                tool=self.name,
                risk=self.risk.value,
                detail={"reason": str(exc)},
            )
            if engagement.events is not None:
                engagement.events.publish(
                    "refused", tool=self.name, target=target,
                    reason="scope_violation", detail=str(exc),
                )
            raise

        # 1b) rate limit / blast radius (opcional — só se configurado)
        if engagement.rate_limiter is not None:
            try:
                engagement.rate_limiter.check(target)
            except RateLimitExceeded as exc:
                aud.record(
                    action="tool.execute",
                    status="rate_limited",
                    target=target,
                    tool=self.name,
                    risk=self.risk.value,
                    detail={"reason": str(exc)},
                )
                if engagement.events is not None:
                    engagement.events.publish(
                        "refused", tool=self.name, target=target,
                        reason="rate_limited", detail=str(exc),
                    )
                raise

        # 1c) alerta de ruído — ANTES do pedido de aprovação, para informar a decisão
        if self.noise in (Noise.MEDIUM, Noise.HIGH):
            console.alert_noise(self.name, target, self.noise, self.description)
            if engagement.notebook is not None:
                engagement.notebook.log_alert(
                    tool=self.name, target=target, noise=self.noise.value,
                    message=self.description,
                )
            if engagement.events is not None:
                engagement.events.publish(
                    "alert", tool=self.name, target=target,
                    noise=self.noise.value, message=self.description,
                )

        # 2) aprovação
        req = ApprovalRequest(
            tool=self.name,
            target=target,
            risk=self.risk,
            description=self.description,
            params=params,
        )
        needs_human = engagement.approvals.requires_human(self.risk)
        if needs_human and engagement.events is not None:
            engagement.events.publish(
                "approval_pending", tool=self.name, target=target,
                risk=self.risk.value, description=self.description, params=params,
            )
        approved = engagement.approvals.authorize(req)
        if needs_human and engagement.events is not None:
            engagement.events.publish(
                "approval_decided", tool=self.name, target=target, approved=approved,
            )
        if not approved:
            aud.record(
                action="approval.denied",
                status="denied",
                target=target,
                tool=self.name,
                risk=self.risk.value,
                detail={"params": params},
            )
            raise ApprovalDenied(
                f"Ação não aprovada: {self.name} em {target}."
            )

        # registra a ação para o rate limiter ANTES de rodar (orçamento por tentativa)
        if engagement.rate_limiter is not None:
            engagement.rate_limiter.record(target)

        # 3) início
        aud.record(
            action="tool.execute",
            status="started",
            target=target,
            tool=self.name,
            risk=self.risk.value,
            detail={"params": params},
        )
        if engagement.events is not None:
            engagement.events.publish(
                "step_started", tool=self.name, target=target,
                risk=self.risk.value, params=params,
            )

        # 4) execução + 5) resultado
        try:
            data = self._run(target, **params)
        except Exception as exc:  # noqa: BLE001 — audita qualquer falha
            aud.record(
                action="tool.execute",
                status="error",
                target=target,
                tool=self.name,
                risk=self.risk.value,
                detail={"error": repr(exc)},
            )
            if engagement.notebook is not None:
                engagement.notebook.log_step(
                    tool=self.name, target=target, risk=self.risk.value,
                    status="error", detail=str(exc)[:200],
                )
            if engagement.events is not None:
                engagement.events.publish(
                    "step_result", tool=self.name, target=target,
                    risk=self.risk.value, status="error", error=str(exc),
                )
            return ToolResult(
                tool=self.name, target=target, ok=False, error=str(exc)
            )

        if engagement.notebook is not None:
            engagement.notebook.log_step(
                tool=self.name, target=target, risk=self.risk.value,
                status="ok", detail=str(_summarize(data))[:200],
            )

        aud.record(
            action="tool.execute",
            status="ok",
            target=target,
            tool=self.name,
            risk=self.risk.value,
            detail={"summary": _summarize(data)},
        )
        if engagement.events is not None:
            engagement.events.publish(
                "step_result", tool=self.name, target=target,
                risk=self.risk.value, status="ok", summary=_summarize(data),
            )
        return ToolResult(tool=self.name, target=target, ok=True, data=data)


class AutoFindingsTool(Tool):
    """Ferramenta que converte seu resultado em findings automaticamente.

    Se a engagement tiver um banco de findings, cada item de ``to_findings`` é
    registrado após uma execução bem-sucedida. Subclasses implementam ``_run``
    (lógica) e ``to_findings`` (resultado → achados).
    """

    # Converte o resultado bruto em uma lista de Finding — por padrão,
    # nenhum (subclasses sobrescrevem para extrair vulnerabilidades do resultado)
    def to_findings(self, target: str, data: dict[str, Any]) -> list:
        return []

    # Roda a ferramenta normalmente (execute() da classe mãe) e, se deu
    # certo, grava cada finding encontrado no banco + mostra no console/
    # caderno/eventos — tudo automático, a subclasse só implementa _run/to_findings
    def execute(self, engagement, target: str, **params: Any) -> ToolResult:
        res = super().execute(engagement, target, **params)
        store = getattr(engagement, "findings", None)
        if res.ok and store is not None:
            recorded = 0
            for f in self.to_findings(target, res.data):
                store.add(f)
                recorded += 1
                # vulnerabilidade bem visível na hora, + registro no caderno
                console.show_finding(f)
                if engagement.notebook is not None:
                    engagement.notebook.log_finding(f)
                if engagement.events is not None:
                    engagement.events.publish(
                        "finding",
                        title=f.title, severity=f.severity.value, target=f.target,
                        description=f.description, evidence=f.evidence,
                        recommendation=f.recommendation, cvss=f.cvss, cwe=f.cwe,
                    )
            if recorded:
                res.data = {**res.data, "findings_recorded": recorded}
        return res


def _summarize(data: dict[str, Any]) -> dict[str, Any]:
    """Resumo enxuto para o log (evita despejar payloads enormes)."""
    out: dict[str, Any] = {}
    for k, v in data.items():
        if isinstance(v, (list, tuple, set)):
            out[k] = f"<{len(v)} itens>"
        elif isinstance(v, str) and len(v) > 200:
            out[k] = v[:200] + "…"
        else:
            out[k] = v
    return out
