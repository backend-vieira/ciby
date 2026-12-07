"""Classe base das ferramentas — o ponto único de passagem (choke point).

REGRA DE OURO: nenhuma ferramenta é executada direto. Tudo passa por
``Tool.execute()``, que, nesta ordem:
  1. verifica o escopo        (ScopeViolation → aborta e audita)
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

from ciby.approval import ApprovalRequest, Risk
from ciby.engagement import Engagement
from ciby.exceptions import ApprovalDenied, AuthorizationError, ScopeViolation


@dataclass
class ToolResult:
    tool: str
    target: str
    ok: bool
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


class Tool(abc.ABC):
    #: nome estável usado em auditoria e no schema de tool-calling
    name: str = "tool"
    #: nível de risco — define se precisa de aprovação humana
    risk: Risk = Risk.ACTIVE
    #: descrição curta (também vira a descrição no schema do LLM)
    description: str = ""

    @abc.abstractmethod
    def _run(self, target: str, **params: Any) -> dict[str, Any]:
        """Lógica específica. Recebe alvo já validado em escopo."""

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
            raise

        # 2) aprovação
        req = ApprovalRequest(
            tool=self.name,
            target=target,
            risk=self.risk,
            description=self.description,
            params=params,
        )
        if not engagement.approvals.authorize(req):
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

        # 3) início
        aud.record(
            action="tool.execute",
            status="started",
            target=target,
            tool=self.name,
            risk=self.risk.value,
            detail={"params": params},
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
            return ToolResult(
                tool=self.name, target=target, ok=False, error=str(exc)
            )

        aud.record(
            action="tool.execute",
            status="ok",
            target=target,
            tool=self.name,
            risk=self.risk.value,
            detail={"summary": _summarize(data)},
        )
        return ToolResult(tool=self.name, target=target, ok=True, data=data)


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
