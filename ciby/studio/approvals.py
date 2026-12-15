"""Fila de aprovação humana para o studio.

Troca o prompt bloqueante do terminal (``cli_prompt``) por uma fila: a
thread que está executando a ação (sempre uma thread de background — ver
``ciby.studio.jobs.JobRunner``) fica bloqueada em ``threading.Event.wait()``
até alguém decidir via ``POST /api/approvals/{id}/decide``. Enquanto isso, o
pedido aparece em ``GET /api/approvals`` e é publicado no barramento de
eventos para a tela de aprovações atualizar sozinha.

Isto é SÓ o callback — quem decide se a aprovação é exigida continua sendo
``ApprovalPolicy`` (e ``Risk.INTRUSIVE`` continua travado lá, não aqui).
"""

from __future__ import annotations

import itertools
import threading
from dataclasses import dataclass
from typing import Any

from ciby.approval import ApprovalRequest
from ciby.events import EventBus


# Um pedido de aprovação ainda em espera: guarda a requisição original, o
# Event que a thread bloqueada aguarda, e a decisão (preenchida por decide())
@dataclass
class _Pending:
    request: ApprovalRequest
    event: threading.Event
    decision: bool | None = None


# Fila de pedidos de aprovação ainda sem decisão, publicando no barramento de eventos
class PendingApprovalQueue:
    # Começa vazia, amarrada ao barramento de eventos pra avisar a tela quando um pedido entra
    def __init__(self, events: EventBus) -> None:
        self._events = events
        self._pending: dict[str, _Pending] = {}
        self._lock = threading.Lock()
        self._ids = itertools.count(1)

    def callback(self, request: ApprovalRequest) -> bool:
        """``ApprovalCallback`` — chamado pela thread da ação. Bloqueia até
        ``decide()`` ser chamado (sem timeout: é decisão humana)."""
        pid = str(next(self._ids))
        pending = _Pending(request=request, event=threading.Event())
        with self._lock:
            self._pending[pid] = pending
        self._events.publish(
            "approval_queued",
            id=pid, tool=request.tool, target=request.target,
            risk=request.risk.value, description=request.description,
            params=request.params,
        )
        pending.event.wait()
        with self._lock:
            self._pending.pop(pid, None)
        return bool(pending.decision)

    # Lista os pedidos ainda em espera, para a tela de Aprovações do studio
    def list_pending(self) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._pending.items())
        return [
            {
                "id": pid,
                "tool": p.request.tool,
                "target": p.request.target,
                "risk": p.request.risk.value,
                "description": p.request.description,
                "params": p.request.params,
            }
            for pid, p in items
        ]

    def decide(self, pid: str, approved: bool) -> bool:
        """Retorna False se o id não existir (já decidido ou nunca existiu)."""
        with self._lock:
            pending = self._pending.get(pid)
        if pending is None:
            return False
        pending.decision = approved
        pending.event.set()
        return True
