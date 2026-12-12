"""Estado do studio: uma engagement por vez, amarrada ao barramento de
eventos e à fila de aprovações. O studio é uma ferramenta de operador único
(roda local, na sua máquina) — não é multi-tenant.
"""

from __future__ import annotations

import threading
from typing import Any

from ciby.approval import ApprovalPolicy, Risk
from ciby.config import parse_config
from ciby.engagement import Engagement
from ciby.events import EventBus
from ciby.exceptions import CibyError
from ciby.plugins import build_registry, resolve_plugins_dir
from ciby.studio.approvals import PendingApprovalQueue
from ciby.studio.jobs import JobRunner
from ciby.tools import REGISTRY as NATIVE_REGISTRY
from ciby.tools.base import Tool


class StudioState:
    def __init__(self) -> None:
        self.events = EventBus()
        self.approval_queue = PendingApprovalQueue(self.events)
        self.jobs = JobRunner(self.events)
        self._lock = threading.Lock()
        self.engagement: Engagement | None = None
        self.model: str = "claude-opus-4-8"
        #: nativas + plugins (entry points / plugins_dir) — ver ciby/plugins.py.
        #: Recarregado a cada load_engagement, pra pegar plugins_dir do config.
        self.registry: dict[str, Tool] = dict(NATIVE_REGISTRY)

    def require_tool(self, name: str) -> Tool:
        tool = self.registry.get(name)
        if tool is None:
            raise CibyError(
                f"Ferramenta '{name}' não encontrada. Veja GET /api/tools "
                "para as disponíveis (nativas + plugins)."
            )
        return tool

    def require_engagement(self) -> Engagement:
        if self.engagement is None:
            raise CibyError(
                "Nenhuma engagement carregada. Envie a configuração em "
                "POST /api/engagement antes de rodar qualquer ação."
            )
        return self.engagement

    def load_engagement(self, config_text: str, *, auto_approve_active: bool = False) -> dict[str, Any]:
        """Carrega a engagement a partir do texto (YAML ou JSON) de um
        ``engagement.yaml``. Aprovações passam SEMPRE pela fila do studio —
        exceto o que ``auto_approve`` já libera (mesma regra de --yes na CLI;
        ``Risk.INTRUSIVE`` nunca entra aí, reforçado em ``ApprovalPolicy``)."""
        config = parse_config(config_text)
        auto_approve = {Risk.PASSIVE}
        if auto_approve_active:
            auto_approve.add(Risk.ACTIVE)
        if "auto_approve" in config:
            auto_approve = {Risk(r) for r in config["auto_approve"]}
        policy = ApprovalPolicy(
            callback=self.approval_queue.callback,
            auto_approve=frozenset(auto_approve),
        )
        with self._lock:
            eng = Engagement.from_config(config, approvals=policy)
            eng.events = self.events
            self.engagement = eng
            self.model = config.get("model") or "claude-opus-4-8"
            self.registry = build_registry(plugins_dir=resolve_plugins_dir(config))
        self.events.publish("engagement_loaded", name=eng.name, client=eng.authorization.client)
        return self.status()

    def status(self) -> dict[str, Any]:
        eng = self.engagement
        if eng is None:
            return {"loaded": False}
        return {
            "loaded": True,
            "name": eng.name,
            "client": eng.authorization.client,
            "reference": eng.authorization.reference,
            "window_status": eng.authorization.window_status(),
            "scope_domains": eng.scope.domains,
            "scope_cidrs": eng.scope.cidrs,
            "has_findings_db": eng.findings is not None,
            "has_notebook": eng.notebook is not None,
            "has_rate_limiter": eng.rate_limiter is not None,
        }
