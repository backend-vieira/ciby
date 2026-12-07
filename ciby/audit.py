"""Trilha de auditoria append-only com encadeamento de hash (tamper-evident).

Cada registro guarda o hash do registro anterior, formando uma cadeia: alterar
ou remover um evento no meio quebra a verificação. Isso protege o profissional
juridicamente e atende exigências de clientes de consultoria.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class AuditEvent:
    ts: str
    engagement: str
    actor: str          # "human:nome" ou "ai:ciby"
    action: str         # ex.: tool.execute, approval.granted
    target: str | None
    tool: str | None
    risk: str | None
    status: str         # started | ok | error | scope_violation | denied
    detail: dict[str, Any] = field(default_factory=dict)
    prev_hash: str = GENESIS
    hash: str = ""

    def compute_hash(self) -> str:
        payload = {k: v for k, v in asdict(self).items() if k != "hash"}
        blob = json.dumps(payload, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()


class AuditLog:
    """Logger append-only em JSONL. Thread-safe."""

    def __init__(self, path: str | os.PathLike, engagement: str):
        self.path = Path(path)
        self.engagement = engagement
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._last_hash = self._read_last_hash()

    def _read_last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        last = GENESIS
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        last = json.loads(line)["hash"]
                    except (json.JSONDecodeError, KeyError):
                        pass
        return last

    def record(
        self,
        *,
        action: str,
        status: str,
        target: str | None = None,
        tool: str | None = None,
        risk: str | None = None,
        actor: str = "ai:ciby",
        detail: dict[str, Any] | None = None,
    ) -> AuditEvent:
        with self._lock:
            ev = AuditEvent(
                ts=_now(),
                engagement=self.engagement,
                actor=actor,
                action=action,
                target=target,
                tool=tool,
                risk=risk,
                status=status,
                detail=detail or {},
                prev_hash=self._last_hash,
            )
            ev.hash = ev.compute_hash()
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(ev), ensure_ascii=False) + "\n")
            self._last_hash = ev.hash
            return ev

    def verify(self) -> bool:
        """Revalida a cadeia inteira. True se íntegra."""
        prev = GENESIS
        if not self.path.exists():
            return True
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                data = json.loads(line)
                stored = data.get("hash", "")
                ev = AuditEvent(**{k: v for k, v in data.items()})
                if ev.prev_hash != prev or ev.compute_hash() != stored:
                    return False
                prev = stored
        return True
