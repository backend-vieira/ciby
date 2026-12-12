"""Roda ações do ciby (que são bloqueantes — subprocess, rede, aprovação
humana) numa thread de fundo, para o studio nunca travar a API esperando o
resultado. O progresso chega pelo barramento de eventos, não pelo retorno
do POST que disparou a ação.
"""

from __future__ import annotations

import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable

from ciby.events import EventBus


def _safe(value: Any) -> Any:
    """Garante que o resultado publicado no evento é serializável em JSON."""
    try:
        import json

        json.dumps(value, ensure_ascii=False)
        return value
    except TypeError:
        return str(value)


class JobRunner:
    def __init__(self, events: EventBus, max_workers: int = 4) -> None:
        self._events = events
        self._executor = ThreadPoolExecutor(max_workers=max_workers)

    def submit(self, name: str, fn: Callable[[], Any]) -> str:
        job_id = uuid.uuid4().hex[:8]
        self._events.publish("job_started", id=job_id, name=name)

        def _run() -> None:
            try:
                result = fn()
            except Exception as exc:  # noqa: BLE001 — repassa como evento, não derruba a thread
                self._events.publish(
                    "job_finished", id=job_id, name=name, ok=False,
                    error=str(exc),
                )
                return
            self._events.publish(
                "job_finished", id=job_id, name=name, ok=True, result=_safe(result),
            )

        self._executor.submit(_run)
        return job_id

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=False)
