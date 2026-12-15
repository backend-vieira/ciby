"""Barramento de eventos em processo — permite que uma interface (o studio)
acompanhe em tempo real o que o choke point (``Tool.execute``) está fazendo,
sem o core depender de nada além da biblioteca padrão.

Puramente aditivo: se ``Engagement.events`` não for setado, nada muda no
comportamento de CLI/testes existentes.
"""

from __future__ import annotations

import itertools
import queue
import threading
from dataclasses import dataclass, field
from typing import Any


# Um evento publicado no barramento: um tipo (kind) + dados livres (data)
@dataclass(frozen=True)
class Event:
    kind: str
    data: dict[str, Any] = field(default_factory=dict)


class EventBus:
    """Pub/sub thread-safe. Cada assinante tem sua própria fila — um
    assinante lento nunca atrapalha os outros nem o publicador."""

    # Começa sem nenhum assinante; cada um ganha sua própria fila ao se inscrever
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._subscribers: dict[int, "queue.Queue[Event]"] = {}
        self._ids = itertools.count(1)

    def publish(self, kind: str, **data: Any) -> None:
        # Cria o evento e entrega uma cópia na fila de cada assinante atual
        ev = Event(kind=kind, data=data)
        with self._lock:
            subs = list(self._subscribers.values())
        for q in subs:
            q.put(ev)

    def subscribe(self) -> tuple[int, "queue.Queue[Event]"]:
        # Registra um novo assinante com sua própria fila e devolve
        # (id do assinante, fila) — o id serve para desinscrever depois
        sid = next(self._ids)
        q: "queue.Queue[Event]" = queue.Queue()
        with self._lock:
            self._subscribers[sid] = q
        return sid, q

    def unsubscribe(self, sid: int) -> None:
        # Remove o assinante; eventos publicados depois disso não chegam mais nele
        with self._lock:
            self._subscribers.pop(sid, None)
