"""Rate limiting / controle de blast radius por alvo.

Evita que a máquina — sozinha ou guiada pela IA — martele um alvo: limita
quantas ações por alvo cabem numa janela de tempo, e impõe um intervalo
mínimo entre ações consecutivas no mesmo alvo. É checado no choke point
(``Tool.execute``), depois da janela de tempo e antes da aprovação — não
faz sentido pedir aprovação humana para algo que já estourou o orçamento.

Opt-in: uma ``Engagement`` sem ``rate_limiter`` configurado não tem limite
(compatível com o comportamento anterior). Configure via ``engagement.yaml``:

    rate_limit:
      max_actions: 20       # por alvo, na janela abaixo
      window_seconds: 60
      min_interval_seconds: 1.0   # intervalo mínimo entre ações no mesmo alvo
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field


class RateLimitExceeded(Exception):
    """Levantada quando um alvo estourou o orçamento de ações permitido."""


# Limita quantas ações por alvo cabem numa janela de tempo, mais um
# intervalo mínimo entre ações consecutivas no mesmo alvo
@dataclass
class RateLimiter:
    max_actions: int = 30
    window_seconds: float = 60.0
    min_interval_seconds: float = 0.0
    #: função de tempo injetável — testável sem sleep real
    clock: callable = field(default=time.monotonic)

    # Inicializa as estruturas internas: histórico de horários de ação
    # (_hits) e horário da última ação (_last), por alvo
    def __post_init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, list[float]] = {}
        self._last: dict[str, float] = {}

    def check(self, target: str) -> None:
        """Levanta ``RateLimitExceeded`` se o alvo estourou o orçamento."""
        now = self.clock()
        with self._lock:
            last = self._last.get(target)
            if last is not None and (now - last) < self.min_interval_seconds:
                wait = self.min_interval_seconds - (now - last)
                raise RateLimitExceeded(
                    f"Intervalo mínimo entre ações em {target!r} não respeitado "
                    f"(faltam {wait:.1f}s). Ação recusada."
                )
            hits = self._hits.setdefault(target, [])
            cutoff = now - self.window_seconds
            hits[:] = [t for t in hits if t >= cutoff]
            if len(hits) >= self.max_actions:
                raise RateLimitExceeded(
                    f"Orçamento de ações excedido para {target!r}: "
                    f"{self.max_actions} ações em {self.window_seconds:.0f}s. "
                    "Ação recusada (controle de blast radius)."
                )

    # Registra que uma ação acabou de rodar neste alvo agora — chamado
    # depois que a ação roda de verdade, para contar no orçamento seguinte
    def record(self, target: str) -> None:
        now = self.clock()
        with self._lock:
            self._hits.setdefault(target, []).append(now)
            self._last[target] = now

    # Constrói o RateLimiter a partir do bloco "rate_limit:" do
    # engagement.yaml; devolve None (sem limite) se a seção não existir
    @classmethod
    def from_dict(cls, data: dict | None) -> "RateLimiter | None":
        if not data:
            return None
        return cls(
            max_actions=int(data.get("max_actions", 30)),
            window_seconds=float(data.get("window_seconds", 60.0)),
            min_interval_seconds=float(data.get("min_interval_seconds", 0.0)),
        )
