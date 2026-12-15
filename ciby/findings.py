"""Banco de findings da engagement (SQLite, stdlib).

Um finding é uma vulnerabilidade ou achado documentado: título, severidade,
alvo, descrição, evidência, recomendação e, opcionalmente, CVSS/CWE. É o que
vira o relatório do cliente.
"""

from __future__ import annotations

import sqlite3
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path


# Severidade de um achado, da mais branda à mais grave
class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        # Posição numérica na ordem de gravidade — usado para ordenar
        # findings do mais crítico para o menos crítico no relatório
        order = ["info", "low", "medium", "high", "critical"]
        return order.index(self.value)


# Timestamp UTC ISO 8601 usado como created_at de cada finding
def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# Uma vulnerabilidade/achado documentado — o que vira linha no relatório
@dataclass
class Finding:
    title: str
    severity: Severity
    target: str
    description: str = ""
    evidence: str = ""
    recommendation: str = ""
    cvss: float | None = None
    cwe: str = ""
    status: str = "open"  # open | fixed | accepted | false_positive
    id: int | None = None
    created_at: str = field(default_factory=_now)

    def to_row(self) -> dict:
        # Converte para dict pronto para gravar no SQLite (severity vira string)
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


_SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    target TEXT NOT NULL,
    description TEXT DEFAULT '',
    evidence TEXT DEFAULT '',
    recommendation TEXT DEFAULT '',
    cvss REAL,
    cwe TEXT DEFAULT '',
    status TEXT DEFAULT 'open',
    created_at TEXT NOT NULL
);
"""


class FindingsStore:
    """Thread-safe: o studio chama o mesmo ``FindingsStore`` de threads
    diferentes (a thread da requisição HTTP e as threads de job em
    background), então a conexão sqlite3 precisa de ``check_same_thread=False``
    + um lock próprio serializando o acesso (sqlite3 não garante uso
    concorrente seguro da mesma conexão entre threads)."""

    def __init__(self, path: str | Path):
        # Abre (ou cria) o banco SQLite e garante que a tabela existe
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    # Insere um finding novo e devolve o id gerado
    def add(self, finding: Finding) -> int:
        with self._lock:
            cur = self._conn.execute(
                """INSERT INTO findings
                   (title, severity, target, description, evidence,
                    recommendation, cvss, cwe, status, created_at)
                   VALUES (:title, :severity, :target, :description, :evidence,
                           :recommendation, :cvss, :cwe, :status, :created_at)""",
                finding.to_row(),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    # Lista todos os findings gravados, ordenados do mais crítico ao menos crítico
    def list(self) -> list[Finding]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM findings ORDER BY id"
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["severity"] = Severity(d["severity"])
            out.append(Finding(**d))
        # mais severo primeiro no relatório
        out.sort(key=lambda f: f.severity.rank, reverse=True)
        return out

    # Conta quantos findings existem por severidade (usado no resumo do relatório)
    def counts(self) -> dict[str, int]:
        c = {s.value: 0 for s in Severity}
        for f in self.list():
            c[f.severity.value] += 1
        return c

    # Fecha a conexão com o banco
    def close(self) -> None:
        with self._lock:
            self._conn.close()
