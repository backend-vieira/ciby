"""Caderno de campo da engagement — registro humano e progressivo.

Diferente de ``ciby.audit`` (JSONL com hash-chain, prova de integridade,
pensado para auditoria/compliance, não para leitura casual) e do relatório
final (``ciby.report``, gerado sob demanda, polido), o caderno é um Markdown
que CRESCE durante o trabalho: cada passo vira uma linha, cada vulnerabilidade
vira uma seção destacada. Pensado para acompanhar com ``tail -f`` enquanto
você ataca, e para servir de fonte viva no NotebookLM.
"""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_SEV_ICON = {
    "critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪",
}


# Hora atual (UTC, HH:MM:SS) usada em cada linha do caderno
def _ts() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M:%S")


class EngagementNotebook:
    """Caderno append-only em Markdown. Thread-safe."""

    # Cria o arquivo Markdown (com cabeçalho) se ainda não existir
    def __init__(self, path: str | Path, engagement_name: str = ""):
        self.path = Path(path)
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self.path.write_text(
                f"# Caderno de campo — {engagement_name}\n\n"
                f"_Criado em {datetime.now(timezone.utc).isoformat()}_\n\n"
                "Registro ao vivo dos passos e vulnerabilidades desta "
                "engagement. Acompanhe com `tail -f` durante o trabalho.\n\n"
                "---\n\n",
                encoding="utf-8",
            )

    # Escreve texto no final do arquivo (append-only), protegido por lock
    def _append(self, text: str) -> None:
        with self._lock:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(text)

    # Registra uma linha: qual ferramenta rodou, em qual alvo, com que
    # risco e o resultado (ok/erro/recusado) — chamado pelo choke point
    # a cada passo, por isso o caderno cresce ao vivo durante o ataque
    def log_step(
        self, *, tool: str, target: str, risk: str, status: str,
        detail: str = "",
    ) -> None:
        line = f"- `{_ts()}` **{tool}** → `{target}` (risco: {risk}) — **{status}**"
        if detail:
            line += f": {detail}"
        self._append(line + "\n")

    # Registra uma vulnerabilidade encontrada como uma seção destacada
    # (com CVSS/CWE/descrição/evidência/recomendação, quando disponíveis)
    def log_finding(self, finding: Any) -> None:
        icon = _SEV_ICON.get(finding.severity.value, "⚪")
        block = [
            f"\n### {icon} [{finding.severity.value.upper()}] {finding.title}  "
            f"<sub>`{_ts()}`</sub>\n",
            f"- **Alvo:** {finding.target}",
        ]
        if finding.cvss is not None:
            block.append(f"- **CVSS:** {finding.cvss}")
        if finding.cwe:
            block.append(f"- **CWE:** {finding.cwe}")
        if finding.description:
            block.append(f"- **Descrição:** {finding.description}")
        if finding.evidence:
            evid = finding.evidence[:300].replace("\n", " ")
            block.append(f"- **Evidência:** `{evid}`")
        if finding.recommendation:
            block.append(f"- **Recomendação:** {finding.recommendation}")
        self._append("\n".join(block) + "\n\n")

    # Registra um alerta de ruído (ação que pode disparar IDS/IPS/WAF/SIEM
    # do alvo), para ficar visível depois no histórico, não só no terminal
    def log_alert(self, *, tool: str, target: str, noise: str, message: str = "") -> None:
        self._append(
            f"- `{_ts()}` ⚠️ **ALERTA DE RUÍDO** (nível {noise}) — "
            f"{tool} em `{target}`" + (f": {message}" if message else "") + "\n"
        )
