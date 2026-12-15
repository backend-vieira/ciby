"""Geração de relatório em Markdown a partir dos findings.

Markdown é proposital: é legível, versionável, converte fácil para PDF (pandoc/
weasyprint) e é um formato que o NotebookLM aceita como fonte. O relatório tem
sumário executivo (contagem por severidade) e seção técnica detalhada.
"""

from __future__ import annotations

from datetime import date
from pathlib import Path

from ciby.engagement import Authorization
from ciby.findings import Finding, FindingsStore, Severity

_SEV_LABEL = {
    "critical": "Crítica",
    "high": "Alta",
    "medium": "Média",
    "low": "Baixa",
    "info": "Informativa",
}


# Monta o relatório completo em Markdown: cabeçalho com dados do cliente,
# sumário executivo (contagem por severidade) e uma seção detalhada por finding
def render_markdown(
    engagement_name: str,
    authorization: Authorization,
    findings: list[Finding],
    counts: dict[str, int],
) -> str:
    lines: list[str] = []
    lines.append(f"# Relatório de Pentest — {engagement_name}")
    lines.append("")
    lines.append(f"- **Cliente:** {authorization.client or '—'}")
    lines.append(f"- **Autorização:** {authorization.reference or '—'}")
    lines.append(
        f"- **Janela:** {authorization.start or '—'} a {authorization.end or '—'}"
    )
    lines.append(f"- **Data do relatório:** {date.today().isoformat()}")
    lines.append("")
    lines.append(
        "> Documento confidencial. Teste conduzido sob autorização por escrito. "
        "Distribuição restrita ao cliente."
    )
    lines.append("")

    # -- sumário executivo
    lines.append("## Sumário executivo")
    lines.append("")
    lines.append("| Severidade | Qtd |")
    lines.append("|---|---|")
    for sev in reversed(list(Severity)):  # critical → info
        lines.append(f"| {_SEV_LABEL[sev.value]} | {counts.get(sev.value, 0)} |")
    lines.append(f"| **Total** | **{sum(counts.values())}** |")
    lines.append("")

    if not findings:
        lines.append("_Nenhum finding registrado._")
        lines.append("")
        return "\n".join(lines)

    # -- seção técnica
    lines.append("## Achados detalhados")
    lines.append("")
    for i, f in enumerate(findings, 1):
        sev = _SEV_LABEL[f.severity.value]
        cvss = f" · CVSS {f.cvss}" if f.cvss is not None else ""
        cwe = f" · {f.cwe}" if f.cwe else ""
        lines.append(f"### {i}. {f.title}")
        lines.append("")
        lines.append(f"**Severidade:** {sev}{cvss}{cwe}  ")
        lines.append(f"**Alvo:** {f.target}  ")
        lines.append(f"**Status:** {f.status}")
        lines.append("")
        if f.description:
            lines.append(f"**Descrição**\n\n{f.description}")
            lines.append("")
        if f.evidence:
            lines.append(f"**Evidência**\n\n```\n{f.evidence}\n```")
            lines.append("")
        if f.recommendation:
            lines.append(f"**Recomendação**\n\n{f.recommendation}")
            lines.append("")
    return "\n".join(lines)


def write_report(
    out_path: str | Path,
    *,
    engagement_name: str,
    authorization: Authorization,
    store: FindingsStore,
) -> Path:
    """Gera o relatório. Formato pela extensão: ``.pdf`` → PDF, senão Markdown."""
    p = Path(out_path)
    if p.suffix.lower() == ".pdf":
        from ciby.report_pdf import render_pdf

        return render_pdf(
            p, engagement_name=engagement_name, authorization=authorization,
            findings=store.list(), counts=store.counts(),
        )
    md = render_markdown(
        engagement_name, authorization, store.list(), store.counts()
    )
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(md, encoding="utf-8")
    return p
