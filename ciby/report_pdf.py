"""Geração do relatório em PDF — mesma estrutura do Markdown, via reportlab.

Gera direto dos dados (findings + autorização), sem depender de converter o
Markdown genérico — isso evita bugs de parsing e uma dependência externa como
pandoc (que pode não estar instalado no ambiente de produção). ``reportlab``
é puro Python.
"""

from __future__ import annotations

from datetime import date
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    Paragraph,
    Preformatted,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from ciby.engagement import Authorization
from ciby.findings import Finding, Severity

_SEV_LABEL = {
    "critical": "Crítica",
    "high": "Alta",
    "medium": "Média",
    "low": "Baixa",
    "info": "Informativa",
}

_SEV_COLOR = {
    "critical": colors.HexColor("#7a1f1f"),
    "high": colors.HexColor("#b5431a"),
    "medium": colors.HexColor("#b58b00"),
    "low": colors.HexColor("#2f6b2f"),
    "info": colors.HexColor("#555555"),
}


# Monta a folha de estilos do PDF (título, cabeçalhos, texto de metadados)
# a partir do padrão do reportlab, com alguns ajustes de espaçamento
def _styles():
    ss = getSampleStyleSheet()
    ss.add(ParagraphStyle(
        name="CibyTitle", parent=ss["Title"], fontSize=18, spaceAfter=10,
    ))
    ss.add(ParagraphStyle(
        name="CibyH2", parent=ss["Heading2"], spaceBefore=16, spaceAfter=6,
    ))
    ss.add(ParagraphStyle(
        name="CibyH3", parent=ss["Heading3"], spaceBefore=12, spaceAfter=4,
    ))
    ss.add(ParagraphStyle(
        name="CibyMeta", parent=ss["Normal"], fontSize=9, textColor=colors.grey,
    ))
    return ss


# Gera o PDF do zero (direto dos dados, sem passar pelo Markdown): mesma
# estrutura do relatório Markdown — cabeçalho, sumário executivo e uma
# seção por finding, cada uma colorida pela severidade
def render_pdf(
    out_path: str | Path,
    *,
    engagement_name: str,
    authorization: Authorization,
    findings: list[Finding],
    counts: dict[str, int],
) -> Path:
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    styles = _styles()
    doc = SimpleDocTemplate(
        str(p), pagesize=A4,
        topMargin=2 * cm, bottomMargin=2 * cm,
        leftMargin=2 * cm, rightMargin=2 * cm,
    )
    story = []

    story.append(Paragraph(f"Relatório de Pentest — {engagement_name}", styles["CibyTitle"]))
    story.append(Paragraph(
        f"Cliente: {authorization.client or '—'} &nbsp;·&nbsp; "
        f"Autorização: {authorization.reference or '—'} &nbsp;·&nbsp; "
        f"Janela: {authorization.start or '—'} a {authorization.end or '—'}",
        styles["Normal"],
    ))
    story.append(Paragraph(
        f"Data do relatório: {date.today().isoformat()}", styles["CibyMeta"],
    ))
    story.append(Spacer(1, 8))
    story.append(Paragraph(
        "<i>Documento confidencial. Teste conduzido sob autorização por "
        "escrito. Distribuição restrita ao cliente.</i>",
        styles["CibyMeta"],
    ))

    # -- sumário executivo
    story.append(Paragraph("Sumário executivo", styles["CibyH2"]))
    rows = [["Severidade", "Qtd"]]
    for sev in reversed(list(Severity)):
        rows.append([_SEV_LABEL[sev.value], str(counts.get(sev.value, 0))])
    rows.append(["Total", str(sum(counts.values()))])
    table = Table(rows, colWidths=[8 * cm, 3 * cm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#333333")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, -1), (-1, -1), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
        ("FONTSIZE", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(table)

    if not findings:
        story.append(Spacer(1, 12))
        story.append(Paragraph("<i>Nenhum finding registrado.</i>", styles["Normal"]))
        doc.build(story)
        return p

    story.append(Paragraph("Achados detalhados", styles["CibyH2"]))
    for i, f in enumerate(findings, 1):
        sev = _SEV_LABEL[f.severity.value]
        color = _SEV_COLOR[f.severity.value]
        cvss = f" · CVSS {f.cvss}" if f.cvss is not None else ""
        cwe = f" · {f.cwe}" if f.cwe else ""
        story.append(Paragraph(f"{i}. {f.title}", styles["CibyH3"]))
        story.append(Paragraph(
            f'<font color="{color.hexval()}"><b>Severidade: {sev}{cvss}{cwe}</b></font>',
            styles["Normal"],
        ))
        story.append(Paragraph(f"<b>Alvo:</b> {f.target} &nbsp;·&nbsp; <b>Status:</b> {f.status}",
                               styles["Normal"]))
        if f.description:
            story.append(Paragraph(f"<b>Descrição:</b> {f.description}", styles["Normal"]))
        if f.evidence:
            story.append(Paragraph("<b>Evidência:</b>", styles["Normal"]))
            story.append(Preformatted(f.evidence, styles["Code"]))
        if f.recommendation:
            story.append(Paragraph(f"<b>Recomendação:</b> {f.recommendation}", styles["Normal"]))
        story.append(Spacer(1, 6))

    doc.build(story)
    return p
