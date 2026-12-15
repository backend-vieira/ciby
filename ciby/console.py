"""Saída visível no terminal — vulnerabilidades e alertas de ruído em destaque.

Tudo vai para stderr (nunca stdout), para não quebrar quem consome a saída
JSON dos comandos num pipe/script. Cores ANSI desligam sozinhas quando a saída
não é um terminal (redirecionada para arquivo/pipe) ou quando NO_COLOR está
definido — assim um ``ciby scan ... > out.json`` continua limpo.
"""

from __future__ import annotations

import os
import sys

_SEV_LABEL = {
    "critical": "CRÍTICA", "high": "ALTA", "medium": "MÉDIA",
    "low": "BAIXA", "info": "INFO",
}
_SEV_ICON = {
    "critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪",
}
_SEV_ANSI = {
    "critical": "\033[1;97;41m",  # branco em fundo vermelho
    "high": "\033[1;31m",         # vermelho
    "medium": "\033[1;33m",       # amarelo
    "low": "\033[1;34m",          # azul
    "info": "\033[0;37m",         # cinza
}
_RESET = "\033[0m"
_NOISE_LABEL = {"medium": "MÉDIO", "high": "ALTO"}
_ALERT_ANSI = "\033[1;33m"  # amarelo


# True só se a saída for um terminal de verdade e NO_COLOR não estiver setado
def _color_enabled() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    try:
        return sys.stderr.isatty()
    except Exception:  # noqa: BLE001
        return False


# Envolve o texto em código de cor ANSI, ou devolve sem cor se desabilitado
def _c(text: str, code: str) -> str:
    return f"{code}{text}{_RESET}" if _color_enabled() else text


def show_finding(finding) -> None:
    """Imprime uma vulnerabilidade encontrada, bem visível, em stderr."""
    sev = finding.severity.value
    label = _SEV_LABEL.get(sev, sev.upper())
    icon = _SEV_ICON.get(sev, "⚪")
    header = _c(f" {icon}  VULNERABILIDADE ENCONTRADA — SEVERIDADE {label} ", _SEV_ANSI.get(sev, ""))
    lines = ["", "═" * 70, header, "─" * 70]
    lines.append(f"Título        : {finding.title}")
    lines.append(f"Alvo          : {finding.target}")
    if finding.cvss is not None:
        lines.append(f"CVSS          : {finding.cvss}")
    if finding.cwe:
        lines.append(f"CWE           : {finding.cwe}")
    if finding.description:
        lines.append(f"Descrição     : {finding.description}")
    if finding.recommendation:
        lines.append(f"Recomendação  : {finding.recommendation}")
    lines.append("═" * 70)
    print("\n".join(lines), file=sys.stderr)


def alert_noise(tool: str, target: str, noise, description: str = "") -> None:
    """Alerta visível ANTES de rodar uma ação que pode disparar IDS/IPS/WAF/SIEM."""
    noise_value = noise.value if hasattr(noise, "value") else str(noise)
    label = _NOISE_LABEL.get(noise_value, noise_value.upper())
    msg = (
        f"\n⚠️  ALERTA DE DETECÇÃO — nível de ruído: {label}\n"
        f"   Ferramenta: {tool}  |  Alvo: {target}\n"
        "   Esta ação pode disparar alarmes de IDS/IPS/WAF/SIEM no ambiente "
        "do alvo.\n"
        "   Prossiga apenas se isso está dentro do ROE acordado com o cliente.\n"
    )
    print(_c(msg, _ALERT_ANSI), file=sys.stderr)
