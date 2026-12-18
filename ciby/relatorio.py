"""Exibe os achados no terminal e gera relatórios em Markdown ou JSON."""

import json
import sys
from collections import Counter
from datetime import datetime

from .achado import Achado, SEVERIDADES

CORES = {
    "critica": "\033[1;35m",
    "alta": "\033[1;31m",
    "media": "\033[1;33m",
    "baixa": "\033[1;36m",
    "info": "\033[0;37m",
}
RESET = "\033[0m"


def _ordenar(achados: list[Achado]) -> list[Achado]:
    return sorted(achados, key=lambda a: (-a.peso, a.modulo, a.titulo))


def imprimir(achados: list[Achado], cor: bool | None = None) -> None:
    if cor is None:
        cor = sys.stdout.isatty()
    for a in _ordenar(achados):
        rotulo = f"[{a.severidade.upper():^7}]"
        if cor:
            rotulo = CORES[a.severidade] + rotulo + RESET
        print(f"{rotulo} {a.modulo:<10} {a.titulo}")
        if a.detalhe:
            print(f"{'':20}{a.detalhe}")
    contagem = Counter(a.severidade for a in achados)
    resumo = ", ".join(f"{contagem[s]} {s}" for s in reversed(SEVERIDADES) if contagem[s])
    print(f"\nTotal: {len(achados)} achado(s)" + (f" ({resumo})" if resumo else ""))


def markdown(alvo: str, achados: list[Achado]) -> str:
    contagem = Counter(a.severidade for a in achados)
    linhas = [
        f"# Relatório de pentest: {alvo}",
        "",
        f"Gerado por **ciby** em {datetime.now():%d/%m/%Y %H:%M}.",
        "",
        "## Resumo",
        "",
        "| Severidade | Quantidade |",
        "|---|---|",
    ]
    linhas += [f"| {s.capitalize()} | {contagem[s]} |" for s in reversed(SEVERIDADES)]
    linhas += ["", "## Achados", "", "| Severidade | Módulo | Achado | Detalhe |", "|---|---|---|---|"]
    for a in _ordenar(achados):
        detalhe = a.detalhe.replace("|", "\\|").replace("\n", " ")
        linhas.append(f"| {a.severidade.capitalize()} | {a.modulo} | {a.titulo.replace('|', chr(92) + '|')} | {detalhe} |")
    linhas += ["", "> Testes automatizados não substituem uma análise manual. "
               "Confirme cada achado antes de reportá-lo.", ""]
    return "\n".join(linhas)


def json_texto(alvo: str, achados: list[Achado]) -> str:
    return json.dumps({
        "alvo": alvo,
        "gerado_em": datetime.now().isoformat(timespec="seconds"),
        "achados": [a.para_dict() for a in _ordenar(achados)],
    }, ensure_ascii=False, indent=2)
