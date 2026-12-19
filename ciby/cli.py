"""Interface de linha de comando do ciby."""

import argparse
import sys
from urllib.parse import urlparse

from . import __version__, cabecalhos, diretorios, painel, portas, relatorio, tls
from .achado import Achado
from .http_util import normalizar_url

AVISO = (
    "AVISO: use o ciby apenas em sistemas que são seus ou que você tem autorização\n"
    "por escrito para testar. Testar sistemas de terceiros sem permissão é crime\n"
    "(no Brasil, Lei 12.737/2012).\n"
)


def _host_de(alvo: str) -> str:
    return urlparse(normalizar_url(alvo)).hostname or alvo


def _porta_tls(alvo: str) -> int:
    p = urlparse(normalizar_url(alvo))
    return p.port or 443


def _rodar(nome: str, funcao, *args, **kwargs) -> list[Achado]:
    print(f"[*] Executando: {nome}...", file=sys.stderr)
    try:
        return funcao(*args, **kwargs)
    except Exception as e:  # um módulo com erro não deve derrubar os outros
        return [Achado(nome, "info", f"Módulo '{nome}' não pôde ser executado", f"{type(e).__name__}: {e}")]


def criar_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ciby",
        description="Ferramenta simples de pentest: portas, cabeçalhos HTTP, TLS e arquivos expostos.",
    )
    p.add_argument("--versao", action="version", version=f"ciby {__version__}")
    sub = p.add_subparsers(dest="comando", required=True)

    def comuns(sp):
        sp.add_argument("--timeout", type=float, default=5.0, help="tempo limite por conexão (s)")
        sp.add_argument("--json", action="store_true", help="imprime o resultado em JSON")
        sp.add_argument("-o", "--saida", help="salva relatório: .html (painel), .md ou .json")
        sp.add_argument("--sem-cor", action="store_true", help="desativa cores no terminal")

    sp = sub.add_parser("portas", help="escaneia portas TCP abertas")
    sp.add_argument("alvo", help="host ou IP (ex.: exemplo.com ou 192.168.0.10)")
    sp.add_argument("-p", "--portas", default="comuns", help="ex.: 22,80,443 ou 1-1024 (padrão: comuns)")
    sp.add_argument("--threads", type=int, default=100)
    comuns(sp)

    sp = sub.add_parser("cabecalhos", help="verifica cabeçalhos de segurança HTTP e cookies")
    sp.add_argument("alvo", help="URL (ex.: https://exemplo.com)")
    comuns(sp)

    sp = sub.add_parser("tls", help="verifica certificado e versões TLS")
    sp.add_argument("alvo", help="host ou URL")
    sp.add_argument("--porta", type=int, help="porta TLS (padrão 443)")
    comuns(sp)

    sp = sub.add_parser("diretorios", help="procura arquivos e pastas sensíveis expostos")
    sp.add_argument("alvo", help="URL base (ex.: https://exemplo.com)")
    sp.add_argument("-w", "--lista", help="arquivo com caminhos, um por linha")
    sp.add_argument("--threads", type=int, default=10)
    sp.add_argument("--atraso", type=float, default=0.0, help="pausa entre requisições (s)")
    comuns(sp)

    sp = sub.add_parser("completo", help="roda todos os módulos")
    sp.add_argument("alvo", help="URL (ex.: https://exemplo.com)")
    sp.add_argument("-p", "--portas", default="comuns")
    sp.add_argument("--threads", type=int, default=50)
    comuns(sp)
    return p


def main(argv=None) -> int:
    args = criar_parser().parse_args(argv)
    print(AVISO, file=sys.stderr)

    alvo = args.alvo
    achados: list[Achado] = []
    try:
        if args.comando == "portas":
            achados = portas.executar(_host_de(alvo), args.portas, args.timeout, args.threads)
        elif args.comando == "cabecalhos":
            achados = cabecalhos.executar(normalizar_url(alvo), args.timeout)
        elif args.comando == "tls":
            achados = tls.executar(_host_de(alvo), args.porta or _porta_tls(alvo), args.timeout)
        elif args.comando == "diretorios":
            lista = diretorios.carregar_lista(args.lista) if args.lista else None
            achados = diretorios.executar(normalizar_url(alvo), lista, args.timeout, args.threads, args.atraso)
        elif args.comando == "completo":
            url = normalizar_url(alvo)
            host = _host_de(alvo)
            achados += _rodar("portas", portas.executar, host, args.portas, min(args.timeout, 2.0), args.threads)
            achados += _rodar("cabecalhos", cabecalhos.executar, url, args.timeout)
            if url.startswith("https://"):
                achados += _rodar("tls", tls.executar, host, _porta_tls(alvo), args.timeout)
            achados += _rodar("diretorios", diretorios.executar, url, None, args.timeout)
    except (OSError, ValueError) as e:
        print(f"Erro: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("\nInterrompido.", file=sys.stderr)
        return 130

    if args.json:
        print(relatorio.json_texto(alvo, achados))
    else:
        relatorio.imprimir(achados, cor=False if args.sem_cor else None)

    if args.saida:
        if args.saida.endswith(".json"):
            conteudo = relatorio.json_texto(alvo, achados)
        elif args.saida.endswith((".html", ".htm")):
            conteudo = painel.gerar(alvo, achados)
        else:
            conteudo = relatorio.markdown(alvo, achados)
        with open(args.saida, "w", encoding="utf-8") as f:
            f.write(conteudo)
        print(f"\nRelatório salvo em {args.saida}", file=sys.stderr)

    return 1 if any(a.peso >= 3 for a in achados) else 0
