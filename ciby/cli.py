"""CLI do ciby.

Comandos:
  ciby scope-check   -c eng.yaml <alvo>      # testa se um alvo está no escopo
  ciby recon         -c eng.yaml <alvo>      # roda as ferramentas de recon
  ciby verify-audit  -c eng.yaml             # revalida a cadeia de auditoria
  ciby run           -c eng.yaml "objetivo"  # loop de IA (precisa da SDK anthropic)

Flags globais:
  --dry-run   : nada é executado; toda ação é negada no gate (só auditada)
  --yes       : auto-aprova ações ativas (use com cautela; passivas já são auto)
"""

from __future__ import annotations

import argparse
import json
import sys

from ciby.approval import ApprovalPolicy, Risk, cli_prompt, deny_all
from ciby.config import load_config
from ciby.engagement import Authorization, Engagement
from ciby.exceptions import ApprovalDenied, CibyError, ScopeViolation
from ciby.findings import Finding, FindingsStore, Severity
from ciby.report import write_report
from ciby.tools import OSINT_TOOLS, RECON_TOOLS, REGISTRY
from ciby.tools.external import GobusterDir, NmapScan, NucleiScan


# Garante que -c/--config foi passado antes de qualquer comando que precise dele
def _require_config(args) -> None:
    if not getattr(args, "config", None):
        raise CibyError("Este comando exige -c/--config (arquivo de engagement).")


# Carrega a config e monta a Engagement com a política de aprovação certa
# (--dry-run nega tudo só auditando, --yes auto-aprova ações ativas, padrão pede confirmação na CLI)
def _build_engagement(args) -> Engagement:
    _require_config(args)
    config = load_config(args.config)
    if args.dry_run:
        pol = ApprovalPolicy(callback=deny_all, dry_run=True)
    elif args.yes:
        pol = ApprovalPolicy(
            callback=cli_prompt,
            auto_approve=frozenset({Risk.PASSIVE, Risk.ACTIVE}),
        )
    else:
        pol = ApprovalPolicy(callback=cli_prompt)
    return Engagement.from_config(config, approvals=pol)


# Comando 'scope-check': só testa se um alvo está dentro do escopo, sem rodar nada
def cmd_scope_check(args) -> int:
    eng = _build_engagement(args)
    ok = eng.scope.is_in_scope(args.target)
    status = "EM ESCOPO" if ok else "FORA DE ESCOPO"
    print(f"{args.target} → {status}")
    return 0 if ok else 2


# Roda uma lista de ferramentas no mesmo alvo e imprime os resultados como JSON
def _run_tools(eng, tools, target) -> int:
    results = {}
    for tool in tools:
        try:
            res = tool.execute(eng, target)
            results[tool.name] = {"ok": res.ok, "data": res.data, "error": res.error}
        except ScopeViolation as exc:
            print(f"[recusado] {exc}", file=sys.stderr)
            return 2
        except ApprovalDenied as exc:
            results[tool.name] = {"ok": False, "error": f"não aprovado: {exc}"}
    print(json.dumps(results, indent=2, ensure_ascii=False))
    return 0


# Comando 'recon': roda as ferramentas de reconhecimento no alvo
def cmd_recon(args) -> int:
    return _run_tools(_build_engagement(args), RECON_TOOLS, args.target)


# Comando 'osint': roda as ferramentas de OSINT restritas ao domínio do alvo
def cmd_osint(args) -> int:
    return _run_tools(_build_engagement(args), OSINT_TOOLS, args.target)


def _docker_runner(args):
    """Monta o runner Docker se --docker foi passado; senão None (host direto)."""
    if not getattr(args, "docker", False):
        return None
    from ciby.tools.external import make_docker_runner

    return make_docker_runner(network=getattr(args, "docker_network", None))


# Comando 'scan': roda nmap + nuclei (e gobuster se houver wordlist), registrando findings
def cmd_scan(args) -> int:
    eng = _build_engagement(args)
    # eng.findings já vem pronto de _build_engagement (Engagement.from_config)
    runner = _docker_runner(args)
    jobs: list[tuple] = [
        (NmapScan(runner=runner), {"top_ports": args.top_ports}),
        (NucleiScan(runner=runner), {"severity": args.severity}),
    ]
    if args.wordlist:
        jobs.append((GobusterDir(runner=runner), {"wordlist": args.wordlist}))

    results = {}
    for tool, params in jobs:
        try:
            res = tool.execute(eng, args.target, **params)
            results[tool.name] = {"ok": res.ok, "data": res.data, "error": res.error}
        except ScopeViolation as exc:
            print(f"[recusado] {exc}", file=sys.stderr)
            return 2
        except ApprovalDenied as exc:
            results[tool.name] = {"ok": False, "error": f"não aprovado: {exc}"}
    print(json.dumps(results, indent=2, ensure_ascii=False))
    return 0


def _require_exploit_confirm(args) -> bool:
    """Trava de CLI (camada extra, além do gate de aprovação humana)."""
    if not args.confirm:
        print(
            "[recusado] Esta é uma ação de EXPLORAÇÃO ATIVA (injeta payloads "
            "reais no alvo). Confirme que tem autorização explícita para "
            "exploração (não só detecção) com --confirm.",
            file=sys.stderr,
        )
        return False
    return True


# Comando 'exploit-sqli': EXPLORAÇÃO ATIVA de SQLi via sqlmap; exige --confirm + aprovação
def cmd_exploit_sqli(args) -> int:
    from ciby.tools.exploit import SqlmapScan

    if not _require_exploit_confirm(args):
        return 2

    eng = _build_engagement(args)
    # eng.findings já vem pronto de _build_engagement
    try:
        res = SqlmapScan(runner=_docker_runner(args)).execute(
            eng, args.target,
            data=args.data or "",
            dump_table=args.dump_table or "",
            risk_level=args.risk_level,
            level=args.level,
        )
    except ScopeViolation as exc:
        print(f"[recusado] {exc}", file=sys.stderr)
        return 2
    except ApprovalDenied as exc:
        print(f"[não aprovado] {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"ok": res.ok, "data": res.data, "error": res.error},
                     indent=2, ensure_ascii=False))
    return 0


# Comando 'exploit-xss': EXPLORAÇÃO ATIVA de XSS refletido; exige --confirm + aprovação
def cmd_exploit_xss(args) -> int:
    from ciby.tools.exploit import XSSProbe

    if not _require_exploit_confirm(args):
        return 2
    eng = _build_engagement(args)
    # eng.findings já vem pronto de _build_engagement
    try:
        res = XSSProbe().execute(eng, args.target, param=args.param)
    except ScopeViolation as exc:
        print(f"[recusado] {exc}", file=sys.stderr)
        return 2
    except ApprovalDenied as exc:
        print(f"[não aprovado] {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"ok": res.ok, "data": res.data, "error": res.error},
                     indent=2, ensure_ascii=False))
    return 0


# Comando 'exploit-ssrf': EXPLORAÇÃO ATIVA de SSRF; exige --confirm + aprovação
def cmd_exploit_ssrf(args) -> int:
    from ciby.tools.exploit import SSRFProbe

    if not _require_exploit_confirm(args):
        return 2
    eng = _build_engagement(args)
    # eng.findings já vem pronto de _build_engagement
    try:
        res = SSRFProbe().execute(eng, args.target, param=args.param)
    except ScopeViolation as exc:
        print(f"[recusado] {exc}", file=sys.stderr)
        return 2
    except ApprovalDenied as exc:
        print(f"[não aprovado] {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"ok": res.ok, "data": res.data, "error": res.error},
                     indent=2, ensure_ascii=False))
    return 0


# Comando 'postexploit': PÓS-EXPLORAÇÃO num host já comprometido; exige --confirm +
# --acknowledge-foothold + aprovação humana
def cmd_postexploit(args) -> int:
    from ciby.tools.postexploit import PostExploitProbe

    if not _require_exploit_confirm(args):
        return 2
    if not args.acknowledge_foothold:
        print(
            "[recusado] Pós-exploração opera sobre um host JÁ COMPROMETIDO "
            "(foothold). Confirme com --acknowledge-foothold que este host "
            "está dentro do escopo/ROE para teste de pós-exploração e que "
            "você obteve acesso a ele legitimamente (exploração anterior ou "
            "credencial de teste 'assumed breach' fornecida pelo cliente).",
            file=sys.stderr,
        )
        return 2

    eng = _build_engagement(args)
    # eng.findings já vem pronto de _build_engagement
    try:
        res = PostExploitProbe(runner=_docker_runner(args)).execute(
            eng, args.host,
            check=args.check, ssh_user=args.ssh_user, ssh_key=args.ssh_key or "",
            lateral_targets=args.lateral_targets or "",
        )
    except ScopeViolation as exc:
        print(f"[recusado] {exc}", file=sys.stderr)
        return 2
    except ApprovalDenied as exc:
        print(f"[não aprovado] {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"ok": res.ok, "data": res.data, "error": res.error},
                     indent=2, ensure_ascii=False))
    return 0


# Comando 'vuln-scan': correlaciona produto+versão com CVEs conhecidas via NVD
def cmd_vuln_scan(args) -> int:
    import os

    from ciby.tools.vulnscan import CVELookup, NVDProvider

    eng = _build_engagement(args)
    # eng.findings já vem pronto de _build_engagement
    provider = NVDProvider(api_key=os.environ.get("CIBY_NVD_API_KEY"))
    tool = CVELookup(provider=provider)
    try:
        res = tool.execute(eng, args.target, product=args.product, version=args.version)
    except ScopeViolation as exc:
        print(f"[recusado] {exc}", file=sys.stderr)
        return 2
    except ApprovalDenied as exc:
        print(f"[não aprovado] {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"ok": res.ok, "data": res.data, "error": res.error},
                     indent=2, ensure_ascii=False))
    return 0


# Comando 'verify-audit': revalida a cadeia de hashes do log de auditoria
def cmd_verify_audit(args) -> int:
    eng = _build_engagement(args)
    ok = eng.audit.verify()
    print("Auditoria integra: OK" if ok else "AUDITORIA ADULTERADA!")
    return 0 if ok else 3


# Abre o FindingsStore da engagement, a partir do caminho configurado em findings_db
def _store(args) -> FindingsStore:
    _require_config(args)
    config = load_config(args.config)
    name = config.get("name", "engagement")
    path = config.get("findings_db", f"findings/{name}.db")
    return FindingsStore(path)


# Comando 'findings-add': registra manualmente um finding no banco da engagement
def cmd_findings_add(args) -> int:
    store = _store(args)
    fid = store.add(
        Finding(
            title=args.title,
            severity=Severity(args.severity),
            target=args.target,
            description=args.description or "",
            evidence=args.evidence or "",
            recommendation=args.recommendation or "",
            cvss=args.cvss,
            cwe=args.cwe or "",
        )
    )
    print(f"finding #{fid} registrado.")
    return 0


# Comando 'findings-list': lista os findings registrados e a contagem por severidade
def cmd_findings_list(args) -> int:
    store = _store(args)
    for f in store.list():
        cvss = f" CVSS {f.cvss}" if f.cvss is not None else ""
        print(f"#{f.id} [{f.severity.value}{cvss}] {f.title} — {f.target} ({f.status})")
    counts = store.counts()
    print("---", ", ".join(f"{k}:{v}" for k, v in counts.items() if v))
    return 0


# Comando 'report': gera o relatório Markdown final a partir dos findings registrados
def cmd_report(args) -> int:
    _require_config(args)
    config = load_config(args.config)
    name = config.get("name", "engagement")
    auth = Authorization(**(config.get("authorization", {}) or {}))
    out = write_report(
        args.output,
        engagement_name=name,
        authorization=auth,
        store=_store(args),
    )
    print(f"relatório gerado: {out}")
    return 0


def _nlm_client(args):
    """Monta o cliente: usa CIBY_NLM_TOKEN se houver, senão o token salvo."""
    import os

    from ciby.integrations.notebooklm import NotebookLMClient

    token = os.environ.get("CIBY_NLM_TOKEN")
    if not token:
        from ciby.integrations.nlm_auth import DEFAULT_TOKEN_PATH, get_access_token

        token = get_access_token(getattr(args, "token_file", None) or DEFAULT_TOKEN_PATH)
    return NotebookLMClient(token)


# Comando 'nlm-login': faz o fluxo OAuth do NotebookLM uma vez e salva o token
def cmd_nlm_login(args) -> int:
    from ciby.integrations.nlm_auth import DEFAULT_TOKEN_PATH, login

    path = login(args.client_secrets, args.token_file or DEFAULT_TOKEN_PATH)
    print(f"login concluído. Token salvo em {path}")
    return 0


# Comando 'nlm-list': lista os notebooks do NotebookLM do usuário autenticado
def cmd_nlm_list(args) -> int:
    print(json.dumps(_nlm_client(args).list_notebooks(), indent=2, ensure_ascii=False))
    return 0


# Comando 'nlm-sources': lista as fontes já adicionadas a um notebook
def cmd_nlm_sources(args) -> int:
    srcs = _nlm_client(args).list_sources(args.notebook_id)
    print(json.dumps(srcs, indent=2, ensure_ascii=False))
    return 0


# Comando 'nlm-push-report': adiciona uma URL (ex.: relatório publicado) como fonte do notebook
def cmd_nlm_push_report(args) -> int:
    out = _nlm_client(args).add_web_source(args.notebook_id, args.url)
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


def _active_registry(config: dict):
    """Registro nativo + plugins (entry points e/ou pasta configurada) —
    ver ciby/plugins.py. É isto que CLI/studio/IA usam no lugar de
    ``ciby.tools.REGISTRY`` direto, para uma ferramenta nova entrar sem
    editar nenhum arquivo do core."""
    from ciby.plugins import build_registry, resolve_plugins_dir

    return build_registry(plugins_dir=resolve_plugins_dir(config))


# Comando 'run': dispara o loop de IA (Orchestrator) para um objetivo em linguagem natural
def cmd_run(args) -> int:
    from ciby.engine.orchestrator import Orchestrator

    eng = _build_engagement(args)
    config = load_config(args.config)
    model = config.get("model") or "claude-opus-4-8"
    orch = Orchestrator(eng, _active_registry(config), model=model)
    print(orch.run(args.objective))
    return 0


# Comando 'tools-list': lista as ferramentas disponíveis no registro ativo (nativas + plugins)
def cmd_tools_list(args) -> int:
    config = load_config(args.config) if getattr(args, "config", None) else {}
    registry = _active_registry(config)
    for name in sorted(registry):
        tool = registry[name]
        print(f"{name}\trisco={tool.risk.value}\truído={tool.noise.value}\t{tool.description}")
    return 0


# Comando 'tool-run': roda qualquer ferramenta do registro pelo nome, com --param chave=valor
def cmd_tool_run(args) -> int:
    eng = _build_engagement(args)
    config = load_config(args.config)
    registry = _active_registry(config)
    tool = registry.get(args.tool)
    if tool is None:
        print(
            f"[erro] ferramenta '{args.tool}' não encontrada. "
            "Use 'ciby tools-list' para ver as disponíveis (nativas + plugins).",
            file=sys.stderr,
        )
        return 2
    params = {}
    for item in args.param or []:
        if "=" not in item:
            print(f"[erro] --param inválido (use chave=valor): {item}", file=sys.stderr)
            return 2
        key, _, value = item.partition("=")
        params[key] = value
    try:
        res = tool.execute(eng, args.target, **params)
    except ScopeViolation as exc:
        print(f"[recusado] {exc}", file=sys.stderr)
        return 2
    except ApprovalDenied as exc:
        print(f"[não aprovado] {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"ok": res.ok, "data": res.data, "error": res.error},
                     indent=2, ensure_ascii=False))
    return 0


# Comando 'studio': sobe o painel web local (FastAPI/uvicorn)
def cmd_studio(args) -> int:
    try:
        from ciby.studio.app import run_studio
    except ImportError as exc:
        raise CibyError(
            "O studio precisa do extra 'studio' (fastapi + uvicorn). "
            "Instale com: pip install 'ciby[studio]'"
        ) from exc
    run_studio(host=args.host, port=args.port)
    return 0


# Monta o parser argparse com todos os subcomandos e suas flags
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ciby", description="IA de segurança ofensiva (pentest autorizado)")
    p.add_argument("-c", "--config", help="arquivo de engagement (yaml/json)")
    p.add_argument("--dry-run", action="store_true", help="não executa nada; só audita")
    p.add_argument("--yes", action="store_true", help="auto-aprova ações ativas")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("scope-check", help="testa se um alvo está no escopo")
    sp.add_argument("target")
    sp.set_defaults(func=cmd_scope_check)

    sp = sub.add_parser("recon", help="roda as ferramentas de recon no alvo")
    sp.add_argument("target")
    sp.set_defaults(func=cmd_recon)

    sp = sub.add_parser("osint", help="OSINT restrito ao escopo (subdomínios, vazamentos do domínio)")
    sp.add_argument("target")
    sp.set_defaults(func=cmd_osint)

    sp = sub.add_parser("scan", help="scanners de pentest (nmap + nuclei); registra findings")
    sp.add_argument("target")
    sp.add_argument("--top-ports", type=int, default=1000, help="nmap: nº de portas (padrão 1000)")
    sp.add_argument("--severity", default="low,medium,high,critical", help="nuclei: severidades")
    sp.add_argument("--wordlist", help="ativa gobuster dir com esta wordlist")
    sp.add_argument("--docker", action="store_true", help="roda os scanners isolados em container Docker")
    sp.add_argument("--docker-network", help="rede Docker a usar (padrão: a rede padrão do Docker)")
    sp.set_defaults(func=cmd_scan)

    sp = sub.add_parser("exploit-sqli", help="EXPLORAÇÃO ATIVA de SQLi (sqlmap); sempre pede aprovação humana")
    sp.add_argument("target")
    sp.add_argument("--data", default="", help="corpo POST (ex.: 'user=a&pass=b')")
    sp.add_argument("--dump-table", help="extrai dados desta tabela (op-in explícito)")
    sp.add_argument("--risk-level", type=int, default=1, help="1-2, capado (padrão 1)")
    sp.add_argument("--level", type=int, default=1, help="1-3, capado (padrão 1)")
    sp.add_argument("--confirm", action="store_true",
                    help="confirma que você tem autorização para EXPLORAÇÃO ativa")
    sp.add_argument("--docker", action="store_true", help="roda o sqlmap isolado em container Docker")
    sp.add_argument("--docker-network", help="rede Docker a usar (padrão: a rede padrão do Docker)")
    sp.set_defaults(func=cmd_exploit_sqli)

    sp = sub.add_parser("exploit-xss", help="EXPLORAÇÃO ATIVA de XSS refletido; sempre pede aprovação humana")
    sp.add_argument("target", help="URL com o parâmetro a testar (ex.: https://site/busca?q=x)")
    sp.add_argument("--param", required=True, help="nome do parâmetro GET a injetar")
    sp.add_argument("--confirm", action="store_true",
                    help="confirma que você tem autorização para EXPLORAÇÃO ativa")
    sp.set_defaults(func=cmd_exploit_xss)

    sp = sub.add_parser("exploit-ssrf", help="EXPLORAÇÃO ATIVA de SSRF; sempre pede aprovação humana")
    sp.add_argument("target", help="URL com o parâmetro a testar (ex.: https://site/fetch?url=x)")
    sp.add_argument("--param", required=True, help="nome do parâmetro a substituir por alvos internos")
    sp.add_argument("--confirm", action="store_true",
                    help="confirma que você tem autorização para EXPLORAÇÃO ativa")
    sp.set_defaults(func=cmd_exploit_ssrf)

    sp = sub.add_parser(
        "postexploit",
        help="PÓS-EXPLORAÇÃO (assumed breach) via SSH num foothold já obtido; "
             "sempre pede --confirm, --acknowledge-foothold e aprovação humana",
    )
    sp.add_argument("host", help="host do foothold já comprometido (deve estar no escopo)")
    sp.add_argument("--check", required=True, choices=["privesc", "persistence", "lateral"],
                    help="qual checagem rodar (comandos fixos, somente-leitura)")
    sp.add_argument("--ssh-user", required=True, dest="ssh_user")
    sp.add_argument("--ssh-key", dest="ssh_key", help="caminho da chave privada SSH")
    sp.add_argument("--lateral-targets", dest="lateral_targets",
                    help="para --check lateral: 'host:porta,host:porta' (cada um validado no escopo)")
    sp.add_argument("--confirm", action="store_true",
                    help="confirma que você tem autorização para EXPLORAÇÃO ativa")
    sp.add_argument("--acknowledge-foothold", action="store_true",
                    help="confirma que este host já está comprometido legitimamente e está no ROE")
    sp.add_argument("--docker", action="store_true", help="roda o ssh isolado em container Docker")
    sp.add_argument("--docker-network", help="rede Docker a usar")
    sp.set_defaults(func=cmd_postexploit)

    sp = sub.add_parser("vuln-scan", help="correlaciona serviço (produto+versão) com CVEs via NVD")
    sp.add_argument("target")
    sp.add_argument("--product", required=True, help="ex.: nginx, openssh, apache")
    sp.add_argument("--version", default="", help="ex.: 1.24")
    sp.set_defaults(func=cmd_vuln_scan)

    sp = sub.add_parser("verify-audit", help="revalida a cadeia de auditoria")
    sp.set_defaults(func=cmd_verify_audit)

    sp = sub.add_parser("run", help="loop de IA para um objetivo")
    sp.add_argument("objective")
    sp.set_defaults(func=cmd_run)

    sp = sub.add_parser("findings-add", help="registra um finding")
    sp.add_argument("--title", required=True)
    sp.add_argument(
        "--severity", required=True,
        choices=[s.value for s in Severity],
    )
    sp.add_argument("--target", required=True)
    sp.add_argument("--description")
    sp.add_argument("--evidence")
    sp.add_argument("--recommendation")
    sp.add_argument("--cvss", type=float)
    sp.add_argument("--cwe")
    sp.set_defaults(func=cmd_findings_add)

    sp = sub.add_parser("findings-list", help="lista os findings da engagement")
    sp.set_defaults(func=cmd_findings_list)

    sp = sub.add_parser("report", help="gera o relatório em Markdown")
    sp.add_argument("-o", "--output", default="report.md")
    sp.set_defaults(func=cmd_report)

    # NotebookLM (não precisa de -c). Faça 'nlm-login' uma vez; depois o token
    # salvo é usado automaticamente (ou defina CIBY_NLM_TOKEN).
    sp = sub.add_parser("nlm-login", help="autoriza o acesso ao NotebookLM (OAuth, uma vez)")
    sp.add_argument("--client-secrets", required=True,
                    help="client_secrets.json do Google Cloud (OAuth Desktop app)")
    sp.add_argument("--token-file", help="onde salvar o token (padrão ~/.ciby/nlm_token.json)")
    sp.set_defaults(func=cmd_nlm_login)

    sp = sub.add_parser("nlm-list", help="lista seus notebooks do NotebookLM")
    sp.add_argument("--token-file")
    sp.set_defaults(func=cmd_nlm_list)

    sp = sub.add_parser("nlm-sources", help="lista as fontes de um notebook")
    sp.add_argument("notebook_id")
    sp.add_argument("--token-file")
    sp.set_defaults(func=cmd_nlm_sources)

    sp = sub.add_parser("nlm-push-report", help="adiciona uma URL como fonte do notebook")
    sp.add_argument("notebook_id")
    sp.add_argument("url")
    sp.add_argument("--token-file")
    sp.set_defaults(func=cmd_nlm_push_report)

    sp = sub.add_parser(
        "studio",
        help="abre o painel web local (dashboard) — carregue a engagement por lá, não por -c",
    )
    sp.add_argument("--host", default="127.0.0.1",
                    help="endereço de escuta (padrão: 127.0.0.1 — não exponha em rede sem autenticação)")
    sp.add_argument("--port", type=int, default=8765)
    sp.set_defaults(func=cmd_studio)

    sp = sub.add_parser(
        "tools-list",
        help="lista as ferramentas disponíveis (nativas + plugins via entry points/plugins_dir)",
    )
    sp.set_defaults(func=cmd_tools_list)

    sp = sub.add_parser(
        "tool-run",
        help="roda qualquer ferramenta registrada pelo nome (inclusive de plugins) pelos mesmos guardrails",
    )
    sp.add_argument("tool", help="nome da ferramenta (ver 'ciby tools-list')")
    sp.add_argument("target")
    sp.add_argument("--param", action="append", help="chave=valor; pode repetir")
    sp.set_defaults(func=cmd_tool_run)
    return p


# Ponto de entrada da CLI: parseia os argumentos e despacha pro comando escolhido
def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except CibyError as exc:
        print(f"[erro] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
