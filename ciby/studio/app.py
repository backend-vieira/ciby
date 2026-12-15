"""API do studio (FastAPI). Casca fina sobre o core: toda ação de verdade
continua passando pelo MESMO ``Tool.execute`` que a CLI usa — escopo,
aprovação, rate limit, auditoria, caderno e findings idênticos.

Rodar: ``python -m ciby.cli studio`` (ou ``ciby studio``), que chama
``run_studio()`` abaixo. Por padrão escuta só em 127.0.0.1 — esta ferramenta
executa ações de pentest reais; nunca exponha numa rede sem autenticação.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

try:
    from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
    from fastapi.responses import JSONResponse
    from fastapi.staticfiles import StaticFiles
    from pydantic import BaseModel
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "O studio precisa do extra 'studio' (fastapi + uvicorn). "
        "Instale com: pip install 'ciby[studio]'"
    ) from exc

from ciby.exceptions import CibyError
from ciby.studio import actions
from ciby.studio.state import StudioState

STATIC_DIR = Path(__file__).parent / "static"


# Corpo de POST /api/engagement: a config bruta (YAML/JSON) e se ativa auto-approve
class EngagementIn(BaseModel):
    config: str  # texto YAML ou JSON, igual ao conteúdo de um engagement.yaml
    auto_approve_active: bool = False


# Corpo base com só o alvo — reaproveitado por recon/osint e outras ações simples
class TargetIn(BaseModel):
    target: str


# Corpo de POST /api/actions/recon
class ReconIn(TargetIn):
    pass


# Corpo de POST /api/actions/osint
class OsintIn(TargetIn):
    pass


# Corpo de POST /api/actions/scan (nmap + nuclei, e gobuster se houver wordlist)
class ScanIn(TargetIn):
    top_ports: int = 1000
    severity: str = "low,medium,high,critical"
    wordlist: str = ""
    docker: bool = False
    docker_network: str | None = None


# Corpo de POST /api/actions/exploit/sqli
class ExploitSqliIn(TargetIn):
    data: str = ""
    dump_table: str = ""
    risk_level: int = 1
    level: int = 1
    docker: bool = False
    docker_network: str | None = None


# Corpo de POST /api/actions/exploit/{xss,ssrf}: alvo + nome do parâmetro a testar
class ExploitParamIn(TargetIn):
    param: str


# Corpo de POST /api/actions/postexploit — exige acknowledge_foothold=true
class PostExploitIn(BaseModel):
    host: str
    check: str  # "privesc" | "persistence" | "lateral"
    ssh_user: str = ""
    ssh_key: str = ""
    lateral_targets: str = ""
    acknowledge_foothold: bool = False
    docker: bool = False
    docker_network: str | None = None


# Corpo de POST /api/actions/vuln-scan: produto/versão a buscar na NVD
class VulnScanIn(TargetIn):
    product: str = ""
    version: str = ""


# Corpo de POST /api/report: caminho de saída do relatório
class ReportIn(BaseModel):
    output: str = "report.md"


# Corpo de POST /api/approvals/{id}/decide: aprova ou rejeita uma ação pendente
class ApprovalDecisionIn(BaseModel):
    approved: bool


# Corpo de POST /api/chat: mensagem em linguagem natural pro orquestrador de IA
class ChatIn(BaseModel):
    message: str


def create_app(session_store: Any | None = None) -> "FastAPI":
    """``session_store`` None (padrão) = sessão não persiste entre reinícios
    — é o que os testes usam, pra não ler/gravar o ``~/.ciby/`` de verdade.
    ``run_studio()`` passa um ``SessionStore`` real e restaura a última
    engagement carregada automaticamente."""
    app = FastAPI(title="ciby studio", version="0.1.0")
    state = StudioState(session_store=session_store)
    app.state.ciby = state
    if session_store is not None:
        state.restore_session()

    # Converte qualquer CibyError (escopo, aprovação negada, etc.) em HTTP 400 ao invés de 500
    @app.exception_handler(CibyError)
    async def _ciby_error_handler(request: Request, exc: CibyError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    # Healthcheck simples — usado pelo frontend pra saber se a API está de pé
    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"ok": True}

    # Status atual da engagement carregada (ou {"loaded": False})
    @app.get("/api/engagement")
    def get_engagement() -> dict[str, Any]:
        return state.status()

    # Carrega uma nova engagement a partir da config enviada
    @app.post("/api/engagement")
    def post_engagement(body: EngagementIn) -> dict[str, Any]:
        try:
            return state.load_engagement(
                body.config, auto_approve_active=body.auto_approve_active
            )
        except CibyError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/engagement/config")
    def get_engagement_config() -> dict[str, str]:
        """Devolve o texto da última config carregada — usado pelo
        frontend pra preencher a textarea sozinho ao reabrir a aba/o
        studio, sem precisar colar de novo."""
        return {"config": state.last_config_text or ""}

    @app.delete("/api/engagement")
    def delete_engagement() -> dict[str, bool]:
        """Esquece a engagement carregada e a sessão salva em disco —
        'começar do zero' de propósito, em vez de restaurar sozinho na
        próxima vez."""
        from ciby.tools import REGISTRY as NATIVE_REGISTRY

        state.engagement = None
        state.last_config_text = None
        state.registry = dict(NATIVE_REGISTRY)
        if state.session_store is not None:
            state.session_store.clear()
        return {"ok": True}

    # Dispara fn em background via JobRunner e devolve o id pro cliente acompanhar pelo WS
    def _job(name: str, fn) -> dict[str, str]:
        job_id = state.jobs.submit(name, fn)
        return {"job_id": job_id}

    # Fase de reconhecimento em background
    @app.post("/api/actions/recon")
    def post_recon(body: ReconIn) -> dict[str, str]:
        eng = state.require_engagement()
        return _job("recon", lambda: actions.recon(eng, body.target))

    # Fase de OSINT em background
    @app.post("/api/actions/osint")
    def post_osint(body: OsintIn) -> dict[str, str]:
        eng = state.require_engagement()
        return _job("osint", lambda: actions.osint(eng, body.target))

    # Fase de varredura (nmap/nuclei/gobuster) em background
    @app.post("/api/actions/scan")
    def post_scan(body: ScanIn) -> dict[str, str]:
        eng = state.require_engagement()
        return _job("scan", lambda: actions.scan(
            eng, body.target, top_ports=body.top_ports, severity=body.severity,
            wordlist=body.wordlist, docker=body.docker,
            docker_network=body.docker_network,
        ))

    # Exploração de SQL injection via sqlmap em background
    @app.post("/api/actions/exploit/sqli")
    def post_exploit_sqli(body: ExploitSqliIn) -> dict[str, str]:
        eng = state.require_engagement()
        return _job("exploit_sqli", lambda: actions.exploit_sqli(
            eng, body.target, data=body.data, dump_table=body.dump_table,
            risk_level=body.risk_level, level=body.level, docker=body.docker,
            docker_network=body.docker_network,
        ))

    # Exploração de XSS refletido em background
    @app.post("/api/actions/exploit/xss")
    def post_exploit_xss(body: ExploitParamIn) -> dict[str, str]:
        eng = state.require_engagement()
        return _job("exploit_xss", lambda: actions.exploit_xss(
            eng, body.target, param=body.param,
        ))

    # Exploração de SSRF em background
    @app.post("/api/actions/exploit/ssrf")
    def post_exploit_ssrf(body: ExploitParamIn) -> dict[str, str]:
        eng = state.require_engagement()
        return _job("exploit_ssrf", lambda: actions.exploit_ssrf(
            eng, body.target, param=body.param,
        ))

    # Pós-exploração em background — exige confirmação explícita de foothold
    @app.post("/api/actions/postexploit")
    def post_postexploit(body: PostExploitIn) -> dict[str, str]:
        if not body.acknowledge_foothold:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Pós-exploração opera sobre um host JÁ COMPROMETIDO. "
                    "Envie acknowledge_foothold=true confirmando autorização "
                    "e acesso legítimo prévio a este host."
                ),
            )
        eng = state.require_engagement()
        return _job("postexploit", lambda: actions.postexploit(
            eng, body.host, check=body.check, ssh_user=body.ssh_user,
            ssh_key=body.ssh_key, lateral_targets=body.lateral_targets,
            docker=body.docker, docker_network=body.docker_network,
        ))

    # Busca de CVEs (NVD) em background
    @app.post("/api/actions/vuln-scan")
    def post_vuln_scan(body: VulnScanIn) -> dict[str, str]:
        eng = state.require_engagement()
        return _job("vuln_scan", lambda: actions.vuln_scan(
            eng, body.target, product=body.product, version=body.version,
        ))

    # Geração do relatório final em background
    @app.post("/api/report")
    def post_report(body: ReportIn) -> dict[str, str]:
        eng = state.require_engagement()
        return _job("report", lambda: actions.report(eng, body.output))

    # Lista os achados registrados na engagement atual
    @app.get("/api/findings")
    def get_findings() -> list[dict[str, Any]]:
        eng = state.require_engagement()
        if eng.findings is None:
            return []
        return [
            {
                "id": f.id, "title": f.title, "severity": f.severity.value,
                "target": f.target, "description": f.description,
                "evidence": f.evidence, "recommendation": f.recommendation,
                "cvss": f.cvss, "cwe": f.cwe, "status": f.status,
            }
            for f in eng.findings.list()
        ]

    # Devolve o caderno de bordo da engagement (Markdown) pra exibir no frontend
    @app.get("/api/notebook")
    def get_notebook() -> dict[str, str]:
        eng = state.require_engagement()
        if eng.notebook is None:
            return {"markdown": ""}
        return {"markdown": Path(eng.notebook.path).read_text(encoding="utf-8")}

    # Lista as aprovações pendentes (ações que travaram esperando decisão humana)
    @app.get("/api/approvals")
    def get_approvals() -> list[dict[str, Any]]:
        return state.approval_queue.list_pending()

    # Aprova ou rejeita uma ação pendente pelo id
    @app.post("/api/approvals/{approval_id}/decide")
    def post_decide(approval_id: str, body: ApprovalDecisionIn) -> dict[str, bool]:
        ok = state.approval_queue.decide(approval_id, body.approved)
        if not ok:
            raise HTTPException(status_code=404, detail="Aprovação não encontrada (já decidida?).")
        return {"ok": True}

    @app.get("/api/tools")
    def get_tools() -> list[dict[str, Any]]:
        """Nativas + plugins (entry points / plugins_dir) — ver ciby/plugins.py.
        Uma ferramenta nova fica disponível aqui (e em /api/actions/tool/{name})
        sem precisar editar o studio."""
        return [
            {"name": t.name, "risk": t.risk.value, "noise": t.noise.value,
             "description": t.description}
            for t in sorted(state.registry.values(), key=lambda t: t.name)
        ]

    @app.post("/api/actions/tool/{name}")
    def post_tool(name: str, body: dict[str, Any]) -> dict[str, str]:
        """Roda qualquer ferramenta do registro ativo (nativa ou de plugin)
        pelo nome — mesmos guardrails, mesma fila de aprovação."""
        eng = state.require_engagement()
        tool = state.require_tool(name)
        target = body.get("target", "")
        params = {k: v for k, v in body.items() if k != "target"}

        # Roda a ferramenta escolhida e empacota o resultado como dict
        def _run() -> dict[str, Any]:
            res = tool.execute(eng, target, **params)
            return {"ok": res.ok, "data": res.data, "error": res.error}

        return _job(f"tool:{name}", _run)

    # Envia a mensagem pro orquestrador de IA, que decide quais ferramentas rodar
    @app.post("/api/chat")
    def post_chat(body: ChatIn) -> dict[str, str]:
        eng = state.require_engagement()

        # Monta o orquestrador e processa a mensagem do usuário
        def _run() -> str:
            from ciby.engine.orchestrator import Orchestrator

            orch = Orchestrator(eng, state.registry, model=state.model)
            return orch.run(body.message)

        return _job("chat", _run)

    # Canal WebSocket que empurra os eventos do EventBus pro frontend em tempo real
    @app.websocket("/ws/events")
    async def ws_events(ws: WebSocket) -> None:
        await ws.accept()
        sid, q = state.events.subscribe()
        try:
            loop = asyncio.get_event_loop()
            while True:
                ev = await loop.run_in_executor(None, q.get)
                await ws.send_text(json.dumps({"kind": ev.kind, **ev.data}, ensure_ascii=False, default=str))
        except WebSocketDisconnect:
            pass
        finally:
            state.events.unsubscribe(sid)

    if STATIC_DIR.exists():
        app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True), name="static")

    return app


# Sobe o servidor do studio (uvicorn), restaurando a sessão salva se houver
def run_studio(host: str = "127.0.0.1", port: int = 8765) -> None:
    import uvicorn

    from ciby.studio.session import SessionStore

    if host not in ("127.0.0.1", "localhost", "::1"):
        print(
            "[aviso] rodando o studio fora de localhost — esta ferramenta "
            "executa ações de pentest reais sem autenticação própria. Use "
            "um proxy com autenticação/TLS, ou uma VPN, antes de expor isso."
        )
    uvicorn.run(create_app(session_store=SessionStore()), host=host, port=port)
