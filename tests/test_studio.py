"""Testes do studio: EventBus, fila de aprovação e a API (via TestClient).

Os testes de API usam ``dns_lookup`` (passivo, Python puro, sem rede externa
de verdade além de resolução DNS local) e um alvo fora de escopo para não
depender de rede no ambiente de CI; a fila de aprovação é testada
isoladamente com threads, sem precisar de rede nem de FastAPI.
"""

from __future__ import annotations

import threading
import time
import unittest

from ciby.approval import ApprovalRequest, Risk
from ciby.events import EventBus


class TestEventBus(unittest.TestCase):
    def test_subscribe_receives_published_event(self):
        bus = EventBus()
        _sid, q = bus.subscribe()
        bus.publish("step_started", tool="dns_lookup", target="example.com")
        ev = q.get(timeout=1)
        self.assertEqual(ev.kind, "step_started")
        self.assertEqual(ev.data["tool"], "dns_lookup")

    def test_unsubscribed_queue_gets_nothing(self):
        bus = EventBus()
        sid, q = bus.subscribe()
        bus.unsubscribe(sid)
        bus.publish("x")
        self.assertTrue(q.empty())

    def test_multiple_subscribers_each_get_the_event(self):
        bus = EventBus()
        _, q1 = bus.subscribe()
        _, q2 = bus.subscribe()
        bus.publish("alert", tool="t", target="x")
        self.assertEqual(q1.get(timeout=1).kind, "alert")
        self.assertEqual(q2.get(timeout=1).kind, "alert")


class TestPendingApprovalQueue(unittest.TestCase):
    def test_callback_blocks_until_decided(self):
        from ciby.studio.approvals import PendingApprovalQueue

        bus = EventBus()
        queue_ = PendingApprovalQueue(bus)
        req = ApprovalRequest(
            tool="port_scan", target="example.com", risk=Risk.ACTIVE,
            description="scan", params={},
        )
        result: dict = {}

        def _call():
            result["decision"] = queue_.callback(req)

        t = threading.Thread(target=_call)
        t.start()
        # dá tempo do pedido ser publicado e aparecer na lista
        for _ in range(50):
            pending = queue_.list_pending()
            if pending:
                break
            time.sleep(0.02)
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["tool"], "port_scan")

        ok = queue_.decide(pending[0]["id"], True)
        self.assertTrue(ok)
        t.join(timeout=1)
        self.assertEqual(result["decision"], True)
        self.assertEqual(queue_.list_pending(), [])

    def test_decide_unknown_id_returns_false(self):
        from ciby.studio.approvals import PendingApprovalQueue

        queue_ = PendingApprovalQueue(EventBus())
        self.assertFalse(queue_.decide("não-existe", True))

    def test_denied_decision_is_propagated(self):
        from ciby.studio.approvals import PendingApprovalQueue

        bus = EventBus()
        queue_ = PendingApprovalQueue(bus)
        req = ApprovalRequest(
            tool="x", target="y", risk=Risk.ACTIVE, description="", params={},
        )
        result: dict = {}

        def _call():
            result["decision"] = queue_.callback(req)

        t = threading.Thread(target=_call)
        t.start()
        for _ in range(50):
            pending = queue_.list_pending()
            if pending:
                break
            time.sleep(0.02)
        queue_.decide(pending[0]["id"], False)
        t.join(timeout=1)
        self.assertFalse(result["decision"])


class TestStudioAPI(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient

        from ciby.studio.app import create_app

        self.app = create_app()
        self.client = TestClient(self.app)

    def _config(self, tmp_path) -> str:
        return f"""
name: t1
scope:
  domains: [example.com]
authorization:
  authorized: true
  client: Acme
  reference: ROE-1
notebook: "{tmp_path}/caderno.md"
findings_db: "{tmp_path}/findings.db"
audit_log: "{tmp_path}/audit.jsonl"
auto_approve: [passive, active]
"""

    def test_health(self):
        r = self.client.get("/api/health")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["ok"])

    def test_status_before_loading_is_not_loaded(self):
        r = self.client.get("/api/engagement")
        self.assertEqual(r.json(), {"loaded": False})

    def test_action_without_engagement_is_400(self):
        r = self.client.post("/api/actions/recon", json={"target": "example.com"})
        self.assertEqual(r.status_code, 400)

    def test_load_engagement_then_status(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            r = self.client.post("/api/engagement", json={"config": self._config(tmp)})
            self.assertEqual(r.status_code, 200)
            body = r.json()
            self.assertTrue(body["loaded"])
            self.assertEqual(body["name"], "t1")
            self.assertTrue(body["has_findings_db"])
            self.assertTrue(body["has_notebook"])

    def test_scope_violation_surfaces_from_job(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            self.client.post("/api/engagement", json={"config": self._config(tmp)})
            sid, q = self.app.state.ciby.events.subscribe()
            try:
                r = self.client.post("/api/actions/recon", json={"target": "fora-de-escopo.test"})
                self.assertEqual(r.status_code, 200)
                job_id = r.json()["job_id"]

                ev = None
                for _ in range(50):
                    try:
                        candidate = q.get(timeout=0.2)
                    except Exception:
                        continue
                    if candidate.kind == "job_finished" and candidate.data.get("id") == job_id:
                        ev = candidate
                        break
            finally:
                self.app.state.ciby.events.unsubscribe(sid)
            self.assertIsNotNone(ev)
            self.assertFalse(ev.data["ok"])

    def test_approvals_list_is_empty_initially(self):
        r = self.client.get("/api/approvals")
        self.assertEqual(r.json(), [])

    def test_decide_unknown_approval_is_404(self):
        r = self.client.post("/api/approvals/999/decide", json={"approved": True})
        self.assertEqual(r.status_code, 404)

    def test_postexploit_requires_acknowledge_foothold(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            self.client.post("/api/engagement", json={"config": self._config(tmp)})
            r = self.client.post(
                "/api/actions/postexploit",
                json={"host": "10.0.0.5", "check": "privesc"},
            )
            self.assertEqual(r.status_code, 400)

    def test_findings_empty_list_after_load(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            self.client.post("/api/engagement", json={"config": self._config(tmp)})
            r = self.client.get("/api/findings")
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.json(), [])

    def test_notebook_grows_after_running_an_action(self):
        import tempfile
        import time as _time

        with tempfile.TemporaryDirectory() as tmp:
            self.client.post("/api/engagement", json={"config": self._config(tmp)})
            self.client.post("/api/actions/recon", json={"target": "example.com"})
            md = ""
            for _ in range(50):
                md = self.client.get("/api/notebook").json()["markdown"]
                if "dns_lookup" in md:
                    break
                _time.sleep(0.1)
            self.assertIn("dns_lookup", md)

    def test_get_tools_lists_native_tools(self):
        r = self.client.get("/api/tools")
        self.assertEqual(r.status_code, 200)
        names = {t["name"] for t in r.json()}
        self.assertIn("dns_lookup", names)

    def test_get_tools_includes_plugins_dir_tools(self):
        import tempfile

        plugin_src = '''
from ciby.approval import Risk
from ciby.tools.base import Tool


class EchoTool(Tool):
    name = "echo_tool"
    risk = Risk.PASSIVE
    description = "plugin de teste"

    def _run(self, target, **params):
        return {"echo": target}


TOOLS = [EchoTool()]
'''
        with tempfile.TemporaryDirectory() as tmp:
            import os

            plugins_dir = os.path.join(tmp, "plugins")
            os.makedirs(plugins_dir)
            with open(os.path.join(plugins_dir, "echo.py"), "w", encoding="utf-8") as fh:
                fh.write(plugin_src)
            cfg = self._config(tmp) + f'\nplugins_dir: "{plugins_dir}"\n'
            self.client.post("/api/engagement", json={"config": cfg})
            names = {t["name"] for t in self.client.get("/api/tools").json()}
            self.assertIn("echo_tool", names)
            self.assertIn("dns_lookup", names)

    def test_post_tool_runs_a_plugin_tool_via_generic_endpoint(self):
        import tempfile
        import time as _time

        plugin_src = '''
from ciby.approval import Risk
from ciby.tools.base import Tool


class EchoTool(Tool):
    name = "echo_tool"
    risk = Risk.PASSIVE
    description = "plugin de teste"

    def _run(self, target, **params):
        return {"echo": target, "params": params}


TOOLS = [EchoTool()]
'''
        with tempfile.TemporaryDirectory() as tmp:
            import os

            plugins_dir = os.path.join(tmp, "plugins")
            os.makedirs(plugins_dir)
            with open(os.path.join(plugins_dir, "echo.py"), "w", encoding="utf-8") as fh:
                fh.write(plugin_src)
            cfg = self._config(tmp) + f'\nplugins_dir: "{plugins_dir}"\n'
            self.client.post("/api/engagement", json={"config": cfg})

            sid, q = self.app.state.ciby.events.subscribe()
            try:
                r = self.client.post(
                    "/api/actions/tool/echo_tool",
                    json={"target": "example.com", "nota": "valor"},
                )
                self.assertEqual(r.status_code, 200)
                job_id = r.json()["job_id"]
                ev = None
                for _ in range(50):
                    candidate = q.get(timeout=0.2)
                    if candidate.kind == "job_finished" and candidate.data.get("id") == job_id:
                        ev = candidate
                        break
            finally:
                self.app.state.ciby.events.unsubscribe(sid)
            self.assertIsNotNone(ev)
            self.assertTrue(ev.data["ok"])
            self.assertEqual(ev.data["result"]["data"]["echo"], "example.com")
            self.assertEqual(ev.data["result"]["data"]["params"], {"nota": "valor"})

    def test_post_tool_unknown_name_is_400(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            self.client.post("/api/engagement", json={"config": self._config(tmp)})
            r = self.client.post(
                "/api/actions/tool/ferramenta_que_nao_existe",
                json={"target": "example.com"},
            )
            self.assertEqual(r.status_code, 400)

    def test_engagement_config_endpoint_empty_without_session_store(self):
        # create_app() de teste não tem session_store — nunca houve nada
        # pra "voltar sozinho", então a config fica vazia mesmo.
        r = self.client.get("/api/engagement/config")
        self.assertEqual(r.json(), {"config": ""})

    def test_engagement_config_endpoint_returns_last_loaded_text(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            cfg = self._config(tmp)
            self.client.post("/api/engagement", json={"config": cfg})
            r = self.client.get("/api/engagement/config")
            self.assertEqual(r.json()["config"], cfg)

    def test_delete_engagement_clears_state(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            self.client.post("/api/engagement", json={"config": self._config(tmp)})
            self.assertTrue(self.client.get("/api/engagement").json()["loaded"])

            r = self.client.delete("/api/engagement")
            self.assertEqual(r.json(), {"ok": True})
            self.assertFalse(self.client.get("/api/engagement").json()["loaded"])
            self.assertEqual(self.client.get("/api/engagement/config").json(), {"config": ""})


class TestStudioSessionRestoreOnStartup(unittest.TestCase):
    """create_app(session_store=...) é o caminho usado por run_studio() de
    verdade — confirma que uma engagement salva por uma 'execução anterior'
    volta sozinha já na criação do app, sem precisar de nenhuma chamada
    extra do frontend."""

    def test_app_restores_saved_engagement_on_startup(self):
        import tempfile

        from fastapi.testclient import TestClient

        from ciby.studio.app import create_app
        from ciby.studio.session import SessionStore

        with tempfile.TemporaryDirectory() as tmp:
            session_path = f"{tmp}/sessao.json"
            config = f"""
name: sessao-anterior
scope:
  domains: [example.com]
authorization:
  authorized: true
  client: Acme
  reference: ROE-1
notebook: false
findings_db: false
audit_log: "{tmp}/audit.jsonl"
"""
            # simula uma "execução anterior" salvando a sessão antes de criar o app
            SessionStore(session_path).save(config)

            app = create_app(session_store=SessionStore(session_path))
            client = TestClient(app)
            status = client.get("/api/engagement").json()
            self.assertTrue(status["loaded"])
            self.assertEqual(status["name"], "sessao-anterior")

    def test_app_without_saved_session_starts_empty(self):
        import tempfile

        from fastapi.testclient import TestClient

        from ciby.studio.app import create_app
        from ciby.studio.session import SessionStore

        with tempfile.TemporaryDirectory() as tmp:
            app = create_app(session_store=SessionStore(f"{tmp}/nunca-existiu.json"))
            client = TestClient(app)
            self.assertFalse(client.get("/api/engagement").json()["loaded"])


if __name__ == "__main__":
    unittest.main()
