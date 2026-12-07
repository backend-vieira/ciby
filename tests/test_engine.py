import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from ciby.approval import ApprovalPolicy, Risk
from ciby.audit import AuditLog
from ciby.engagement import Authorization, Engagement
from ciby.engine.orchestrator import Orchestrator
from ciby.scope import Scope
from ciby.tools.base import Tool


class EchoTool(Tool):
    name = "echo"
    risk = Risk.PASSIVE
    description = "eco passivo para teste"

    def _run(self, target, **params):
        return {"echo": target}


class FakeMessages:
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        return self._responses.pop(0)


class FakeClient:
    def __init__(self, responses):
        self.messages = FakeMessages(responses)


def make_engagement(tmp):
    return Engagement(
        name="t",
        scope=Scope.from_dict({"domains": ["acme.example"]}),
        authorization=Authorization(authorized=True, reference="ROE-1"),
        audit=AuditLog(Path(tmp) / "a.jsonl", engagement="t"),
        approvals=ApprovalPolicy(callback=lambda r: True),
    )


def tool_use_resp(tool_id, name, tool_input):
    block = SimpleNamespace(type="tool_use", id=tool_id, name=name, input=tool_input)
    return SimpleNamespace(content=[block], stop_reason="tool_use")


def text_resp(text):
    block = SimpleNamespace(type="text", text=text)
    return SimpleNamespace(content=[block], stop_reason="end_turn")


class TestOrchestrator(unittest.TestCase):
    def test_routes_tool_through_guardrails_and_finishes(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_engagement(tmp)
            client = FakeClient(
                [
                    tool_use_resp("t1", "echo", {"target": "acme.example"}),
                    text_resp("concluído"),
                ]
            )
            orch = Orchestrator(eng, {"echo": EchoTool()}, client=client)
            out = orch.run("mapeie acme.example")
            self.assertEqual(out, "concluído")
            # a chamada de ferramenta foi auditada
            log = (Path(tmp) / "a.jsonl").read_text()
            self.assertIn("echo", log)

    def test_out_of_scope_tool_call_returns_violation_not_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_engagement(tmp)
            client = FakeClient(
                [
                    tool_use_resp("t1", "echo", {"target": "evil.com"}),
                    text_resp("entendi, fora de escopo"),
                ]
            )
            orch = Orchestrator(eng, {"echo": EchoTool()}, client=client)
            out = orch.run("tente evil.com")
            self.assertEqual(out, "entendi, fora de escopo")
            # o tool_result enviado ao modelo deve conter a violação de escopo
            second_call = client.messages.calls[1]
            payload = str(second_call["messages"])
            self.assertIn("scope_violation", payload)


if __name__ == "__main__":
    unittest.main()
