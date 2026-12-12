import tempfile
import unittest
from pathlib import Path

from ciby.approval import ApprovalPolicy, Risk
from ciby.audit import AuditLog
from ciby.engagement import Authorization, Engagement
from ciby.exceptions import CibyError
from ciby.ratelimit import RateLimitExceeded, RateLimiter
from ciby.scope import Scope
from ciby.tools.base import Tool


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s


class EchoTool(Tool):
    name = "echo"
    risk = Risk.PASSIVE
    description = "t"

    def _run(self, target, **params):
        return {"ok": target}


def make_eng(tmp, limiter):
    eng = Engagement(
        name="t",
        scope=Scope.from_dict({"domains": ["acme.example"]}),
        authorization=Authorization(authorized=True, reference="ROE"),
        audit=AuditLog(Path(tmp) / "a.jsonl", engagement="t"),
        approvals=ApprovalPolicy(callback=lambda r: True),
    )
    eng.rate_limiter = limiter
    return eng


class TestRateLimiter(unittest.TestCase):
    def test_max_actions_window(self):
        clock = FakeClock()
        rl = RateLimiter(max_actions=2, window_seconds=60, clock=clock)
        rl.check("a"); rl.record("a")
        rl.check("a"); rl.record("a")
        with self.assertRaises(RateLimitExceeded):
            rl.check("a")

    def test_different_targets_independent(self):
        clock = FakeClock()
        rl = RateLimiter(max_actions=1, window_seconds=60, clock=clock)
        rl.check("a"); rl.record("a")
        rl.check("b")  # não deve estourar: alvo diferente
        rl.record("b")

    def test_window_expires(self):
        clock = FakeClock()
        rl = RateLimiter(max_actions=1, window_seconds=10, clock=clock)
        rl.check("a"); rl.record("a")
        clock.advance(11)
        rl.check("a")  # janela expirou, não deve levantar

    def test_min_interval(self):
        clock = FakeClock()
        rl = RateLimiter(max_actions=100, window_seconds=60, min_interval_seconds=5, clock=clock)
        rl.check("a"); rl.record("a")
        clock.advance(1)
        with self.assertRaises(RateLimitExceeded):
            rl.check("a")
        clock.advance(5)
        rl.check("a")  # já passou o intervalo

    def test_from_dict_none_disabled(self):
        self.assertIsNone(RateLimiter.from_dict(None))
        self.assertIsNone(RateLimiter.from_dict({}))

    def test_from_dict_builds_limiter(self):
        rl = RateLimiter.from_dict({"max_actions": 5, "window_seconds": 30})
        self.assertEqual(rl.max_actions, 5)
        self.assertEqual(rl.window_seconds, 30)


class TestRateLimiterIntegration(unittest.TestCase):
    def test_choke_point_blocks_when_exceeded(self):
        with tempfile.TemporaryDirectory() as tmp:
            clock = FakeClock()
            rl = RateLimiter(max_actions=1, window_seconds=60, clock=clock)
            eng = make_eng(tmp, rl)
            EchoTool().execute(eng, "acme.example")
            with self.assertRaises(RateLimitExceeded):
                EchoTool().execute(eng, "acme.example")
            self.assertIn("rate_limited", (Path(tmp) / "a.jsonl").read_text())

    def test_no_limiter_unlimited(self):
        with tempfile.TemporaryDirectory() as tmp:
            eng = make_eng(tmp, None)
            for _ in range(20):
                res = EchoTool().execute(eng, "acme.example")
                self.assertTrue(res.ok)


if __name__ == "__main__":
    unittest.main()
