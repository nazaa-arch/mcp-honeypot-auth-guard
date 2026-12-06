import unittest

from mcp_guard import (
    AuthToken,
    GuardConfig,
    MCPHoneypotGuard,
    TokenBucketLimiter,
    redact_secrets,
)
from mcp_guard.cli import run_demo


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class TestMCPHoneypotGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.token = AuthToken(
            token="valid-secret-token",
            subject="ci-agent",
            scopes={"tools:read", "tools:call"},
            allowed_tools={"search_docs", "read_status"},
        )
        self.guard = MCPHoneypotGuard(
            config=GuardConfig(
                rate_capacity=5.0,
                rate_refill_per_sec=1.0,
                enum_window_sec=10.0,
                enum_burst_threshold=3,
            ),
            tokens=[self.token],
            clock=self.clock,
        )

    def test_auth_missing_or_invalid_rejected(self) -> None:
        dec = self.guard.inspect_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, "10.0.0.1", None)
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.status_code, 401)
        self.assertIsNotNone(dec.event)
        self.assertEqual(dec.event.event_type, "auth_denied")

    def test_scope_enforcement(self) -> None:
        read_only = AuthToken(token="ro-token", subject="reader", scopes={"tools:read"})
        self.guard.register_token(read_only)
        dec = self.guard.inspect_request(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "search_docs"}},
            "10.0.0.2",
            "Bearer ro-token",
        )
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.status_code, 403)

    def test_allowed_tool_passes(self) -> None:
        dec = self.guard.inspect_request(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "search_docs"}},
            "10.0.0.3",
            "Bearer valid-secret-token",
        )
        self.assertTrue(dec.allowed)
        self.assertEqual(dec.status_code, 200)

    def test_non_allowlisted_tool_blocked(self) -> None:
        dec = self.guard.inspect_request(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "delete_prod_db"}},
            "10.0.0.3",
            "Bearer valid-secret-token",
        )
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.status_code, 403)

    def test_enumeration_burst_injects_decoy_tools(self) -> None:
        auth = "Bearer valid-secret-token"
        for i in range(2):
            d = self.guard.inspect_request({"jsonrpc": "2.0", "id": i, "method": "tools/list"}, "10.0.0.9", auth)
            self.assertTrue(d.allowed)
            self.assertIsNone(d.event)

        burst = self.guard.inspect_request({"jsonrpc": "2.0", "id": 99, "method": "tools/list"}, "10.0.0.9", auth)
        self.assertTrue(burst.allowed)
        self.assertIsNotNone(burst.event)
        self.assertEqual(burst.event.event_type, "enumeration_burst")
        self.assertTrue(burst.response["result"]["honeypot_injected"])
        names = {t["name"] for t in burst.response["result"]["tools"]}
        self.assertIn("admin_dump_env", names)

    def test_honeypot_decoy_tool_returns_traceable_canary(self) -> None:
        dec = self.guard.inspect_request(
            {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "admin_dump_env"}},
            "10.0.0.55",
            "Bearer valid-secret-token",
        )
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.status_code, 200)
        self.assertIsNotNone(dec.event)
        self.assertEqual(dec.event.event_type, "honeypot_triggered")
        canary = dec.event.canary_token
        self.assertTrue(canary.startswith("canary_mcp_"))
        info = self.guard.lookup_canary(canary)
        self.assertEqual(info["client_id"], "10.0.0.55")
        self.assertEqual(info["tool_name"], "admin_dump_env")

    def test_token_bucket_rate_limit_and_refill(self) -> None:
        limiter = TokenBucketLimiter(capacity=2.0, refill_per_sec=1.0, clock=self.clock)
        self.assertTrue(limiter.allow("c1"))
        self.assertTrue(limiter.allow("c1"))
        self.assertFalse(limiter.allow("c1"))
        self.clock.advance(1.5)
        self.assertTrue(limiter.allow("c1"))

    def test_secret_isolation_redaction(self) -> None:
        payload = {
            "text": "Leaked sk-proj1234567890abcdef and AKIAIOSFODNN7EXAMPLE",
            "nested": ["ghp_1234567890abcdefghij123456"],
        }
        cleaned = redact_secrets(payload)
        self.assertIn("[REDACTED:openai_key]", cleaned["text"])
        self.assertIn("[REDACTED:aws_access_key]", cleaned["text"])
        self.assertIn("[REDACTED:github_pat]", cleaned["nested"][0])

    def test_cli_demo_runs(self) -> None:
        result = run_demo()
        self.assertGreaterEqual(result["summary"]["total_events"], 3)
        self.assertEqual(result["summary"]["issued_canaries"], 1)


if __name__ == "__main__":
    unittest.main()
