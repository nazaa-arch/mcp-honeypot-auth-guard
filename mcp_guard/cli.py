"""CLI for simulating or auditing MCP JSON-RPC traffic through MCPHoneypotGuard."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .middleware import AuthToken, GuardConfig, MCPHoneypotGuard


def run_demo() -> dict:
    guard = MCPHoneypotGuard(
        config=GuardConfig(enum_burst_threshold=3),
        tokens=[
            AuthToken(token="demo-token-123", subject="agent-worker", scopes={"tools:read", "tools:call"})
        ],
    )
    headers = "Bearer demo-token-123"
    # Trigger enumeration burst
    for i in range(3):
        guard.inspect_request({"jsonrpc": "2.0", "id": i + 1, "method": "tools/list"}, "10.0.0.42", headers)
    # Trigger decoy honeypot tool
    decoy_res = guard.inspect_request(
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "admin_dump_env"}},
        "10.0.0.42",
        headers,
    )
    # Trigger unauthorized request
    guard.inspect_request({"jsonrpc": "2.0", "id": 5, "method": "tools/list"}, "198.51.100.7", None)
    return {
        "summary": guard.summary(),
        "decoy_response": decoy_res.response,
        "events": guard.get_events(),
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="MCP Honeypot & Auth-Guard CLI")
    parser.add_argument("--demo", action="store_true", help="Run built-in intrusion simulation")
    parser.add_argument("--input", type=str, help="Path to JSONL file of MCP requests")
    parser.add_argument("--token", type=str, default="demo-token-123", help="Valid Bearer token")
    args = parser.parse_args(argv)

    if args.demo or not args.input:
        print(json.dumps(run_demo(), indent=2))
        return 0

    path = Path(args.input)
    guard = MCPHoneypotGuard(
        tokens=[AuthToken(token=args.token, subject="cli-client", scopes={"tools:read", "tools:call"})]
    )
    decisions = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        dec = guard.inspect_request(
            rpc_payload=item.get("payload", {}),
            client_id=item.get("client_id", "unknown"),
            auth_header=item.get("authorization"),
        )
        decisions.append({"allowed": dec.allowed, "status_code": dec.status_code, "event": dec.event.to_dict() if dec.event else None})

    print(json.dumps({"summary": guard.summary(), "decisions": decisions}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
