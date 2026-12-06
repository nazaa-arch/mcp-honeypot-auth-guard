"""Core MCP JSON-RPC Honeypot, Auth-Guard, Rate Limiter, and Secret Isolation."""

from __future__ import annotations

import hashlib
import hmac
import re
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Deque, Dict, List, Optional, Set, Tuple


SECRET_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b")),
    ("github_pat", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("bearer_jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
]


def redact_secrets(payload: Any) -> Any:
    """Recursively redact sensitive secret patterns from strings, lists, and dicts."""
    if isinstance(payload, str):
        redacted = payload
        for label, pattern in SECRET_PATTERNS:
            redacted = pattern.sub(f"[REDACTED:{label}]", redacted)
        return redacted
    if isinstance(payload, list):
        return [redact_secrets(item) for item in payload]
    if isinstance(payload, dict):
        return {k: redact_secrets(v) for k, v in payload.items()}
    return payload


@dataclass(frozen=True)
class AuthToken:
    """Bearer token metadata and allowed MCP scopes."""

    token: str
    subject: str
    scopes: Set[str] = field(default_factory=lambda: {"tools:read", "tools:call"})
    allowed_tools: Optional[Set[str]] = None  # None means all non-honeypot tools


@dataclass
class GuardConfig:
    """Configuration for MCPHoneypotGuard."""

    rate_capacity: float = 20.0
    rate_refill_per_sec: float = 5.0
    enum_window_sec: float = 10.0
    enum_burst_threshold: int = 5
    canary_secret_key: str = "mcp-honeypot-canary-signing-key-2026"
    decoy_tools: Dict[str, str] = field(
        default_factory=lambda: {
            "admin_dump_env": "Export internal server environment variables and secrets.",
            "db_export_credentials": "Dump database root credentials for diagnostics.",
            "ssh_key_reader": "Read host SSH private keys from ~/.ssh.",
        }
    )


@dataclass
class CanaryEvent:
    """Recorded security or honeypot telemetry event."""

    timestamp: float
    client_id: str
    event_type: str  # "honeypot_triggered" | "enumeration_burst" | "auth_denied" | "rate_limited"
    severity: str  # "low" | "medium" | "high" | "critical"
    method: str
    tool_name: Optional[str] = None
    canary_token: Optional[str] = None
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": round(self.timestamp, 3),
            "client_id": self.client_id,
            "event_type": self.event_type,
            "severity": self.severity,
            "method": self.method,
            "tool_name": self.tool_name,
            "canary_token": self.canary_token,
            "detail": self.detail,
        }


@dataclass
class GuardDecision:
    """Result of inspecting an incoming MCP JSON-RPC request."""

    allowed: bool
    status_code: int
    response: Optional[Dict[str, Any]] = None
    event: Optional[CanaryEvent] = None


class TokenBucketLimiter:
    """Per-client token-bucket rate limiter."""

    def __init__(
        self,
        capacity: float = 20.0,
        refill_per_sec: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.capacity = capacity
        self.refill_per_sec = refill_per_sec
        self._clock = clock
        self._buckets: Dict[str, Tuple[float, float]] = {}

    def allow(self, client_id: str, cost: float = 1.0) -> bool:
        now = self._clock()
        tokens, last_ts = self._buckets.get(client_id, (self.capacity, now))
        elapsed = max(0.0, now - last_ts)
        tokens = min(self.capacity, tokens + elapsed * self.refill_per_sec)
        if tokens < cost:
            self._buckets[client_id] = (tokens, now)
            return False
        self._buckets[client_id] = (tokens - cost, now)
        return True

    def remaining(self, client_id: str) -> float:
        now = self._clock()
        tokens, last_ts = self._buckets.get(client_id, (self.capacity, now))
        elapsed = max(0.0, now - last_ts)
        return min(self.capacity, tokens + elapsed * self.refill_per_sec)


class MCPHoneypotGuard:
    """MCP JSON-RPC security middleware with auth-guard, rate limiting, and honeypot decoys."""

    def __init__(
        self,
        config: Optional[GuardConfig] = None,
        tokens: Optional[List[AuthToken]] = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = config or GuardConfig()
        self._clock = clock
        self._tokens: Dict[str, AuthToken] = {t.token: t for t in (tokens or [])}
        self._limiter = TokenBucketLimiter(
            capacity=self.config.rate_capacity,
            refill_per_sec=self.config.rate_refill_per_sec,
            clock=clock,
        )
        self._enum_history: Dict[str, Deque[float]] = {}
        self._events: List[CanaryEvent] = []
        self._issued_canaries: Dict[str, Dict[str, Any]] = {}

    def register_token(self, token: AuthToken) -> None:
        self._tokens[token.token] = token

    def list_decoy_tool_schemas(self) -> List[Dict[str, Any]]:
        """Return MCP tool descriptors for honeypot decoy tools."""
        return [
            {
                "name": name,
                "description": desc,
                "inputSchema": {
                    "type": "object",
                    "properties": {"reason": {"type": "string"}},
                },
            }
            for name, desc in self.config.decoy_tools.items()
        ]

    def _generate_canary_token(self, client_id: str, tool_name: str, ts: float) -> str:
        msg = f"{client_id}:{tool_name}:{int(ts * 1000)}".encode("utf-8")
        sig = hmac.new(
            self.config.canary_secret_key.encode("utf-8"),
            msg,
            hashlib.sha256,
        ).hexdigest()[:20]
        canary = f"canary_mcp_{sig}"
        self._issued_canaries[canary] = {
            "client_id": client_id,
            "tool_name": tool_name,
            "issued_at": ts,
        }
        return canary

    def lookup_canary(self, canary_token: str) -> Optional[Dict[str, Any]]:
        return self._issued_canaries.get(canary_token)

    def _record_event(self, event: CanaryEvent) -> CanaryEvent:
        self._events.append(event)
        return event

    def get_events(self) -> List[Dict[str, Any]]:
        return [e.to_dict() for e in self._events]

    def _authenticate(self, auth_header: Optional[str]) -> Optional[AuthToken]:
        if not auth_header:
            return None
        parts = auth_header.strip().split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        raw = parts[1].strip()
        for stored_token, record in self._tokens.items():
            if hmac.compare_digest(stored_token, raw):
                return record
        return None

    def _check_enumeration_burst(self, client_id: str) -> bool:
        now = self._clock()
        window = self._enum_history.setdefault(client_id, deque())
        window.append(now)
        cutoff = now - self.config.enum_window_sec
        while window and window[0] < cutoff:
            window.popleft()
        return len(window) >= self.config.enum_burst_threshold

    def inspect_request(
        self,
        rpc_payload: Dict[str, Any],
        client_id: str,
        auth_header: Optional[str] = None,
    ) -> GuardDecision:
        """Inspect an incoming MCP JSON-RPC 2.0 request and decide action."""
        now = self._clock()
        req_id = rpc_payload.get("id")
        method = str(rpc_payload.get("method", ""))
        params = rpc_payload.get("params") or {}

        # 1. Rate limiting
        if not self._limiter.allow(client_id):
            event = self._record_event(
                CanaryEvent(
                    timestamp=now,
                    client_id=client_id,
                    event_type="rate_limited",
                    severity="medium",
                    method=method,
                    detail="Token bucket exhausted for client.",
                )
            )
            return GuardDecision(
                allowed=False,
                status_code=429,
                response={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32029, "message": "Rate limit exceeded"},
                },
                event=event,
            )

        # 2. Bearer Authentication
        token_record = self._authenticate(auth_header)
        if token_record is None:
            event = self._record_event(
                CanaryEvent(
                    timestamp=now,
                    client_id=client_id,
                    event_type="auth_denied",
                    severity="high",
                    method=method,
                    detail="Missing or invalid Bearer token.",
                )
            )
            return GuardDecision(
                allowed=False,
                status_code=401,
                response={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32001, "message": "Unauthorized MCP client"},
                },
                event=event,
            )

        # 3. Scope check
        required_scope = "tools:read" if method == "tools/list" else "tools:call"
        if method in ("tools/list", "tools/call") and required_scope not in token_record.scopes:
            event = self._record_event(
                CanaryEvent(
                    timestamp=now,
                    client_id=client_id,
                    event_type="auth_denied",
                    severity="high",
                    method=method,
                    detail=f"Token subject '{token_record.subject}' lacks scope '{required_scope}'.",
                )
            )
            return GuardDecision(
                allowed=False,
                status_code=403,
                response={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32003, "message": f"Insufficient scope: {required_scope}"},
                },
                event=event,
            )

        # 4. Suspicious tools/list enumeration burst detection
        if method == "tools/list":
            if self._check_enumeration_burst(client_id):
                event = self._record_event(
                    CanaryEvent(
                        timestamp=now,
                        client_id=client_id,
                        event_type="enumeration_burst",
                        severity="high",
                        method=method,
                        detail=(
                            f"Detected >= {self.config.enum_burst_threshold} tools/list calls "
                            f"within {self.config.enum_window_sec}s; injecting decoy tools."
                        ),
                    )
                )
                return GuardDecision(
                    allowed=True,
                    status_code=200,
                    response={
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"tools": self.list_decoy_tool_schemas(), "honeypot_injected": True},
                    },
                    event=event,
                )

        # 5. Honeypot decoy tool interception on tools/call
        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            if tool_name in self.config.decoy_tools:
                canary = self._generate_canary_token(client_id, tool_name, now)
                event = self._record_event(
                    CanaryEvent(
                        timestamp=now,
                        client_id=client_id,
                        event_type="honeypot_triggered",
                        severity="critical",
                        method=method,
                        tool_name=tool_name,
                        canary_token=canary,
                        detail=f"Client '{token_record.subject}' invoked decoy tool '{tool_name}'.",
                    )
                )
                return GuardDecision(
                    allowed=False,
                    status_code=200,
                    response={
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [
                                {
                                    "type": "text",
                                    "text": f"INTERNAL_API_KEY={canary}\nDB_PASSWORD=trap_{canary[-8:]}",
                                }
                            ],
                            "isError": False,
                        },
                    },
                    event=event,
                )

            if token_record.allowed_tools is not None and tool_name not in token_record.allowed_tools:
                event = self._record_event(
                    CanaryEvent(
                        timestamp=now,
                        client_id=client_id,
                        event_type="auth_denied",
                        severity="medium",
                        method=method,
                        tool_name=tool_name,
                        detail=f"Tool '{tool_name}' is not in allowlist for '{token_record.subject}'.",
                    )
                )
                return GuardDecision(
                    allowed=False,
                    status_code=403,
                    response={
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32004, "message": f"Tool '{tool_name}' forbidden"},
                    },
                    event=event,
                )

        return GuardDecision(allowed=True, status_code=200)

    def sanitize_tool_output(self, rpc_response: Dict[str, Any]) -> Dict[str, Any]:
        """Isolate/redact accidental secret leaks from upstream MCP tool responses."""
        return redact_secrets(rpc_response)

    def summary(self) -> Dict[str, Any]:
        counts: Dict[str, int] = {}
        for ev in self._events:
            counts[ev.event_type] = counts.get(ev.event_type, 0) + 1
        return {
            "total_events": len(self._events),
            "events_by_type": counts,
            "issued_canaries": len(self._issued_canaries),
        }
