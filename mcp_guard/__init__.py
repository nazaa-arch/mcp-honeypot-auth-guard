"""MCP Server Honeypot & Auth-Guard Middleware (stdlib-only)."""

from .middleware import (
    AuthToken,
    CanaryEvent,
    GuardConfig,
    GuardDecision,
    MCPHoneypotGuard,
    TokenBucketLimiter,
    redact_secrets,
)

__all__ = [
    "AuthToken",
    "CanaryEvent",
    "GuardConfig",
    "GuardDecision",
    "MCPHoneypotGuard",
    "TokenBucketLimiter",
    "redact_secrets",
]
