export type Severity = "low" | "medium" | "high" | "critical";

export type EventType =
  | "honeypot_triggered"
  | "enumeration_burst"
  | "auth_denied"
  | "rate_limited";

export interface CanaryEvent {
  timestamp: number;
  client_id: string;
  event_type: EventType;
  severity: Severity;
  method: string;
  tool_name?: string | null;
  canary_token?: string | null;
  detail: string;
}

export interface TelemetrySnapshot {
  total_events: number;
  critical_count: number;
  issued_canaries: number;
  decoy_tools: string[];
  events: CanaryEvent[];
}

export function getSampleTelemetry(): TelemetrySnapshot {
  const now = Math.floor(Date.now() / 1000);
  const events: CanaryEvent[] = [
    {
      timestamp: now - 120,
      client_id: "10.0.0.42",
      event_type: "enumeration_burst",
      severity: "high",
      method: "tools/list",
      detail: "Detected 5 tools/list calls within 10s; injected decoy honeypot tools.",
    },
    {
      timestamp: now - 95,
      client_id: "10.0.0.42",
      event_type: "honeypot_triggered",
      severity: "critical",
      method: "tools/call",
      tool_name: "admin_dump_env",
      canary_token: "canary_mcp_8f31c90a2b44e7110d2a",
      detail: "Client 'agent-worker' invoked decoy tool 'admin_dump_env'.",
    },
    {
      timestamp: now - 40,
      client_id: "198.51.100.7",
      event_type: "auth_denied",
      severity: "high",
      method: "tools/call",
      tool_name: "db_export_credentials",
      detail: "Missing or invalid Bearer token.",
    },
    {
      timestamp: now - 12,
      client_id: "203.0.113.19",
      event_type: "rate_limited",
      severity: "medium",
      method: "tools/list",
      detail: "Token bucket exhausted for client.",
    },
  ];

  return {
    total_events: events.length,
    critical_count: events.filter((e) => e.severity === "critical").length,
    issued_canaries: events.filter((e) => Boolean(e.canary_token)).length,
    decoy_tools: ["admin_dump_env", "db_export_credentials", "ssh_key_reader"],
    events,
  };
}
