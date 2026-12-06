import { getSampleTelemetry } from "@/lib/telemetry";

export default function HomePage() {
  const data = getSampleTelemetry();

  return (
    <main style={{ maxWidth: 960, margin: "0 auto", padding: "2rem" }}>
      <h1 style={{ marginBottom: "0.25rem" }}>MCP Honeypot &amp; Auth-Guard Telemetry</h1>
      <p style={{ color: "#9ca3af", marginTop: 0 }}>
        Real-time defense against MCP tool-enumeration bursts, unauthorized calls, and secret exfiltration.
      </p>

      <section style={{ display: "grid", gridTemplateColumns: "repeat(3, 1fr)", gap: "1rem", margin: "1.5rem 0" }}>
        <div style={{ background: "#111827", padding: "1rem", borderRadius: 8, border: "1px solid #1f2937" }}>
          <div style={{ fontSize: 12, color: "#9ca3af" }}>Total Security Events</div>
          <div style={{ fontSize: 28, fontWeight: 700 }}>{data.total_events}</div>
        </div>
        <div style={{ background: "#111827", padding: "1rem", borderRadius: 8, border: "1px solid #1f2937" }}>
          <div style={{ fontSize: 12, color: "#9ca3af" }}>Critical Honeypot Hits</div>
          <div style={{ fontSize: 28, fontWeight: 700, color: "#f87171" }}>{data.critical_count}</div>
        </div>
        <div style={{ background: "#111827", padding: "1rem", borderRadius: 8, border: "1px solid #1f2937" }}>
          <div style={{ fontSize: 12, color: "#9ca3af" }}>Active Canary Tokens</div>
          <div style={{ fontSize: 28, fontWeight: 700, color: "#fbbf24" }}>{data.issued_canaries}</div>
        </div>
      </section>

      <section style={{ background: "#111827", padding: "1.25rem", borderRadius: 8, border: "1px solid #1f2937" }}>
        <h2 style={{ marginTop: 0 }}>Recent Intrusion Events</h2>
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 14 }}>
          <thead>
            <tr style={{ textAlign: "left", borderBottom: "1px solid #374151", color: "#9ca3af" }}>
              <th style={{ padding: "0.5rem" }}>Client</th>
              <th style={{ padding: "0.5rem" }}>Event</th>
              <th style={{ padding: "0.5rem" }}>Severity</th>
              <th style={{ padding: "0.5rem" }}>Detail</th>
            </tr>
          </thead>
          <tbody>
            {data.events.map((ev, idx) => (
              <tr key={idx} style={{ borderBottom: "1px solid #1f2937" }}>
                <td style={{ padding: "0.5rem", fontFamily: "monospace" }}>{ev.client_id}</td>
                <td style={{ padding: "0.5rem" }}>{ev.event_type}</td>
                <td style={{ padding: "0.5rem", textTransform: "uppercase", fontWeight: 600 }}>{ev.severity}</td>
                <td style={{ padding: "0.5rem" }}>{ev.detail}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </main>
  );
}
