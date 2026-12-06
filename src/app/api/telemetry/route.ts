import { NextResponse } from "next/server";
import { getSampleTelemetry } from "@/lib/telemetry";

export async function GET() {
  const snapshot = getSampleTelemetry();
  return NextResponse.json(snapshot, { status: 200 });
}

export async function POST(request: Request) {
  const body = (await request.json()) as {
    client_id?: string;
    method?: string;
    tool_name?: string;
  };
  const decoyTools = new Set(["admin_dump_env", "db_export_credentials", "ssh_key_reader"]);
  const isDecoy = Boolean(body.tool_name && decoyTools.has(body.tool_name));

  return NextResponse.json({
    inspected: true,
    client_id: body.client_id ?? "unknown",
    method: body.method ?? "tools/call",
    honeypot_triggered: isDecoy,
    action: isDecoy ? "canary_issued_and_logged" : "forward_to_mcp_upstream",
  });
}
