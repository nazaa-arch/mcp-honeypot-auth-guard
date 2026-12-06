import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "MCP Honeypot & Auth-Guard Dashboard",
  description: "Intrusion telemetry, canary credential tracking, and MCP tool-enumeration defense.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body style={{ fontFamily: "system-ui, sans-serif", margin: 0, background: "#0b1020", color: "#e5e7eb" }}>
        {children}
      </body>
    </html>
  );
}
