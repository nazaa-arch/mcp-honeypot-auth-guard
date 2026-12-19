# MCP Server Honeypot & Auth-Guard Middleware

[![CI](https://github.com/nazaa-arch/mcp-honeypot-auth-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/mcp-honeypot-auth-guard/actions/workflows/ci.yml) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--19-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

Middleware keamanan untuk Model Context Protocol (MCP) JSON-RPC berbasis **Python (stdlib-only)** dan dashboard telemetri intrusi berbasis **TypeScript / Next.js 15**.

## Fitur Utama / Key Features

- **Bearer Auth & Scope Guard**: Memvalidasi token Bearer (`tools:read`, `tools:call`) serta allowlist tool per subjek.
- **Token-Bucket Rate Limiter**: Membatasi frekuensi request per `client_id` secara presisi.
- **Tool-Enumeration Burst Detection**: Mendeteksi lonjakan pemanggilan `tools/list` dalam jendela waktu singkat dan secara otomatis menyuntikkan *decoy tools*.
- **Honeypot Decoy Tools & Canary Credentials**: Tool umpan (`admin_dump_env`, `db_export_credentials`, `ssh_key_reader`) yang mengembalikan kredensial palsu (*canary token*) bertanda tangan HMAC agar kebocoran dapat dilacak.
- **Secret Isolation / Redaction**: Menyaring kebocoran API key (OpenAI, GitHub PAT, AWS Key, JWT) dari respons upstream MCP.
- **Next.js Telemetry Dashboard & API**: Antarmuka pemantauan insiden di `src/app/page.tsx` dan endpoint `src/app/api/telemetry/route.ts`.

## Instalasi & Penggunaan / Usage

### Python Middleware & CLI (Zero External Dependencies)
```bash
python -m mcp_guard.cli --demo
```

### Menjalankan Unit Test
```bash
python -m unittest discover -s tests -v
```

### Next.js Dashboard (Opsional)
```bash
npm install
npm run dev
```

## Lisensi
MIT License — Copyright (c) 2026 Muhammad Naza Firmansyah
