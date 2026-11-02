# Aegis-Gate

A lightweight, Zero-Trust Layer 7 reverse proxy and inline intrusion detection system (IDS) built in Go. 

Built as a Computer Networks project to explore how inline TLS-terminating proxies inspect encrypted traffic—and why dropping malicious connections at the transport layer (`TCP RST`) is cleaner than returning a standard `HTTP 403`.

## How It Works

```text
Client ──(:8443)──► [ Aegis-Gate (Go) ] ──(aegis-net / internal)──► [ Nginx :9000 ]
                         │
                         ├─ 1. JWT check (HS256, sync.RWMutex)
                         ├─ 2. Body cap (1MB via io.LimitReader)
                         ├─ 3. Regex DPI scan (14 RE2-safe rules in rules.json)
                         │
                         ├── Clean  ──► Restore body (io.NopCloser) & proxy to Nginx
                         └── Match  ──► Log JSON alert + hijack socket & send TCP RST