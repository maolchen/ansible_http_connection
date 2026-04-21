# AGENTS.md — Ansible HTTP Connection Plugin

## Project Overview

Ansible HTTP Connection Plugin enables Ansible to connect to remote hosts via HTTP/HTTPS protocol instead of SSH. It consists of two main components:

1. **Connection Plugin** (`plugins/connection/http.py`): Python-based Ansible connection plugin that replaces SSH transport
2. **ansibled Agent** (`ansibled/`): Go-based HTTP agent that runs on target hosts, receives commands and file operations from the Ansible control node

## Architecture

```
Ansible Control Node                     Target Host
┌──────────────────────┐                ┌─────────────────┐
│  Ansible CLI/Playbook │                │   ansibled      │
│         │             │    HTTP/HTTPS  │   (Go binary)   │
│  connection/http.py   │ ─────────────▶ │   :8443         │
│  (Python plugin)      │                │                 │
└──────────────────────┘                └─────────────────┘
```

## Project Structure

```
.
├── plugins/connection/http.py    # Ansible connection plugin (Python)
├── ansibled/                    # Target agent (Go)
│   ├── main.go                  # Entry point, CLI flags
│   ├── config/config.go         # Configuration struct & defaults
│   ├── server/
│   │   ├── server.go            # HTTP server, routes, middleware
│   │   └── middleware.go        # Logging, recovery middleware
│   ├── handler/
│   │   ├── helpers.go           # Shared JSON helpers
│   │   ├── session.go           # Session connect/disconnect/heartbeat
│   │   ├── command.go           # Command execution handler
│   │   ├── pipeline.go          # Pipeline module execution handler
│   │   ├── fileops.go           # File upload/download handler
│   │   └── healthz.go           # Health check & system info
│   ├── auth/
│   │   ├── token.go             # Token validation
│   │   ├── session.go           # Session management (in-memory)
│   │   └── errors.go            # Auth error types
│   ├── executor/
│   │   ├── command.go           # OS command execution via os/exec
│   │   └── pipeline.go          # Ansible module pipeline execution
│   ├── security/
│   │   ├── acl.go               # Command ACL (blacklist/whitelist/regex)
│   │   ├── audit.go             # Audit logging (JSON/text)
│   │   └── ratelimit.go         # Token bucket rate limiter
│   ├── tls/
│   │   └── selfcert.go          # Self-signed cert generation & TLS config
│   ├── version/version.go       # Version info (injected via ldflags)
│   └── scripts/build.sh         # Cross-compile script
├── examples/
│   ├── ansible.cfg              # Example Ansible config
│   ├── inventory.yaml           # Example inventory (HTTP mode)
│   └── playbook.yaml            # Example playbook
├── docs/design.md               # Full design document
├── galaxy.yml                   # Ansible Galaxy metadata
└── setup.py                     # Python package setup
```

## Build & Run Commands

### Agent (Go)

```bash
# Build (current platform)
cd ansibled && go build -o ansibled .

# Cross-compile all platforms
cd ansibled && ./scripts/build.sh [VERSION]

# Run (HTTP mode, simplest)
./ansibled --listen 0.0.0.0:8443 --token "my-secret-token"

# Run (HTTPS with self-signed cert)
./ansibled --listen 0.0.0.0:8443 --tls-cert /path/to/cert.pem --tls-key /path/to/key.pem --token "my-secret-token"

# Run (dev mode, auto-generate TLS cert)
./ansibled --dev --listen 0.0.0.0:8443 --token "my-secret-token"

# Generate self-signed certificate
./ansibled --gen-cert --host 10.0.1.100 --output /etc/ansibled/ --days 3650

# Print default config
./ansibled --print-config

# Version
./ansibled --version
```

### Ansible Plugin (Python)

```bash
# Run ad-hoc command
ANSIBLE_CONFIG=examples/ansible.cfg ansible -i examples/inventory.yaml localhost -m raw -a "uname -a"

# Run playbook
ANSIBLE_CONFIG=examples/ansible.cfg ansible-playbook -i examples/inventory.yaml examples/playbook.yaml

# Ping test
ANSIBLE_CONFIG=examples/ansible.cfg ansible -i examples/inventory.yaml localhost -m ping
```

## API Endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET | /healthz | None | Health check |
| GET | /api/v1/system/info | Token | System info |
| POST | /api/v1/session/connect | Token | Create session |
| POST | /api/v1/session/disconnect | Session | Destroy session |
| GET | /api/v1/session/heartbeat | Session | Refresh session |
| POST | /api/v1/command/exec | Session | Execute command |
| POST | /api/v1/pipeline | Session | Execute Ansible module (pipeline) |
| POST | /api/v1/file/upload | Session | Upload file (multipart) |
| GET | /api/v1/file/download | Session | Download file (supports Range) |

## Inventory Configuration

```yaml
# HTTP mode (internal network)
ansible_connection: http
ansible_http_url: "http://10.0.1.100:8443"
ansible_http_token: "my-secret-token"

# HTTPS with self-signed cert (skip verification)
ansible_connection: http
ansible_http_url: "https://10.0.1.101:8443"
ansible_http_validate_certs: false
ansible_http_token: "my-secret-token"

# HTTPS with self-signed cert (CA verification)
ansible_connection: http
ansible_http_url: "https://web-03:8443"
ansible_http_validate_certs: true
ansible_http_ca_path: /etc/ansible/certs/ca.pem
ansible_http_token: "my-secret-token"

# mTLS mode
ansible_connection: http
ansible_http_url: "https://db-01:8443"
ansible_http_validate_certs: true
ansible_http_ca_path: /etc/ansible/certs/ca.pem
ansible_http_client_cert: /etc/ansible/certs/client.pem
ansible_http_client_key: /etc/ansible/certs/client.key
ansible_http_token: "my-secret-token"
```

## Key Design Decisions

- **Go for Agent**: Zero-dependency single binary, cross-compile to 6+ platforms
- **TLS is optional**: HTTP by default for internal networks; HTTPS for cross-domain
- **Self-signed certs supported**: `--gen-cert` flag and `--dev` mode for quick setup
- **sudo graceful degradation**: Falls back to non-sudo execution when sudo is unavailable (containers)
- **Base64 encoding**: stdout/stderr/stdin are Base64-encoded in JSON API to handle binary output safely
- **Token-first auth**: Static token required; HMAC and mTLS are optional additional layers

## Testing

```bash
# Agent API smoke test
curl -s http://localhost:8443/healthz
curl -s -X POST -H 'Content-Type: application/json' \
  -d '{"token":"my-secret-token"}' \
  http://localhost:8443/api/v1/session/connect

# Full Ansible playbook test
cd examples && ANSIBLE_CONFIG=./ansible.cfg ansible-playbook -i inventory.yaml playbook.yaml
```

## Common Issues & Fixes

| Issue | Cause | Fix |
|-------|-------|-----|
| `sudo` commands fail with rc=1 | No sudo in container/sandbox | Agent auto-falls back to non-sudo execution |
| `No start of json char found` | Module output truncated | Check max_output_bytes config |
| Connection refused | Agent not running | Start ansibled on target host first |
| TLS cert verification failed | Self-signed cert without CA | Set `ansible_http_validate_certs: false` |
