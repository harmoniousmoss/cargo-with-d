# Cargo — Server Performance Testing Backend (D + vibe.d + SQLite)

REST API and concurrent HTTP load testing backend written in **D** with [`vibe.d`](https://vibed.org/), backed by embedded **SQLite** (WAL mode) and hardened `libcurl` (`etc.c.curl`) outbound workers.

Cargo tests how well authorized servers handle concurrent traffic across 99 endpoint paths defined in `urls.txt`, persists every test run and per-request outcome in SQLite, and exposes paginated polling and historical query endpoints.

## Architecture

```text
Reverse Proxy / Server-Side Frontend (TLS, rate limits, no CORS needed)
   │  X-Service-Key (single header enforced, constant-time verification)
   ▼
D backend (LDC + vibe.d, port 8080, read-only container, cap_drop ALL)
   ├── Load Runner (bounded pool: max 50 workers, max 100 iterations, 15s timeout)
   │     ALLOWED_TARGET_DOMAINS allowlist + DNS public-IP validation
   │     libcurl CURLOPT_RESOLVE IP pinning + redirects disabled + TLS verification
   └── Embedded SQLite (/data/cargo.db, WAL mode, busy_timeout, single writer mutex)
         └── Persistent volume + startup crash recovery (stale 'running' -> 'aborted')
```

## Project Structure

```text
dlang-cargo/
├── dub.sdl                         # Package manifest (vibe-d:http, notls, sqlite3, curl)
├── urls.txt                        # 99 endpoint paths validated at startup
├── src/
│   ├── main.d                      # Thin entrypoint (runServer & --healthcheck CLI probe)
│   ├── app.d                       # vibe.d server setup, JSON error handler, SIGTERM/SIGINT shutdown
│   ├── config/
│   │   ├── config.d                # Fail-closed env/secret-file loader, SSRF IP & allowlist validation
│   │   └── server.d                # Server limits (32 KB cap), load-test caps, security headers
│   ├── database/
│   │   └── database.d              # Thread-safe SQLite wrapper (WAL, schema, abort recovery, queries)
│   ├── middleware/
│   │   ├── auth.d                  # Security headers, single-header & framing checks, log sanitization
│   │   ├── crypto_compare.d        # Constant-time secret matching
│   │   └── service_key.d           # X-Service-Key guard for /api/* routes
│   ├── models/
│   │   └── test_run.d              # TestRunInfo, TestRunResult, request parser, UTC ISO-8601 helpers
│   ├── runner/
│   │   └── load_runner.d           # Bounded worker pool, DNS/IP validation, libcurl IP pinning
│   ├── handlers/
│   │   ├── health.d                # GET /health (SQLite SELECT 1) & GET /api/ping
│   │   └── rps.d                   # /api/start-test, /api/results, /api/runs, /api/runs/:id/results
│   └── routes/
│       └── routes.d                # Route registration (/health public; /api/* protected)
├── tests/
│   └── test_cargo.d                # Unit tests (config, SSRF, headers, models, SQLite, runner)
├── Dockerfile                      # Multi-stage (digest-pinned debian:bookworm-slim): dub test + LDC release
├── docker-compose.dev.yml          # Development stack (127.0.0.1:8080, cargo_dev_data volume)
├── docker-compose.yml              # Production-hardened stack (Docker secret, read-only, cap_drop ALL)
└── .env.example                    # Compose & backend environment template
```

## Quick Start

```bash
# Development (published on localhost:8080)
docker compose -f docker-compose.dev.yml up --build

# Production-like (Docker secret + read-only rootfs + persistent /data volume)
cp .env.example .env
mkdir -p secrets && chmod 700 secrets
openssl rand -hex 32 > secrets/service_api_key
chmod 600 secrets/service_api_key
docker compose up --build
```

API: **http://127.0.0.1:8080**

## API Endpoints

| Method & Path | Auth | Description |
| --- | --- | --- |
| `GET /health` | Public | SQLite readiness probe (`SELECT 1`) → `{ status, database }` |
| `GET /api/ping` | Protected | In-memory service ping → `{ ok, service }` |
| `POST /api/start-test` | Protected | Start load test (`{ domain?, iterations? }`, max 100) → `202` `{ message, runId, domain, iterations, totalRequests }` (`409` if already running) |
| `GET /api/results` | Protected | Incremental polling for active run (`?since=0&limit=1..500`) → `{ results, running, total, runId, hasMore }` |
| `GET /api/runs` | Protected | List test runs newest first (`?offset=0&limit=1..500`) → `{ runs, hasMore }` |
| `GET /api/runs/:id/results` | Protected | Get run metadata and paginated results (`?offset=0&limit=1..500`, also accepts `since`) → `{ run, results, hasMore }` |

## Security

1. **Service authentication**: Every `/api/*` route requires a single `X-Service-Key` header verified in constant time. `GET /health` is the only unauthenticated endpoint.
2. **Fail-closed configuration**: `APP_ENV` defaults to `production`. Production mode requires a high-entropy `SERVICE_API_KEY` (via `SERVICE_API_KEY_FILE` or env, minimum 32 chars, no placeholders) and at least one allowed target domain.
3. **SSRF & amplification controls**: Target domains must match `ALLOWED_TARGET_DOMAINS` (which automatically includes `DEFAULT_DOMAIN`'s host), use `http://` or `https://` without userinfo, and resolve exclusively to publicly routable IPs in production (loopback is permitted only in `APP_ENV=development` when allowlisted). Outbound `libcurl` workers pin the validated IP via `CURLOPT_RESOLVE`, disable redirects, verify TLS certificates and hostnames, discard response bodies without buffering, and normalize network errors into safe categories (`timeout`, `dns_error`, `connection_failed`, `tls_error`, `request_failed`).
4. **Execution & HTTP bounds**: Fixed caps of 50 concurrent workers, 100 max iterations per run, 5s connect / 15s total request timeout, single active run (`409 Conflict` on overlap), 32 KB max incoming request body, `411` rejection of `Transfer-Encoding`, no CORS headers, and mandatory security response headers.
5. **Container hardening**: Non-root user (`UID 10001`), read-only root filesystem with `/data` volume for SQLite and `noexec,nosuid` `/tmp`, `cap_drop: ALL`, `no-new-privileges: true`, and built-in `--healthcheck` binary probe.

## Testing

```bash
# Run unit tests and hardened release build via Docker
docker build -t dlang-cargo-backend .
```

### Usage Examples (dev stack running)

```bash
KEY="dev-cargo-service-key-local-only"
H=(-H "X-Service-Key: $KEY")

curl -s http://127.0.0.1:8080/health
curl -s "${H[@]}" http://127.0.0.1:8080/api/ping
curl -s -X POST "${H[@]}" -H "Content-Type: application/json" \
  -d '{"domain":"https://example.com","iterations":1}' \
  http://127.0.0.1:8080/api/start-test
curl -s "${H[@]}" "http://127.0.0.1:8080/api/results?since=0&limit=50"
curl -s "${H[@]}" "http://127.0.0.1:8080/api/runs?limit=10"
```

## Terms and Conditions

Cargo is designed strictly for testing and evaluating the performance of servers that you own or have explicit written permission to test. Unauthorized use against third-party servers is strictly prohibited.
