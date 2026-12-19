# EgoHub License Server

Key system for EgoHub: a zero-dependency Node server backed by Supabase, a password-protected
web admin dashboard, and a CLI. The Rust client verifies keys against `POST /verify` and is
HWID-locked on first activation.

## Features

- **Keys**: `EGOHUB-XXXX-XXXX-XXXX`, generated with a cryptographic RNG from an unambiguous
  32-character alphabet (no `I`, `L`, `O`, `0`, `1`). Legacy `XXXX-XXXX-XXXX-XXXX` keys still
  work and can be managed from the dashboard/CLI.
- **HWID binding**: the first successful verification locks the key to the device hash (SHA-256
  of the machine UUID). Other devices are rejected. Admins can reset the binding.
- **Expiry**: fixed validity in days (`0` = lifetime), checked on every verification.
  Expired keys can be revived by extending them.
- **Revocation / activation / deletion / extension** from the dashboard, API, or CLI.
- **Admin dashboard** at `/admin` (sign in with `ADMIN_SECRET`), with stats, key generation,
  search/filter, copy buttons, and per-key actions.
- **Security**: service-role Supabase access stays server-side; RLS is enabled with no public
  policies; admin sessions are HttpOnly/SameSite cookies; secrets are compared in constant time;
  per-IP rate limits on verification and admin login; CSP on dashboard pages.

## 1. Supabase setup

1. Create/open your Supabase project.
2. Go to **Database -> SQL Editor -> New Query**, paste `supabase/schema.sql`, and run it.
   Re-running is safe.
3. Copy from **Settings -> API**:
   - **Project URL** -> `SUPABASE_URL`
   - **service_role secret** -> `SUPABASE_SERVICE_ROLE_KEY`

## 2. Configuration

Copy `.env.example` to `.env` and fill it in:

```bash
cp .env.example .env
```

| Variable | Required | Description |
| --- | --- | --- |
| `SUPABASE_URL` | yes | Supabase project URL |
| `SUPABASE_SERVICE_ROLE_KEY` | yes | Supabase service-role key (server-only secret) |
| `ADMIN_SECRET` | yes | Password for `/admin` + `x-admin-secret` admin API header (use 16+ random chars) |
| `PORT` | no | HTTP port, default `3000` |
| `LICENSES_TABLE` | no | Table name, default `licenses` |
| `VERIFY_RATE_LIMIT` | no | Verify requests per IP per minute, default `15` |
| `ADMIN_RATE_LIMIT` | no | Admin login attempts per IP per minute, default `10` |
| `ADMIN_API_RATE_LIMIT` | no | Admin API requests per IP per minute, default `300` |
| `ADMIN_SESSION_TTL_SEC` | no | Dashboard session lifetime, default `43200` (12h) |

## 3. Run locally

```bash
node server.js
```

- Health: `http://localhost:3000/health`
- Dashboard: `http://localhost:3000/admin`
- Verify: `POST http://localhost:3000/verify`

No `npm install` is needed — there are no runtime dependencies (Node 20+).

## 4. Deploy to Render

`render.yaml` is included. Create a Render Web Service from this repo with:

- **Root Directory**: `/` (repository root)
- **Build Command**: `npm install --omit=dev`
- **Start Command**: `node server.js`
- **Health Check Path**: `/health`
- Environment variables: `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `ADMIN_SECRET`

The Rust client defaults to `https://egohub-key-system.onrender.com`; override it with the
`EGOHUB_SERVER_URL` environment variable if your Render URL differs.

## 5. Rust client

The client lives in `egohub-rs/src/license.rs` (+ login screen in `ui.rs`):

- Computes a stable HWID (machine UUID via PowerShell -> registry `MachineGuid` -> hostname +
  network-card fallback) and hashes it with SHA-256.
- Sends `{ key, hwid }` to `POST {server}/verify` and saves a valid key to
  `%APPDATA%\EGOHUB\license.key`.
- On the next launch the saved key is re-verified automatically.
- Keys are normalized client-side: uppercase, optional `EGOHUB-` prefix, spaces/dashes tolerated.

## 6. CLI (direct to Supabase)

Uses the same `.env`; does not require the server to be running.

```bash
node keys.js create 10 30 "Batch 1"   # 10 keys valid for 30 days (0 = lifetime)
node keys.js list
node keys.js reset <KEY>              # unbind the device (HWID)
node keys.js revoke <KEY>
node keys.js activate <KEY>
node keys.js extend <KEY> 30          # add 30 days
node keys.js delete <KEY>
```

## 7. HTTP API

### Public

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/` | Service info |
| `GET` | `/health` | Health check |
| `POST` | `/verify` (alias `/api/verify`) | Verify a key: body `{ "key": "...", "hwid": "..." }` |
| `GET` | `/admin` | Web admin dashboard |

`POST /verify` responses:

- `200 {"status":"SUCCESS","message":"License verified."|"Activated on this device.","expires_at":...}`
- `403 {"status":"ERROR","code":"INVALID_KEY"|"REVOKED"|"EXPIRED"|"DEVICE_MISMATCH","message":"..."}`
- `400 {"status":"ERROR","code":"INVALID_FORMAT"|"INVALID_DEVICE"|"BAD_REQUEST","message":"..."}`
- `429 {"status":"ERROR","code":"RATE_LIMITED","message":"..."}` (with `Retry-After`)
- `503 {"status":"ERROR","code":"UNAVAILABLE","message":"..."}`

The HWID must be lowercase hex, 16–128 characters (the client sends a 64-char SHA-256 hex).

### Admin API

All `/admin/api/*` routes (except `/login`, `/logout`, `/session`) require either the dashboard
session cookie or the `x-admin-secret: <ADMIN_SECRET>` header.

| Method | Path | Body | Description |
| --- | --- | --- | --- |
| `POST` | `/admin/api/login` | `{ "secret" }` | Sets the admin session cookie |
| `POST` | `/admin/api/logout` | — | Clears the session |
| `GET` | `/admin/api/session` | — | `{ authenticated }` |
| `GET` | `/admin/api/stats` | — | Counts: total/active/revoked/expired/bound/unbound/lifetime/expiringSoon |
| `GET` | `/admin/api/keys?search=&filter=` | — | List keys (`filter`: `all`, `active`, `revoked`, `expired`, `bound`, `unbound`, `expiring`) |
| `POST` | `/admin/api/keys` | `{ "count": 1-100, "days": 0-3650, "note": "..." }` | Generate keys (`days: 0` = lifetime) |
| `POST` | `/admin/api/keys/<KEY>/reset` | — | Unbind device (HWID) |
| `POST` | `/admin/api/keys/<KEY>/suspend` | — | Suspend (revoke) a key (alias: `/revoke`) — blocks verification |
| `POST` | `/admin/api/keys/<KEY>/unsuspend` | — | Unsuspend a key (alias: `/activate`) |
| `POST` | `/admin/api/keys/<KEY>/extend` | `{ "days": 1-3650 }` | Extend expiry from max(now, current expiry) |
| `DELETE` | `/admin/api/keys/<KEY>` | — | Permanently delete key |

## 8. Security notes

- **Secrets**: keep `SUPABASE_SERVICE_ROLE_KEY` and `ADMIN_SECRET` only in `.env` (gitignored)
  or the Render environment dashboard. They are never sent to the browser. `.env` is not in git
  history; `.env.example` contains placeholders only.
- **Admin auth**: `ADMIN_SECRET` is compared in constant time; the server refuses to start if it
  is missing, shorter than 16 characters, or left as the placeholder. The dashboard session cookie is
  `HttpOnly; SameSite=Strict` (plus `Secure` over HTTPS) and tokens are 256-bit random values.
  Admin API is same-origin only (Origin check, no CORS headers) and accepts an
  `x-admin-secret` header for CLI/API use.
- **Rate limits**: verification, admin login, and admin API are rate-limited per IP (using the
  proxy-appended right-most `X-Forwarded-For` entry). Responses include `Retry-After` on 429.
- **Headers / XSS**: dashboard pages use a strict CSP (`self` only, no inline scripts), no
  `innerHTML` with data (all values rendered via `textContent`), `nosniff`, `X-Frame-Options:
  DENY`, `Referrer-Policy: no-referrer`, HSTS, and a restrictive Permissions-Policy. Notes have
  control characters stripped and are length-limited. JSON bodies are limited to 64 KB.
- **Errors**: database/internal errors are logged server-side and returned only as generic
  `502`/`500`/`503` JSON messages.
- **Database**: `supabase/schema.sql` enables RLS with no policies and revokes access from
  `PUBLIC`, `anon`, and `authenticated`; only the server-side service role can read/write rows.
  Re-run that file if you have not applied it to the current Supabase project.
- **No stored passwords**: this service has no user accounts or passwords to hash; admin access
  is a single high-entropy secret from the environment, and sessions are random bearer tokens.
- **Dependencies**: none at runtime (Node 20+ built-ins only).

## 9. Tests

```bash
npm test        # node --test (no network required)
```

Covers key format/normalization, HWID validation, verification flows (bind, mismatch,
concurrency, expiry, revocation), admin auth, rate limiting, security headers, input
validation, and the full key lifecycle.
