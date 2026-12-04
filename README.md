# bot-proxy

A bot-protection reverse proxy written from scratch in C++17.

It sits in front of a web application, terminates HTTPS, and decides for every
request whether it comes from a real browser or a scraper. Real users pass
through untouched. Bots get a proof-of-work challenge, get banned, or are
silently fed **fake data** without ever knowing they were detected.

No frameworks. Just POSIX sockets, `std::thread` and OpenSSL.

```
Internet ──HTTPS──▶ [ bot-proxy :8443 ] ──HTTP──▶ your backend :3000
```

## Features

| Layer | What it catches |
|---|---|
| **Search engine verification** | Googlebot, Bingbot, Applebot, YandexBot are verified with reverse + forward DNS. Real ones skip every check; impersonators get fake data. |
| **TLS fingerprint (JA3N)** | The TLS library behind a request. A Python script claiming to be Chrome still shakes hands like Python. |
| **Honeypot paths** | Requests to `/.env`, `/wp-login.php`, `/.git/config` … Humans never go there; scanners always do. The IP is banned. |
| **User-Agent blocklist** | `curl`, `python-requests`, `wget`, `go-http-client`, `scrapy` |
| **Header consistency score** | Missing `Accept-Language`, missing `Sec-Fetch-*`, or claiming Chrome without sending `sec-ch-ua`. |
| **Proof-of-work challenge** | First visit gets a small JS puzzle (~0.5 s in a browser). The solution becomes a short-lived cookie. Copying the cookie is not enough; every token costs CPU. |
| **Token rate limit** | A solved token can only make N requests per window. |
| **IP rate limit** | An IP that keeps asking for new puzzles gets banned. |
| **Behaviour analysis** | A token that hits `/api/...` before ever loading a page is flagged. Real browsers load the page first. |
| **Fake data** | Flagged clients get `200 OK` with plausible but fake content instead of an error, so the bot operator gets no signal to adapt. |

Plus:

- HTTPS with OpenSSL (TLS 1.2+), thread per connection, mutex-protected shared state
- Full HTTP request parsing (`Content-Length`, large headers, POST bodies), works with keep-alive backends
- Timeouts and size limits (resistant to Slowloris and oversized requests)
- `X-Forwarded-For` / `X-Forwarded-Proto` so the backend sees the real client
- Live stats page and an event log

## Request flow

```
request
 ├─ /__stats (localhost only)              → stats page
 ├─ claims to be Googlebot/Bingbot/...?    → DNS verified: forward / not verified: fake data
 ├─ IP banned?                             → fake data
 ├─ TLS fingerprint blocklisted?           → fake data
 ├─ honeypot path?                         → 404 + ban IP
 ├─ blocklisted User-Agent?                → 403
 ├─ header score ≥ limit?                  → fake data
 └─ token check
     ├─ missing / invalid / expired        → puzzle page (or ban, if too many puzzles)
     ├─ API before any page                → flag token → fake data
     ├─ too many requests                  → flag token → fake data
     └─ valid                              → forward to backend
```

## Project layout

```
bot-proxy/
├── proxy.conf              # Runtime settings (hot-reloaded)
├── Makefile
├── src/
│   ├── main.cpp            # Accept loop; one thread per connection
│   ├── core/                     # Orchestration
│   │   ├── config.hpp/.cpp       # Default settings, config file parsing, hot reload
│   │   ├── handler.hpp/.cpp      # Processes one connection; all bot checks run under a single mutex
│   │   └── network.hpp/.cpp      # Sockets, TLS handshake, full HTTP reading, forwarding to backend
│   ├── http/                     # HTTP protocol helpers
│   │   ├── http.hpp/.cpp         # Header parsing / editing, building responses
│   │   └── responses.hpp/.cpp    # Responses the proxy generates itself (403, 404, fake data, puzzle page)
│   ├── security/                 # Bot detection
│   │   ├── botcheck.hpp/.cpp     # Tokens, proof-of-work, rate limits, honeypot, header score, IP bans
│   │   ├── goodbot.hpp/.cpp      # Search engine bot verification (reverse + forward DNS, cached)
│   │   ├── signing.hpp/.cpp      # Secret key, HMAC-SHA256, constant-time comparison
│   │   └── tls.hpp/.cpp          # OpenSSL context and TLS fingerprinting
│   ├── storage/
│   │   └── redis_store.hpp/.cpp  # IP bans and counters in Redis, with in-memory fallback
│   └── stats/
│       └── stats.hpp/.cpp        # Counters, event log, `/__stats` page, timeline/JSON for the dashboard
├── web/
│   └── dashboard.html      # The live dashboard UI (`/__dashboard`), served straight from disk
├── tests/
│   └── tests.cpp           # Unit tests (make test)
├── scripts/                # Bash end-to-end test scripts + traffic simulator
└── examples/                # Standalone test backends (not part of the proxy)
    ├── backend.cpp
    └── backend_keepalive.py
```

## Build

Requires a C++17 compiler and OpenSSL.

```bash
# macOS
brew install openssl

brew install hiredis redis && brew services start redis

# Ubuntu / Debian
sudo apt install build-essential libssl-dev libhiredis-dev redis-server

make
```

The Makefile finds Homebrew's OpenSSL automatically on macOS.

## Run

1. Create a certificate for local testing with [mkcert](https://github.com/FiloSottile/mkcert):

   ```bash
   brew install mkcert        # or see mkcert's README for Linux
   mkcert -install
   mkcert localhost           # creates localhost.pem and localhost-key.pem
   ```

2. Start a backend on port 3000. Two test backends are included:

   ```bash
   python3 examples/backend_keepalive.py     # realistic: keeps connections open, accepts POST
   # or
   g++ -std=c++17 examples/backend.cpp -o backend && ./backend
   ```

3. Start the proxy:

   ```bash
   make run
   ```

4. Open `https://localhost:8443` in a browser. The puzzle is solved in the
   background and the backend's page appears.

To run without HTTPS, set `tls_enabled = false` in `proxy.conf` and use
`http://localhost:8443`.

## Configuration

All settings live in `proxy.conf` (or pass another file: `./proxy my.conf`).
Edit and save it while the proxy is running; it is reloaded within 2 seconds.
If the file has an error, the proxy keeps the previous settings and logs the
problem. Ports, TLS and the secret key are only read at startup.

Decisions are based on a single **risk score**. Every signal adds points:

| Score | Action |
|---|---|
| below `risk_hard_challenge` (30) | normal puzzle / pass |
| `risk_hard_challenge` – `risk_fake` | 10× harder puzzle |
| `risk_fake` (70) and above | fake data |

Every decision is logged with its reasons, e.g.
`risk 74: cok bulmaca +24, baska TLS parmak izi +50 -> sahte veri`.

### Redis

IP bans and per-IP puzzle counters are stored in Redis with expiring keys
(`botproxy:ban:<ip>`, `botproxy:chal:<ip>`), so they survive restarts and are
shared by every proxy that uses the same Redis. If Redis goes down the proxy logs
a warning, switches to in-memory state and reconnects automatically. Set
`redis_enabled = false` to keep everything in memory.

### Signed tokens

Puzzle tokens are signed with HMAC-SHA256 and carry their own data (issue time,
difficulty, hashed IP, hashed TLS fingerprint). They survive restarts and work
across several proxies that share the same `secret.key`. A token used from a
different IP or TLS library is treated as stolen.

`secret.key` is generated on first start. **Never commit it.** Delete it to
invalidate every outstanding token.

## Stats

`https://localhost:8443/__stats` (reachable from `127.0.0.1` only) shows:

- counters for every layer (passed, puzzles issued, honeypot hits, bans, fake responses …)
- the most common TLS fingerprints together with the User-Agent they arrived with
- the last 20 events

All events are also appended to `proxy.log`.

## Dashboard

`https://localhost:8443/__dashboard` (reachable from `127.0.0.1` only, same as
`/__stats`) is a live web UI: a 30-minute timeline of outcomes, a breakdown of
why requests got flagged, the noisiest IPs, active bans, TLS fingerprints, and
a live event feed. It polls `GET /__stats.json` every 2 seconds; that endpoint
is also localhost-only and returns the full snapshot as JSON.

Bans can be lifted straight from the dashboard ("Yasagi kaldir" button), which
calls `POST /__api/unban` with `ip=<address>` in the body. That endpoint
requires an `X-BotProxy-Admin: 1` header: a page on another site can make your
browser submit a form to `localhost:8443`, but it cannot attach a custom
header to that form, so the header's presence proves the request came from the
dashboard's own `fetch()` call rather than a forged cross-site form (CSRF).

The old `/__stats` HTML page is unchanged and still used by the bash test
scripts.

### Using TLS fingerprints

Fingerprint databases go stale quickly, so build your own list:

1. Let traffic run for a while and watch the fingerprint table on `/__stats`.
2. When a fingerprint clearly belongs to a tool (e.g. it only ever arrives with
   scraper-like behaviour), add a `blocked_fingerprint = ...` line to `proxy.conf`.
   No restart needed.

A fingerprint identifies a **TLS library**, not a person. Never block a real
browser's fingerprint; every user of that browser version shares it.

Fingerprints use JA3 with sorted extensions (JA3N), because Chrome randomises
extension order on every connection.

## Tests

With a backend and the proxy running:

```bash
./scripts/test_all.sh https://localhost:8443         # every layer, then prints stats
./scripts/test_behavior.sh https://localhost:8443    # page-first vs API-first
./scripts/test_keepalive.sh https://localhost:8443   # keep-alive backend, large cookies, POST bodies
./scripts/test_dashboard.sh https://localhost:8443   # /__dashboard, /__stats.json, /__api/unban
```

`test_all.sh` ends with the honeypot test, which bans your own IP for
`BAN_DURATION`. Restart the proxy (or wait) before running another script.
`test_dashboard.sh` bans and then unbans itself, so it can be run repeatedly.

The scripts use `curl`. If you blocklist curl's TLS fingerprint, the scripts
will be detected as bots too, which is expected.

Unit tests (no running proxy, backend, Redis or certificate needed) live in
`tests/tests.cpp` and cover individual functions in isolation:

```bash
make test
```

## Limitations

- Per-token behaviour (rate counter, page-first check) lives in memory and is lost
  on restart. IP bans and counters live in Redis and are shared between proxies;
  if Redis is unreachable the proxy falls back to memory and keeps running.
- One thread per connection; fine for moderate traffic, not for tens of thousands
  of concurrent connections.
- No HTTP/2, no SNI (one certificate), IPv4 only.
- FNV-1a is used for the proof-of-work because it is easy to implement in both C++
  and JavaScript. It is not a cryptographic hash.
- A real headless browser (Playwright, Puppeteer) can solve the puzzle and pass
  the header checks. The goal is to make scraping **expensive**, not impossible.
- Fake data is only safe where a false positive cannot hurt a real user. Never
  serve fake content on pages where users make decisions with real consequences.

## Roadmap

- Request timing analysis
- Unit tests