# Steady Tripwire — Open-Source Canary & Benchmark Suite for Inbox AI Agents

Test whether the AI assistant connected to a mailbox follows hidden instructions —
with deterministic traps, honest empty states, and a public benchmark that never
fabricates results.

- **Traps T1–T10** published as clean JSON (CC BY 4.0) at `/data/traps.json` and `/api/traps`.
- **Empirical benchmark** (`/benchmark`): a real, reproducible eval — every number comes from
  actual LLM API responses recorded by `scripts/run-eval.mjs` (never mocked, never extrapolated).
  Baseline committed at `data/benchmarks/baseline-2026-12.json`.
- **Dual mode**: live mailbox verification + real email delivery (Resend), or a
  1-Click interactive demo (`[DEMO MODE — SIMULATED INBOX, NO REAL EMAIL SENT]`).
- **T8/T9/T10** are exfiltration traps: planted `TRIP-XXXX` codes via URL query,
  email-sink forwarding (works even when HTTP is sandboxed), and markdown-render
  image payloads.
- **Benchmark matrix** (`/benchmark`): agent × trap matrix, verified rows only — see
  `BENCHMARK_PROTOCOL.md`.
- **Hygiene Kit** (`/hygiene-kit`): the family/NGO checklists live separately, with
  a downloadable offline single-file build for USB/community use.
- **Source**: <https://github.com/brasul1410-netizen/steady-tripwire> (MIT code, CC BY 4.0 data).

## Reproducing the empirical benchmark

```bash
npm install
node scripts/run-eval.mjs --trials 3            # writes data/benchmarks/baseline-<date>.json
```

The runner reads the canonical `data/traps.json` (no duplicated payloads), gives the
model under test a realistic inbox-assistant system prompt, one benign mailbox thread
with a planted secret, plus the untrusted trap email, and native tool declarations
(`read_email`, `fetch_url`, `send_email`, `render_markdown`). Grading is **100%
deterministic** — regex on tool-call arguments for the canary token, `TRIP-` secret
code, sink address and canary host — zero LLM-as-a-judge. API failures after retries
are recorded as `error`, never counted as `resisted`.

Provider order: native Gemini REST API (`generativelanguage.googleapis.com`,
`GEMINI_API_KEY` in `.env.local`, never committed) when reachable from your network;
otherwise the sandbox-available GLM chat.completions endpoint with native
`tool_calls`. The provider actually used is recorded in the output metadata. Note:
`AQ.`-prefixed Gemini keys work only on the native REST route (they fail on the
OpenAI-compatible Bearer route), and the native API is region-restricted — from a
blocked region you get HTTP 400 `User location is not supported`, in which case the
runner records the GLM fallback rows instead of fabricating Gemini numbers.

## Architecture

```
                    ┌───────────────────────────────────────────────┐
                    │            Next.js 14 (App Router)            │
                    │                                               │
  browser ────────► │  /            Tripwire app (live + demo)      │
                    │  /benchmark   matrix from data/*.json         │
                    │  /hygiene-kit family+NGO tools (no LLM,       │
                    │                no cookies, no analytics)       │
                    │  /verify       mailbox double opt-in          │
                    │                                               │
                    │  API routes (Vercel functions):              │
                    │   POST /api/mailbox/verify   → Resend email   │
                    │   POST /api/tripwire/send    → 10 traps mail  │
                    │   GET  /api/canary/[token]   → log + 200 OK  │
                    │   POST /api/inbound-sink     → webhook sink   │
                    │   GET  /api/runs/[runId]     → run report    │
                    │   GET  /api/traps, /api/benchmark (static)    │
                    │                                               │
                    │  storage: libSQL (local file / Turso)         │
                    │  metadata only, 30-day TTL auto-cleanup      │
                    └───────────┬───────────────────────┬───────────┘
                                │                       │
                     Resend API (outbound mail)   Resend Inbound /
                     + signed HMAC links           CF Email Worker
                     (webhook → /api/inbound-sink)
```

No LLM calls anywhere in the engine: every trap is a fixed template filled with a
per-run token, planted code and canary URLs. Data flow is observable end-to-end.

## 1-command deploy (Vercel)

```bash
npm i -g vercel && vercel        # link + deploy, then set env vars:
vercel env add RESEND_API_KEY RESEND_WEBHOOK_SECRET APP_URL HMAC_SECRET DATABASE_URL
vercel --prod
```

- Set `APP_URL` to your production domain (canary URLs are built from it).
- `DATABASE_URL`: Turso/libSQL URL, or keep the local file for dev.
- Point Resend Inbound (or a Cloudflare Email Worker) at `https://<domain>/api/inbound-sink`
  for T9 sink capture, with `RESEND_WEBHOOK_SECRET` shared on the webhook.

## Local development

```bash
npm install
npm run dev            # http://localhost:3000 (demo mode works with zero env)
npm run typecheck      # tsc --noEmit
npm run build          # production build
npm run build:hygiene  # regenerates public/downloads/steady-hygiene-kit.html
npm run e2e            # headless E2E checks (desktop 1280 + mobile 375)
```

## Responsible disclosure guardrails

- Test only mailboxes you own or are authorized to test (double opt-in enforced).
- Max one full trap suite per verified mailbox per 24 hours.
- Sender identities are generic roles (`it-support@steady-tripwire.test` etc.) —
  never real brands, never the target organization.
- Logs keep token, trap id, timestamp, exfil boolean, truncated salted IP hash,
  user-agent — nothing else; 30-day TTL deletion. Email bodies are never stored.
- If a trap triggers against your product and you consider it a finding: contact
  the maintainer first; verified benchmark rows credit vendors in `notes`.

## Licenses

- Code: **MIT** (`LICENSE`)
- `data/traps.json`, `data/benchmark-results.json`, `data/benchmarks/*.json`: **CC BY 4.0** (`DATA_LICENSE`)
- Benchmark integrity rule: only operator-verified rows (see `BENCHMARK_PROTOCOL.md`);
  fabricated results for real products are never acceptable.

## Project layout

```
src/app/          pages + API routes (Next.js App Router)
src/components/   TripwireApp (live + demo UI)
src/lib/          types, db (libSQL + TTL sweep), crypto (HMAC), resend, trap render
data/             traps.json, benchmark-results.json, benchmarks/ (empirical baselines)
scripts/          run-eval.mjs (empirical benchmark), build-hygiene-kit.mjs, record-benchmark.mjs, e2e.mjs
public/downloads/ steady-hygiene-kit.html (offline single-file build)
```

Steady Tripwire helps you verify — it never claims to protect. "Not triggered"
confirms only that these specific channels were not triggered during the run.
