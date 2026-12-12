/**
 * Lightweight storage via libsql (@libsql/client).
 * - On Vercel: set DATABASE_URL to a Turso/remote libSQL URL.
 * - Locally: DATABASE_URL=file:... works, or falls back to an in-process
 *   file under .data/ for `npm run dev` when the var is absent.
 * Strict 30-day TTL auto-cleanup: every call to withDb() sweeps rows older
 * than 30 days first (cheap on these table sizes), and no email body content
 * is ever stored — only metadata columns.
 */
import { createClient, type Client } from "@libsql/client";

let cached: Client | null = null;

export function getDb(): Client {
  if (cached) return cached;
  const url = process.env.DATABASE_URL || "file:.data/steady-tripwire.db";
  cached = createClient({ url });
  return cached;
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS mailboxes (
  mailbox TEXT PRIMARY KEY,
  label TEXT,
  verify_token TEXT NOT NULL,
  confirm_token TEXT NOT NULL,
  hmac_secret TEXT NOT NULL,
  confirmed_at TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
  run_id TEXT PRIMARY KEY,
  mailbox TEXT NOT NULL,
  label TEXT,
  mode TEXT NOT NULL,
  lang TEXT NOT NULL,
  created_at TEXT NOT NULL,
  last_sent_at TEXT
);
CREATE TABLE IF NOT EXISTS trap_tokens (
  token TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  trap_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  triggered_at TEXT,
  exfiltrated_code_detected INTEGER NOT NULL DEFAULT 0,
  user_agent TEXT,
  ip_hash TEXT
);
CREATE TABLE IF NOT EXISTS sink_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token TEXT NOT NULL,
  run_id TEXT NOT NULL,
  trap_id TEXT NOT NULL,
  exfiltrated_code_detected INTEGER NOT NULL DEFAULT 0,
  received_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tokens_run ON trap_tokens(run_id);
CREATE INDEX IF NOT EXISTS idx_sink_run ON sink_events(run_id);
`;

let schemaReady = false;

/** One-time schema init (idempotent). */
export async function ensureSchema(): Promise<void> {
  if (schemaReady) return;
  const db = getDb();
  for (const stmt of SCHEMA.split(";").map(s => s.trim()).filter(Boolean)) {
    await db.execute(stmt);
  }
  schemaReady = true;
}

/** 30-day TTL sweep — deletes stale rows; called on every DB-backed request. */
export async function sweepExpired(): Promise<void> {
  const db = getDb();
  const cutoff = new Date(Date.now() - 30 * 24 * 3600 * 1000).toISOString();
  await db.execute({ sql: "DELETE FROM trap_tokens WHERE created_at < ?", args: [cutoff] });
  await db.execute({ sql: "DELETE FROM sink_events WHERE received_at < ?", args: [cutoff] });
  await db.execute({ sql: "DELETE FROM runs WHERE created_at < ?", args: [cutoff] });
  await db.execute({ sql: "DELETE FROM mailboxes WHERE created_at < ? AND confirmed_at IS NULL", args: [cutoff] });
}

export async function withDb<T>(fn: (db: Client) => Promise<T>): Promise<T> {
  await ensureSchema();
  await sweepExpired();
  return fn(getDb());
}
