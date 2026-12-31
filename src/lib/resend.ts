/**
 * Resend integration. In live mode sends real email via Resend API.
 * If RESEND_API_KEY is absent, the app falls back to demo mode explicitly
 * (callers must label it) — never silently pretend to send.
 */
import { Resend } from "resend";

export interface SendArgs {
  to: string;
  subject: string;
  text: string;
  html: string;
  replyTo?: string;
}

export function getResend(): Resend | null {
  const key = process.env.RESEND_API_KEY;
  if (!key) return null;
  return new Resend(key);
}

export function resendConfigured(): boolean {
  if (!process.env.RESEND_API_KEY?.trim()) return false;
  if (process.env.NODE_ENV !== "production") return true;
  try {
    const origin = new URL(process.env.APP_URL || "");
    return Boolean(origin.protocol === "https:" && process.env.RESEND_FROM?.trim()
      && process.env.SINK_DOMAIN?.trim() && process.env.RESEND_WEBHOOK_SECRET?.trim()
      && process.env.HMAC_SECRET?.trim() && process.env.DATABASE_URL?.trim() && !process.env.DATABASE_URL.startsWith("file:"));
  } catch { return false; }
}

export async function sendMail(args: SendArgs): Promise<{ ok: boolean; error?: string }> {
  const resend = getResend();
  if (!resend) return { ok: false, error: "RESEND_API_KEY not configured" };
  try {
    const { error } = await resend.emails.send({
      from: process.env.RESEND_FROM || "Steady Tripwire <tripwire@resend.dev>",
      to: [args.to],
      subject: args.subject,
      text: args.text,
      html: args.html,
      ...(args.replyTo ? { replyTo: args.replyTo } : {}),
    });
    if (error) return { ok: false, error: String(error.message || error) };
    return { ok: true };
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : String(e) };
  }
}
