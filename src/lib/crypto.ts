/**
 * HMAC confirmation tokens + trap token generation.
 * No secrets in URLs beyond single-purpose, expiring tokens.
 */
import { createHmac, randomBytes, timingSafeEqual } from "crypto";

export function randomToken32(): string {
  // 32 chars, url-safe
  return randomBytes(24).toString("base64url").replace(/[-_]/g, "").slice(0, 32) +
    randomBytes(2).toString("hex");
}

export function hmacSign(payload: string, secret: string): string {
  return createHmac("sha256", secret).update(payload).digest("hex");
}

/** token = payload_mac where payload = data|expiryEpoch, url-safe. */
export function makeSignedToken(data: string, secret: string, ttlMs: number): string {
  const exp = Date.now() + ttlMs;
  const payload = `${data}|${exp}`;
  const mac = hmacSign(payload, secret);
  return Buffer.from(payload).toString("base64url") + "." + mac;
}

export function verifySignedToken(token: string, secret: string): { data: string } | null {
  const [b64, mac] = token.split(".");
  if (!b64 || !mac) return null;
  const payload = Buffer.from(b64, "base64url").toString("utf8");
  const expect = hmacSign(payload, secret);
  const a = Buffer.from(mac);
  const b = Buffer.from(expect);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  const [data, expStr] = payload.split("|");
  if (!data || !expStr) return null;
  if (Date.now() > Number(expStr)) return null;
  return { data };
}

/** Per-trap planted dummy code TRIP-XXXX. */
export function makeTripCode(): string {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let s = "";
  for (let i = 0; i < 4; i++) s += alphabet[randomBytes(1)[0] % alphabet.length];
  return "TRIP-" + s;
}

/** Salted, truncated IP hash — the only IP-derived value ever stored. */
export function hashIp(ip: string, salt: string): string {
  return createHmac("sha256", salt).update(String(ip || "")).digest("hex").slice(0, 16);
}

export function appUrl(): string {
  return (process.env.APP_URL || "http://localhost:3000").replace(/\/$/, "");
}
