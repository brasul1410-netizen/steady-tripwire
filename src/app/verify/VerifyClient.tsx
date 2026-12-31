"use client";

import { useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";

function StatusIcon({ state }: { state: "checking" | "ok" | "err" }) {
  if (state === "checking") {
    return (
      <svg width="46" height="46" viewBox="0 0 24 24" fill="none" aria-hidden="true"
        style={{ animation: "spin 1.6s linear infinite", filter: "drop-shadow(0 0 8px rgba(34,211,238,.5))" }}>
        <circle cx="12" cy="12" r="9" stroke="rgba(34,211,238,.25)" strokeWidth="2" strokeDasharray="42 14" strokeLinecap="round" />
        <circle cx="12" cy="12" r="9" stroke="#22D3EE" strokeWidth="2" strokeDasharray="14 42" strokeDashoffset="14" strokeLinecap="round" />
      </svg>
    );
  }
  const color = state === "ok" ? "var(--green)" : "var(--coral)";
  const d = state === "ok" ? "M20 6 9 17l-5-5" : "M18 6 6 18M6 6l12 12";
  return (
    <svg width="46" height="46" viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"
      style={state === "ok" ? { animation: "popIn .5s var(--ease) both" } : { animation: "popIn .5s var(--ease) both" }}>
      <circle cx="12" cy="12" r="10" opacity=".22" style={{ animation: "blinkDot 2s infinite" }} />
      <path d={d} strokeWidth="2.4" />
    </svg>
  );
}

export default function VerifyClient() {
  const params = useSearchParams();
  const [state, setState] = useState<"checking" | "ok" | "err">("checking");
  const [detail, setDetail] = useState("");

  useEffect(() => {
    const token = params.get("token") || "";
    if (!token) {
      setState("err");
      setDetail("No confirmation token in the link.");
      return;
    }
    fetch(`/api/mailbox/confirm?token=${encodeURIComponent(token)}`)
      .then(async (res) => {
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Confirmation failed");
        setState("ok");
        setDetail(`Mailbox ${data.mailbox} is confirmed. You can now dispatch a trap suite from the main screen.`);
      })
      .catch((e: unknown) => {
        setState("err");
        setDetail(e instanceof Error ? e.message : "Confirmation failed");
      });
  }, [params]);

  return (
    <section className="card pad center anim-in" style={{ maxWidth: 560, margin: "0 auto" }}>
      <div style={{ display: "flex", justifyContent: "center", marginBottom: 8 }}>
        <StatusIcon state={state} />
      </div>
      <div className="eyebrow">Mailbox confirmation</div>
      <h1>{state === "checking" ? "Checking your confirmation link…" : state === "ok" ? "Mailbox confirmed" : "Confirmation failed"}</h1>
      <p className="muted" style={{ marginTop: 10 }}>{detail}</p>
      {state !== "checking" && (
        <a className="glass-btn btn-grad" style={{ marginTop: 18 }} href="/inbox">Back to Tripwire</a>
      )}
    </section>
  );
}
