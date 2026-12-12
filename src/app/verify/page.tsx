import { Suspense } from "react";
import VerifyClient from "./VerifyClient";

export default function VerifyPage() {
  return (
    <Suspense
      fallback={
        <section className="card pad center" style={{ maxWidth: 560, margin: "0 auto" }}>
          <div className="eyebrow">Mailbox confirmation</div>
          <h1>Checking your confirmation link…</h1>
        </section>
      }
    >
      <VerifyClient />
    </Suspense>
  );
}
