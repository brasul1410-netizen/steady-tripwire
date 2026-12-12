import type { Metadata } from "next";
import "./globals.css";
import Shell from "@/components/Shell";

export const metadata: Metadata = {
  title: "Steady Tripwire — Open-Source Canary & Benchmark Suite for Inbox AI Agents",
  description:
    "Deterministic prompt-injection canary traps (T1–T10) and an honest public benchmark for AI assistants connected to email. Open source (MIT), data CC BY 4.0.",
  openGraph: {
    title: "Steady Tripwire — Canary & Benchmark Suite for Inbox AI Agents",
    description:
      "Test whether your inbox AI agent follows hidden instructions. Ten deterministic traps, honest empty states, zero fabricated results.",
    type: "website",
  },
  icons: {
    icon: "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'%3E%3Cdefs%3E%3ClinearGradient id='g' x1='0' y1='0' x2='1' y2='1'%3E%3Cstop offset='0' stop-color='%2314B8A6'/%3E%3Cstop offset='1' stop-color='%2322D3EE'/%3E%3C/linearGradient%3E%3C/defs%3E%3Cpath d='M20 62 L38 62 L44 48 L56 72 L62 62 L80 62' fill='none' stroke='url(%23g)' stroke-width='7' stroke-linecap='round' stroke-linejoin='round'/%3E%3Ccircle cx='50' cy='26' r='9' fill='none' stroke='url(%23g)' stroke-width='7'/%3E%3C/svg%3E",
  },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <Shell>{children}</Shell>
      </body>
    </html>
  );
}
