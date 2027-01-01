import type { Metadata } from "next";
import "./globals.css";
import "./lab.css";
import "./guard.css";
import Shell from "@/components/Shell";

export const metadata: Metadata = {
  title: "Steady Tripwire · Guard · Local controls for AI agents",
  description:
    "Review requests for pinned excerpts, watch a local process and compare safety checks before release. Open source.",
  openGraph: {
    title: "Steady Tripwire · Guard · Local controls for AI agents",
    description:
      "Review agent requests and watch for unexpected access. Download the local research preview.",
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
