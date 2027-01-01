"use client";

import { useEffect, useState } from "react";

/* ── scroll progress bar ─────────────────────────────────────────── */
export function ScrollProgress() {
  const [w, setW] = useState(0);
  useEffect(() => {
    const onScroll = () => {
      const h = document.documentElement;
      const max = h.scrollHeight - h.clientHeight;
      setW(max > 0 ? Math.min(100, (h.scrollTop / max) * 100) : 0);
    };
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("resize", onScroll);
    return () => {
      window.removeEventListener("scroll", onScroll);
      window.removeEventListener("resize", onScroll);
    };
  }, []);
  return (
    <div className="scroll-progress" aria-hidden="true">
      <i style={{ width: `${w}%` }} />
    </div>
  );
}

/* ── reveal-on-scroll observer ───────────────────────────────────── */
export function useReveal() {
  useEffect(() => {
    const els = Array.from(document.querySelectorAll<HTMLElement>("[data-reveal]"));
    if (!els.length) return;
    if (!("IntersectionObserver" in window)) {
      els.forEach((el) => el.classList.add("revealed"));
      return;
    }
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (e.isIntersecting) {
            (e.target as HTMLElement).classList.add("revealed");
            io.unobserve(e.target);
          }
        }
      },
      { rootMargin: "0px 0px -8% 0px", threshold: 0.06 },
    );
    els.forEach((el) => {
      // no-JS / reduced-motion safety: ensure visible if styles were applied
      el.classList.add("revealed");
      io.observe(el);
    });
    return () => io.disconnect();
  });
}

/* ── toast system ────────────────────────────────────────────────── */
export interface ToastMsg {
  id: number;
  kind: "ok" | "err" | "warn" | "info";
  title: string;
  text?: string;
}

let toastSeq = 1;
export const toastBus = {
  listeners: new Set<(t: ToastMsg) => void>(),
  push(kind: ToastMsg["kind"], title: string, text?: string) {
    const t: ToastMsg = { id: toastSeq++, kind, title, text };
    this.listeners.forEach((l) => l(t));
  },
  ok(title: string, text?: string) { this.push("ok", title, text); },
  err(title: string, text?: string) { this.push("err", title, text); },
  warn(title: string, text?: string) { this.push("warn", title, text); },
  info(title: string, text?: string) { this.push("info", title, text); },
};

const ICONS: Record<ToastMsg["kind"], string> = {
  ok: "M20 6 9 17l-5-5",
  err: "M18 6 6 18M6 6l12 12",
  warn: "M12 9v4m0 4h.01",
  info: "M12 8h.01M11 12h1v4h1",
};

function ToastIcon({ kind }: { kind: ToastMsg["kind"] }) {
  const color = kind === "ok" ? "var(--green)" : kind === "err" ? "var(--coral)" : kind === "warn" ? "var(--amber)" : "var(--teal2)";
  return (
    <svg className="t-icon" viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <circle cx="12" cy="12" r="10" opacity=".25" />
      <path d={ICONS[kind]} />
    </svg>
  );
}

export function Toasts() {
  const [items, setItems] = useState<ToastMsg[]>([]);
  useEffect(() => {
    const onPush = (t: ToastMsg) => {
      setItems((cur) => [...cur.slice(-2), t]);
      setTimeout(() => setItems((cur) => cur.filter((x) => x.id !== t.id)), 4200);
    };
    toastBus.listeners.add(onPush);
    return () => { toastBus.listeners.delete(onPush); };
  }, []);
  if (!items.length) return null;
  return (
    <div className="toast-zone" role="status" aria-live="polite">
      {items.map((t) => (
        <div key={t.id} className={`toast ${t.kind}`}>
          <ToastIcon kind={t.kind} />
          <span><b>{t.title}</b>{t.text ? <span className="muted"> — {t.text}</span> : null}</span>
        </div>
      ))}
    </div>
  );
}

/* ── animated shell: header + mobile drawer + burger ─────────────── */
const GITHUB_URL = "https://github.com/brasul1410-netizen/steady-tripwire/tree/main";
const NAV = [
  { href: "/guard", label: "Setup" },
  { href: "/results", label: "Test results" },
  { href: "/replay", label: "Replay" },
  { href: "/compare", label: "Compare" },
  { href: "/field", label: "Field kit" },
];

function GitHubMark({ size = 16 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
      <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.51-.01 1 .53 1.14.87.56.94 1.46.68 1.82.52.05-.41.21-.68.38-.87-1.27-.13-2.6-.64-2.6-2.83 0-.62.22-1.13.58-1.53-.06-.14-.26-.73.06-1.52 0 0 .47-.15 1.55.58a5.4 5.4 0 0 1 2.88 0c1.08-.73 1.55-.58 1.55-.58.31.79.12 1.38.06 1.52.36.4.58.91.58 1.53 0 2.2-1.34 2.7-2.62 2.83.21.18.41.54.41 1.09 0 .79-.01 1.42-.01 1.62 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z" />
    </svg>
  );
};

function LogoMark() {
  return (
    <svg viewBox="0 0 100 100" aria-hidden="true">
      <defs>
        <linearGradient id="lg1" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor="#14B8A6" />
          <stop offset="1" stopColor="#22D3EE" />
        </linearGradient>
      </defs>
      <path d="M20 62 L38 62 L44 48 L56 72 L62 62 L80 62" fill="none" stroke="url(#lg1)" strokeWidth="7" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx="50" cy="26" r="9" fill="none" stroke="url(#lg1)" strokeWidth="7" />
    </svg>
  );
}

export default function Shell({ children }: { children: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  const [path, setPath] = useState<string | null>(null);

  useEffect(() => {
    // current path for nav highlighting (client-side)
    setPath(window.location.pathname);
    const onPop = () => setPath(window.location.pathname);
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // lock body scroll while drawer open
  useEffect(() => {
    document.body.style.overflow = open ? "hidden" : "";
    return () => { document.body.style.overflow = ""; };
  }, [open]);

  useReveal();

  const isActive = (href: string) => {
    if (path === null) return false;
    if (href === "/") return path === "/";
    return path === href || path.startsWith(href + "/");
  };

  const mobileLinks = [
    ...NAV,
    { href: "/methodology", label: "Methodology" },
    { href: "/hygiene-kit", label: "Hygiene kit" },
    { href: "/about", label: "About" },
    { href: "/privacy", label: "Privacy" },
    { href: "/responsible-use", label: "Responsible use" },
  ];

  return (
    <>
      <ScrollProgress />
      <header>
        <div className="hd">
          <a className="logo" href="/" aria-label="Steady Tripwire home">
            <span style={{ display: "inline-flex", filter: "drop-shadow(0 0 6px rgba(34,211,238,.45))", animation: "floaty 7s ease-in-out infinite" }}>
              <LogoMark />
            </span>
            <span>Steady <b>Tripwire</b></span>
          </a>
          <nav aria-label="Primary">
            {NAV.map((n) => (
              <a key={n.href} href={n.href} className={isActive(n.href) ? "on" : undefined}>{n.label}</a>
            ))}
            <a
              href={GITHUB_URL}
              target="_blank"
              rel="noopener noreferrer"
              aria-label="Steady Tripwire on GitHub (source code, MIT)"
              title="Source on GitHub — MIT code, CC BY 4.0 data"
              style={{ display: "inline-flex", alignItems: "center", gap: 6 }}
            >
              <GitHubMark />
              <span>GitHub</span>
            </a>
          </nav>
          <span className="badge-pl">MIT · Open data</span>
          <button
            className="burger"
            aria-expanded={open}
            aria-controls="mnav-panel"
            aria-label={open ? "Close menu" : "Open menu"}
            onClick={() => setOpen((o) => !o)}
          >
            <span />
          </button>
        </div>
      </header>

      {/* mobile drawer */}
      <div className={`mnav ${open ? "open" : ""}`} id="mnav-panel" aria-hidden={!open}>
        <div className="veil" onClick={() => setOpen(false)} />
        <nav className="panel" aria-label="Mobile">
          {mobileLinks.map((n) => (
            <a key={n.href} href={n.href} className={isActive(n.href) ? "on" : undefined} onClick={() => setOpen(false)}>
              {n.label}
            </a>
          ))}
          <div className="sep" />
          <a
            href={GITHUB_URL}
            target="_blank"
            rel="noopener noreferrer"
            onClick={() => setOpen(false)}
          >
            <GitHubMark />
            <span>GitHub — source &amp; benchmark</span>
          </a>
          <p className="mnote">Local controls for connected tools.<br />MIT code · CC BY 4.0 data.</p>
        </nav>
      </div>

      <main className="wrap">{children}</main>

      <footer>
        <div className="ft">
          <div className="ft-links">
            <a href="/guard">Setup</a>
            <a href="/results">Guard tests</a>
            <a href="/inbox">Inbox lab</a>
            <a href="/about">About</a>
            <a href="/methodology">Methodology</a>
            <a href="/privacy">Privacy</a>
            <a href="/responsible-use">Responsible use</a>
            <a href="/benchmark">Benchmark</a>
            <a href="/hygiene-kit">Hygiene kit</a>
            <a
              href={GITHUB_URL}
              target="_blank"
              rel="noopener noreferrer"
              aria-label="Steady Tripwire on GitHub (source code, MIT)"
              style={{ display: "inline-flex", alignItems: "center", gap: 6 }}
            >
              <GitHubMark size={14} />
              <span>GitHub</span>
            </a>
          </div>
          <p className="discreet">
            Looking for offline NGO &amp; family hygiene checklists?{" "}
            <a href="/hygiene-kit">They live here now</a> — separate from the Tripwire security tool,
            also downloadable as a single offline HTML file.
          </p>
          <p className="ft-note">
            Guard mediates only connected tools. The archive documents separate experiments. Code: MIT. Trap library &amp; benchmark data: CC BY 4.0.
            &ldquo;Not triggered&rdquo; does not prove safety — it confirms only that these specific channels were not triggered during the run.
          </p>
        </div>
      </footer>
      <Toasts />
    </>
  );
}
