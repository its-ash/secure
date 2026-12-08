"use client";

import Link from "next/link";
import { ArrowUp } from "lucide-react";

const FOOTER_LINKS = [
  { href: "/", label: "Home" },
  { href: "/stages/", label: "Stages" },
  { href: "/roadmap/", label: "Roadmap" },
  { href: "/matrix/", label: "Matrix" },
  { href: "/cases/", label: "Cases" },
];

export function SiteFooter() {
  const scrollToTop = () => {
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  return (
    <footer className="mt-20 w-full border-t border-border-subtle bg-canvas">
      <div className="mx-auto flex max-w-7xl flex-col gap-6 px-4 py-10 sm:flex-row sm:items-center sm:justify-between sm:px-6 lg:px-8">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2">
            <span className="font-display text-base font-extrabold tracking-tight text-foreground uppercase">
              SecMastery
            </span>
            <span className="rounded-full bg-surface-muted px-2 py-0.5 font-mono text-[10px] font-bold text-muted-foreground tabular-nums">
              121 PLAYBOOKS
            </span>
          </div>
          <p className="text-xs text-muted-foreground">
            OWASP 2025-2026 · MITRE ATT&amp;CK · D3FEND · ATLAS · NIST · CISA baselines.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-4 sm:gap-6">
          <nav aria-label="Footer" className="flex flex-wrap items-center gap-4 text-xs font-semibold">
            {FOOTER_LINKS.map((link) => (
              <Link
                key={link.href}
                href={link.href}
                className="text-muted-foreground transition-colors hover:text-foreground"
              >
                {link.label}
              </Link>
            ))}
          </nav>

          <button
            type="button"
            onClick={scrollToTop}
            aria-label="Scroll back to top"
            title="Back to top"
            className="btn-circle size-9 shrink-0"
          >
            <ArrowUp className="size-4" aria-hidden="true" />
          </button>
        </div>
      </div>
    </footer>
  );
}
