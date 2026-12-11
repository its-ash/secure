"use client";

import Link from "next/link";
import { ArrowUp, Terminal } from "lucide-react";

const FOOTER_LINKS = [
  { href: "/", label: "home" },
  { href: "/stages/", label: "stages" },
  { href: "/roadmap/", label: "roadmap" },
  { href: "/matrix/", label: "matrix" },
  { href: "/cases/", label: "cases" },
];

export function SiteFooter({ totalTechniques }: { totalTechniques: number }) {
  const scrollToTop = () => {
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  return (
    <footer className="mt-20 w-full border-t border-border-subtle bg-canvas">
      <div className="mx-auto flex max-w-[1440px] flex-col gap-6 px-4 py-10 sm:flex-row sm:items-center sm:justify-between sm:px-8">
        <div className="space-y-2">
          <div className="flex items-center gap-2.5">
            <span className="flex size-6 items-center justify-center rounded-control bg-accent font-mono text-[11px] font-extrabold text-accent-foreground">
              <Terminal className="size-3" aria-hidden="true" />
            </span>
            <span className="font-mono text-sm font-bold tracking-tight text-cream">
              sec<span className="text-accent">://</span>
            </span>
            <span className="badge badge-neutral tabular-nums">{totalTechniques} playbooks</span>
          </div>
          <p className="font-mono text-xs text-muted-foreground">
            <span className="text-defensive">owasp</span> 2025-2026 ·{" "}
            <span className="text-cyan">mitre</span> att&amp;ck · d3fend ·{" "}
            <span className="text-magenta">atlas</span> ·{" "}
            <span className="text-warn">nist</span> · cisa baselines
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-4 sm:gap-6">
          <nav aria-label="Footer" className="flex flex-wrap items-center gap-5 font-mono text-xs">
            {FOOTER_LINKS.map((link) => (
              <Link
                key={link.href}
                href={link.href}
                className="text-muted-foreground transition-colors hover:text-cream"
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
            className="btn-square shrink-0"
          >
            <ArrowUp className="size-4" aria-hidden="true" />
          </button>
        </div>
      </div>
    </footer>
  );
}
