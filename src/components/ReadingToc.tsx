"use client";

import { useEffect, useRef } from "react";
import { useProgress } from "@/lib/progress";

interface TocItem {
  id: string;
  label: string;
}

interface ReadingTocProps {
  items: TocItem[];
  techniqueId: number;
  totalSteps: number;
}

const SHORTCUTS: Array<{ keys: string[]; label: string }> = [
  { keys: ["[", "]"], label: "Prev / next" },
  { keys: ["m"], label: "Mastered" },
  { keys: ["f"], label: "Focus" },
  { keys: ["/"], label: "Search" },
];

export function ReadingToc({ items, techniqueId, totalSteps }: ReadingTocProps) {
  const navRef = useRef<HTMLElement>(null);
  const { hydrated, isStepChecked } = useProgress();

  const verifiedCount = hydrated
    ? Array.from({ length: totalSteps }).filter((_, idx) => isStepChecked(techniqueId, idx)).length
    : 0;
  const pct = totalSteps > 0 ? Math.round((verifiedCount / totalSteps) * 100) : 0;

  useEffect(() => {
    const nav = navRef.current;
    if (!nav) return;

    const links = Array.from(nav.querySelectorAll<HTMLAnchorElement>("a[href^='#']"));
    if (links.length === 0) return;

    const supportsNative =
      typeof CSS !== "undefined" &&
      typeof CSS.supports === "function" &&
      CSS.supports("scroll-target-group", "auto");

    if (supportsNative) {
      const syncAria = () => {
        const current = nav.querySelector("a:target-current");
        links.forEach((link) => {
          link.setAttribute("aria-current", link === current ? "true" : "false");
        });
      };
      syncAria();
      document.addEventListener("scrollend", syncAria);
      return () => document.removeEventListener("scrollend", syncAria);
    }

    const sections = items
      .map((item) => document.getElementById(item.id))
      .filter((el): el is HTMLElement => Boolean(el));
    if (sections.length === 0) return;

    const setActiveId = (id: string) => {
      links.forEach((link) => {
        const active = link.getAttribute("href") === `#${id}`;
        link.classList.toggle("target-current", active);
        link.setAttribute("aria-current", active ? "true" : "false");
      });
    };

    setActiveId(sections[0].id);

    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) setActiveId(entry.target.id);
        }
      },
      { rootMargin: "-25% 0px -65% 0px", threshold: 0 },
    );

    sections.forEach((sec) => observer.observe(sec));
    return () => observer.disconnect();
  }, [items]);

  return (
    <div className="sticky top-[calc(var(--header-height)+1.75rem)] space-y-6 border-l border-border-subtle pl-5">
      <div className="space-y-2.5">
        <p className="eyebrow px-2.5">On this page</p>
        <nav ref={navRef} aria-label="On this page" className="toc-nav space-y-0.5">
          {items.map((item) => (
            <a
              key={item.id}
              href={`#${item.id}`}
              className="flex items-center gap-2 rounded-lg px-2.5 py-1.5 text-[13px] font-medium text-muted-foreground transition-colors duration-150 hover:text-foreground"
            >
              <span
                className="toc-dot size-1.5 shrink-0 rounded-full bg-border-strong"
                aria-hidden="true"
              />
              <span>{item.label}</span>
            </a>
          ))}
        </nav>
      </div>

      <div className="space-y-3 border-t border-border-subtle pt-5">
        <div className="flex items-center justify-between text-xs">
          <span className="font-medium text-muted-foreground">Lab checklist</span>
          <span className="font-mono font-semibold text-foreground tabular-nums">
            {verifiedCount}/{totalSteps}
          </span>
        </div>
        <div className="meter" aria-hidden="true">
          <span style={{ width: `${pct}%` }} />
        </div>

        <dl className="space-y-1.5 pt-2 text-[11px] text-muted-foreground">
          {SHORTCUTS.map((s) => (
            <div key={s.label} className="flex items-center justify-between gap-2">
              <dt>{s.label}</dt>
              <dd className="flex gap-1">
                {s.keys.map((k) => (
                  <kbd key={k} className="kbd">
                    {k}
                  </kbd>
                ))}
              </dd>
            </div>
          ))}
        </dl>
      </div>
    </div>
  );
}
