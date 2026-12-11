"use client";

import { useRef, useState } from "react";
import { ChevronDown } from "lucide-react";
import type { EdgeCase } from "@/types/curriculum";
import { ProseText } from "@/components/ProseText";

export function EdgeCaseList({ edgeCases }: { edgeCases: EdgeCase[] }) {
  const containerRef = useRef<HTMLDivElement>(null);
  const [allExpanded, setAllExpanded] = useState(false);

  const toggleAll = () => {
    const next = !allExpanded;
    setAllExpanded(next);
    containerRef.current?.querySelectorAll("details").forEach((el) => {
      el.open = next;
    });
  };

  return (
    <section
      id="edge-cases"
      tabIndex={-1}
      className="scroll-mt-24 space-y-5 border-t border-border-subtle pt-10 outline-none"
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="font-display text-2xl font-bold tracking-tight text-cream">
          <span className="text-orange">04</span> edge cases &amp; bypasses
        </h2>
        <button type="button" onClick={toggleAll} className="btn btn-ghost btn-sm">
          {allExpanded ? "Collapse all" : "Expand all"}
        </button>
      </div>

      <div
        ref={containerRef}
        className="divide-y divide-border-subtle overflow-hidden rounded-card border border-border-subtle bg-surface"
      >
        {edgeCases.map((edge, idx) => (
          <details key={edge.title} open={idx === 0} className="edge-accordion group">
            <summary className="flex min-h-13 cursor-pointer items-center justify-between gap-4 px-5 py-3.5 text-[15px] font-semibold text-foreground select-none transition-colors hover:bg-surface-muted/40">
              <span className="flex items-baseline gap-3 leading-snug">
                <span className="font-mono text-xs font-medium text-accent tabular-nums">
                  {String(idx + 1).padStart(2, "0")}
                </span>
                <span>{edge.title}</span>
              </span>
              <ChevronDown
                className="size-4 shrink-0 text-muted-foreground transition-transform duration-200 group-open:rotate-180"
                aria-hidden="true"
              />
            </summary>
            <div className="space-y-4 border-t border-border-subtle bg-canvas/60 px-5 pt-4 pb-6 sm:pl-12">
              <div className="space-y-1">
                <p className="font-mono text-xs font-semibold tracking-wide text-offensive uppercase">
                  <span aria-hidden="true">! </span>scenario
                </p>
                <p className="reader-prose text-cream">
                  <ProseText text={edge.scenario} />
                </p>
              </div>
              <div className="rounded-control border border-warn/30 bg-code px-4 py-3 space-y-1">
                <p className="font-mono text-[11px] font-bold tracking-wider text-warn uppercase">
                  <span aria-hidden="true">&gt; </span>tricky example
                </p>
                <p className="text-sm leading-relaxed text-cream">
                  <ProseText text={edge.example} />
                </p>
              </div>
              <div className="space-y-1">
                <p className="font-mono text-xs font-semibold tracking-wide text-defensive uppercase">
                  <span aria-hidden="true">+ </span>mitigation
                </p>
                <p className="reader-prose text-cream">
                  <ProseText text={edge.mitigation} />
                </p>
              </div>
            </div>
          </details>
        ))}
      </div>
    </section>
  );
}
