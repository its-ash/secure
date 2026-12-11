"use client";

import Link from "next/link";
import { ArrowLeft, CheckCircle2, ChevronDown } from "lucide-react";
import { useProgress } from "@/lib/progress";

export interface StageNavItem {
  id: number;
  slug: string;
  title: string;
}

interface StageSidebarProps {
  stageId: number;
  stageSlug: string;
  stageTitle: string;
  currentTechniqueId: number;
  items: StageNavItem[];
}

export function StageSidebar({
  stageId,
  stageSlug,
  stageTitle,
  currentTechniqueId,
  items,
}: StageSidebarProps) {
  const { hydrated, isMastered } = useProgress();
  const masteredCount = hydrated ? items.filter((item) => isMastered(item.id)).length : 0;
  const pct = items.length > 0 ? Math.round((masteredCount / items.length) * 100) : 0;

  const listMarkup = (
    <ul className="space-y-0.5">
      {items.map((item) => {
        const active = item.id === currentTechniqueId;
        const mastered = hydrated && isMastered(item.id);
        return (
          <li key={item.id}>
            <Link
              href={`/techniques/${item.slug}/`}
              aria-current={active ? "page" : undefined}
              className={`flex items-start gap-2.5 rounded-xl px-3 py-2 text-[13px] leading-snug transition-colors duration-150 ${
                active
                  ? "bg-accent-soft font-semibold text-accent"
                  : "font-medium text-muted-foreground hover:bg-surface-muted/70 hover:text-foreground"
              }`}
            >
              <span
                className={`mt-px w-6 shrink-0 font-mono text-[11px] tabular-nums ${
                  active ? "font-bold text-accent" : "opacity-60"
                }`}
              >
                {String(item.id).padStart(3, "0")}
              </span>
              <span className="line-clamp-2 flex-1">{item.title}</span>
              {mastered && (
                <CheckCircle2
                  className="mt-0.5 size-3.5 shrink-0 text-defensive"
                  aria-label="Mastered"
                />
              )}
            </Link>
          </li>
        );
      })}
    </ul>
  );

  return (
    <>
      <details className="edge-accordion group overflow-hidden rounded-card border border-border-subtle bg-surface lg:hidden">
        <summary className="flex min-h-12 cursor-pointer items-center justify-between gap-3 px-4 py-3 text-sm select-none">
          <span className="min-w-0 truncate">
            <span className="font-mono text-xs font-semibold text-muted-foreground tabular-nums">
              Stage {stageId} ·{" "}
            </span>
            <span className="font-semibold text-foreground">{stageTitle}</span>
          </span>
          <span className="flex shrink-0 items-center gap-2 font-mono text-xs font-semibold text-muted-foreground tabular-nums">
            {masteredCount}/{items.length}
            <ChevronDown
              className="size-4 transition-transform duration-150 group-open:rotate-180"
              aria-hidden="true"
            />
          </span>
        </summary>
        <nav
          aria-label={`Stage ${stageId} techniques`}
          className="max-h-80 overflow-y-auto border-t border-border-subtle bg-canvas p-2.5"
        >
          {listMarkup}
        </nav>
      </details>

      <aside
        aria-label={`Stage ${stageId} navigation`}
        className="sticky top-[calc(var(--header-height)+1.75rem)] hidden lg:block"
      >
        <div className="flex max-h-[calc(100dvh-var(--header-height)-3.5rem)] flex-col border-r border-border-subtle pr-4">
          <div className="space-y-2.5 pb-4">
            <Link
              href={`/stages/${stageSlug}/`}
              className="inline-flex items-center gap-1.5 text-xs font-semibold text-muted-foreground transition-colors hover:text-foreground"
            >
              <ArrowLeft className="size-3.5" aria-hidden="true" />
              <span className="tabular-nums">Stage {stageId}</span>
            </Link>
            <p className="font-display text-sm font-bold text-foreground">{stageTitle}</p>
            <div className="flex items-center gap-2.5 font-mono text-[11px] text-muted-foreground tabular-nums">
              <div className="meter flex-1" aria-hidden="true">
                <span style={{ width: `${pct}%` }} />
              </div>
              <span>
                {masteredCount}/{items.length}
              </span>
            </div>
          </div>
          <nav aria-label="Stage techniques" className="overflow-y-auto pt-1 pb-6">
            {listMarkup}
          </nav>
        </div>
      </aside>
    </>
  );
}
