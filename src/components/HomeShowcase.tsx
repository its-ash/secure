"use client";

import { useState } from "react";
import Link from "next/link";
import { ArrowRight, ArrowUpRight, Check, ChevronLeft, ChevronRight } from "lucide-react";
import type { CatalogItem, Stage } from "@/types/curriculum";
import { useProgress } from "@/lib/progress";

interface HomeShowcaseProps {
  items: CatalogItem[];
  stages: Stage[];
  roadmapMonths: number;
}

const STAGE_DOT_COLORS = [
  "#f1e05a",
  "#dea584",
  "#3572A5",
  "#4ade80",
  "#38bdf8",
  "#c084fc",
  "#f87171",
  "#fb923c",
  "#2dd4bf",
  "#a78bfa",
];

const CURRICULUM_TIERS = [
  {
    code: "01",
    title: "Web, API & Identity",
    subtitle: "injection, auth, sessions, AD & Zero Trust",
    href: "/stages/",
  },
  {
    code: "02",
    title: "Systems & Cloud Runtime",
    subtitle: "memory safety, eBPF, Kubernetes, IAM",
    href: "/stages/",
  },
  {
    code: "03",
    title: "Supply Chain & Crypto",
    subtitle: "SBOM, SLSA, TLS 1.3, PQC, secrets",
    href: "/stages/",
  },
  {
    code: "04",
    title: "DFIR, AI & MCP Defense",
    subtitle: "detection, LLM prompt/tool security, gateways",
    href: "/stages/",
  },
];

const pad = (n: number) => String(n).padStart(3, "0");

export function HomeShowcase({ items, stages, roadmapMonths }: HomeShowcaseProps) {
  const { hydrated, masteredIds } = useProgress();
  const [queueOffset, setQueueOffset] = useState(0);

  const stageCountMap = new Map<number, { total: number; mastered: number }>();
  for (const item of items) {
    const entry = stageCountMap.get(item.stageId) ?? { total: 0, mastered: 0 };
    entry.total += 1;
    if (hydrated && masteredIds.includes(item.id)) entry.mastered += 1;
    stageCountMap.set(item.stageId, entry);
  }

  const masteredCount = hydrated ? masteredIds.length : 0;
  const pct = items.length > 0 ? Math.round((masteredCount / items.length) * 100) : 0;

  const unreadItems = hydrated
    ? items.filter((item) => !masteredIds.includes(item.id))
    : items;
  const activePool = unreadItems.length > 0 ? unreadItems : items;
  const activeItem =
    activePool[((queueOffset % activePool.length) + activePool.length) % activePool.length] ??
    items[0];

  return (
    <div className="w-full">
      {/* Hero Section with signature quiz.itsash.in grid-fade */}
      <section className="relative overflow-hidden border-b border-border-subtle">
        <div className="grid-fade pointer-events-none absolute inset-0" aria-hidden="true" />
        <div className="relative mx-auto max-w-[1440px] px-4 py-14 sm:px-8 md:py-20">
          <div className="grid grid-cols-1 items-center gap-12 lg:grid-cols-2">
            {/* Left: Editorial terminal hero */}
            <div>
              <div className="mb-7 inline-flex items-center gap-2.5 rounded-xl border border-border-subtle bg-surface-tint px-4 py-2">
                <span className="pulse-dot size-2 rounded-full bg-live" aria-hidden="true" />
                <span className="font-mono text-xs text-foreground tabular-nums">
                  {stages.length} stages live · {items.length} playbooks · OWASP &amp; MITRE 2026
                </span>
              </div>

              <h1 className="mb-6 font-mono text-4xl leading-tight font-extrabold tracking-tight text-foreground sm:text-5xl lg:text-[3.5rem]">
                Master real security,
                <br />
                one{" "}
                <span className="relative inline-block">
                  <span className="relative z-10">boundary</span>
                  <span
                    aria-hidden="true"
                    className="absolute inset-x-0 bottom-1.5 z-0 h-3.5 bg-foreground/12"
                  />
                </span>{" "}
                at a time.
              </h1>

              <p className="mb-8 max-w-lg text-base leading-relaxed text-muted-foreground sm:text-lg">
                Every stage runs foundations → intermediate → advanced → expert. No toy
                checklists — real exploit mechanics, hardened rewrites, production caveats, and
                detection signals.
              </p>

              <div className="flex flex-wrap items-center gap-3">
                <Link href="#tracks" className="btn btn-primary btn-lg">
                  <span>Browse stages</span>
                  <ArrowRight className="size-4" aria-hidden="true" />
                </Link>
                {activeItem && (
                  <Link href={`/techniques/${activeItem.slug}/`} className="btn btn-secondary btn-lg">
                    <span>
                      {masteredCount > 0 ? `Continue #${pad(activeItem.id)}` : "Start #001"}
                    </span>
                    <ArrowUpRight className="size-4" aria-hidden="true" />
                  </Link>
                )}
              </div>

              <div className="mt-10 grid max-w-md grid-cols-3 gap-6">
                <div>
                  <p className="font-mono text-2xl font-extrabold text-foreground tabular-nums">
                    {stages.length}
                  </p>
                  <p className="mt-1 font-mono text-xs text-muted-foreground">stages</p>
                </div>
                <div>
                  <p className="font-mono text-2xl font-extrabold text-foreground tabular-nums">
                    {items.length}
                  </p>
                  <p className="mt-1 font-mono text-xs text-muted-foreground">playbooks</p>
                </div>
                <div>
                  <p className="font-mono text-2xl font-extrabold text-foreground tabular-nums">
                    {masteredCount > 0 ? `${pct}%` : `${roadmapMonths}mo`}
                  </p>
                  <p className="mt-1 font-mono text-xs text-muted-foreground">
                    {masteredCount > 0 ? "mastered" : "roadmap"}
                  </p>
                </div>
              </div>
            </div>

            {/* Right: Terminal curriculum.map window */}
            <div className="relative">
              <div className="card-elevated overflow-hidden bg-surface">
                <div className="flex items-center justify-between gap-2 border-b border-border-subtle bg-surface-tint px-4 py-3.5">
                  <div className="flex items-center gap-2">
                    <span className="size-3 rounded-full bg-[#ff5f56]" aria-hidden="true" />
                    <span className="size-3 rounded-full bg-[#ffbd2e]" aria-hidden="true" />
                    <span className="size-3 rounded-full bg-[#27c93f]" aria-hidden="true" />
                    <span className="ml-2 font-mono text-xs text-muted-foreground">
                      curriculum.map
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                    {masteredCount}/{items.length} done
                  </span>
                </div>

                <div className="space-y-4 p-6 sm:p-7">
                  {CURRICULUM_TIERS.map((tier) => (
                    <Link
                      key={tier.code}
                      href={tier.href}
                      className="group flex items-center gap-4 rounded-xl p-2 -mx-2 transition hover:bg-surface-tint"
                    >
                      <span className="flex size-9 shrink-0 items-center justify-center rounded-xl bg-ink-solid font-mono text-xs font-bold text-ink-foreground">
                        {tier.code}
                      </span>
                      <div className="min-w-0 flex-1">
                        <p className="font-mono text-sm font-semibold text-foreground">
                          {tier.title}
                        </p>
                        <p className="truncate font-mono text-xs text-muted-foreground">
                          {tier.subtitle}
                        </p>
                      </div>
                      <Check
                        className="size-4 shrink-0 text-muted-foreground transition group-hover:text-foreground"
                        aria-hidden="true"
                      />
                    </Link>
                  ))}

                  {activeItem && (
                    <div className="mt-4 rounded-xl border border-border-subtle bg-canvas/80 p-4">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                          up next · #{pad(activeItem.id)} · stage {activeItem.stageId}
                        </span>
                        <div className="flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => setQueueOffset((o) => o - 1)}
                            aria-label="Previous playbook in queue"
                            className="inline-flex size-7 cursor-pointer items-center justify-center rounded-lg border border-border-subtle bg-surface-tint text-muted-foreground transition hover:border-border-strong hover:text-foreground"
                          >
                            <ChevronLeft className="size-3.5" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            onClick={() => setQueueOffset((o) => o + 1)}
                            aria-label="Next playbook in queue"
                            className="inline-flex size-7 cursor-pointer items-center justify-center rounded-lg border border-border-subtle bg-surface-tint text-muted-foreground transition hover:border-border-strong hover:text-foreground"
                          >
                            <ChevronRight className="size-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      </div>
                      <Link
                        href={`/techniques/${activeItem.slug}/`}
                        className="group mt-2 flex items-center justify-between gap-3"
                      >
                        <span className="truncate font-mono text-sm font-semibold text-foreground group-hover:underline">
                          {activeItem.title}
                        </span>
                        <ArrowUpRight
                          className="size-4 shrink-0 text-muted-foreground transition group-hover:-translate-y-0.5 group-hover:translate-x-0.5 group-hover:text-foreground"
                          aria-hidden="true"
                        />
                      </Link>
                      <div className="mt-3 flex items-center gap-3">
                        <div
                          className="meter flex-1"
                          role="progressbar"
                          aria-valuemin={0}
                          aria-valuemax={items.length}
                          aria-valuenow={masteredCount}
                          aria-label="Overall curriculum progress"
                        >
                          <span style={{ width: `${Math.max(pct, 2)}%` }} />
                        </div>
                        <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                          {pct}%
                        </span>
                      </div>
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Stage Tracks Grid matching quiz.itsash.in track cards */}
      <section
        id="tracks"
        aria-labelledby="tracks-heading"
        className="border-b border-border-subtle"
      >
        <div className="mx-auto max-w-[1440px] px-4 py-14 sm:px-8 md:py-16">
          <div className="mb-8 flex flex-wrap items-end justify-between gap-4">
            <div className="space-y-1.5">
              <p className="eyebrow">curriculum tracks</p>
              <h2 id="tracks-heading" className="display-heading text-2xl text-foreground sm:text-3xl">
                Pick a security stage
              </h2>
            </div>
            <Link href="/stages/" className="btn btn-secondary btn-sm">
              <span>All {stages.length} stages</span>
              <ArrowUpRight className="size-3.5" aria-hidden="true" />
            </Link>
          </div>

          <div className="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
            {stages.map((stage, idx) => {
              const counts = stageCountMap.get(stage.id) ?? { total: 0, mastered: 0 };
              const [startId, endId] = stage.techniqueRange;
              const dotColor = STAGE_DOT_COLORS[idx % STAGE_DOT_COLORS.length];

              return (
                <Link
                  key={stage.id}
                  href={`/stages/${stage.slug}/`}
                  className="group relative flex flex-col gap-5 rounded-2xl border border-border-subtle bg-surface p-6 transition hover:border-border-strong hover:bg-surface-tint"
                >
                  <div className="flex items-start justify-between gap-3">
                    <span className="flex size-11 shrink-0 items-center justify-center rounded-xl border border-border-subtle bg-surface-tint font-mono text-base font-bold text-foreground tabular-nums">
                      {String(stage.id).padStart(2, "0")}
                    </span>
                    <div className="flex items-center gap-2">
                      <span className="rounded-lg border border-border-subtle px-2 py-1 font-mono text-[10px] text-muted-foreground tabular-nums">
                        #{pad(startId)}-{pad(endId)}
                      </span>
                      <ArrowUpRight
                        className="size-4 text-muted-foreground transition group-hover:-translate-y-0.5 group-hover:translate-x-0.5 group-hover:text-foreground"
                        aria-hidden="true"
                      />
                    </div>
                  </div>

                  <div className="space-y-2">
                    <h3 className="font-mono text-base font-bold leading-snug text-foreground">
                      {stage.shortTitle}
                    </h3>
                    <p className="line-clamp-3 text-xs leading-relaxed text-muted-foreground">
                      {stage.overview}
                    </p>
                  </div>

                  <div className="mt-auto flex items-center justify-between border-t border-border-subtle pt-4">
                    <div className="flex items-center gap-2">
                      <span
                        className="size-2.5 rounded-full"
                        style={{ backgroundColor: dotColor }}
                        aria-hidden="true"
                      />
                      <span className="font-mono text-xs text-muted-foreground tabular-nums">
                        {counts.total} playbooks
                      </span>
                    </div>
                    <span className="font-mono text-xs text-muted-foreground tabular-nums">
                      {counts.mastered > 0
                        ? `${counts.mastered}/${counts.total} done`
                        : stage.keyFrameworks[0]?.split(" ")[0] ?? "standards"}
                    </span>
                  </div>
                </Link>
              );
            })}
          </div>
        </div>
      </section>
    </div>
  );
}
