"use client";

import { useState } from "react";
import Link from "next/link";
import { ArrowRight, ArrowUpRight, Check, ChevronLeft, ChevronRight } from "lucide-react";
import type { CatalogItem, Stage } from "@/types/curriculum";
import { ProseText } from "@/components/ProseText";
import { useProgress } from "@/lib/progress";

interface HomeShowcaseProps {
  items: CatalogItem[];
  stages: Stage[];
  roadmapMonths: number;
}

const STAGE_DOT_COLORS = [
  "#00ff9d",
  "#22d3ee",
  "#fde047",
  "#e879f9",
  "#fb923c",
  "#ff6b6b",
  "#4ade80",
  "#38bdf8",
  "#f472b6",
  "#a78bfa",
];

const CURRICULUM_TIERS = [
  {
    code: "01",
    title: "web, api & identity",
    subtitle: "injection, auth, sessions, ad & zero trust",
    href: "/stages/",
  },
  {
    code: "02",
    title: "systems & cloud runtime",
    subtitle: "memory safety, ebpf, kubernetes, iam",
    href: "/stages/",
  },
  {
    code: "03",
    title: "supply chain & crypto",
    subtitle: "sbom, slsa, tls 1.3, pqc, secrets",
    href: "/stages/",
  },
  {
    code: "04",
    title: "dfir, ai & mcp defense",
    subtitle: "detection, llm prompt/tool security, gateways",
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

  const unreadItems = hydrated ? items.filter((item) => !masteredIds.includes(item.id)) : items;
  const activePool = unreadItems.length > 0 ? unreadItems : items;
  const activeItem =
    activePool[((queueOffset % activePool.length) + activePool.length) % activePool.length] ??
    items[0];

  return (
    <div className="w-full">
      {/* Hero: terminal boot sequence */}
      <section className="relative overflow-hidden border-b border-border-subtle">
        <div className="grid-fade pointer-events-none absolute inset-0" aria-hidden="true" />
        <div className="relative mx-auto max-w-[1440px] px-4 py-14 sm:px-8 md:py-20">
          <div className="grid grid-cols-1 items-center gap-12 lg:grid-cols-2">
            {/* Left: terminal hero */}
            <div>
              <div className="mb-7 inline-flex items-center gap-2.5 rounded-control border border-accent/30 bg-accent-soft px-4 py-2">
                <span className="pulse-dot size-2 rounded-full bg-accent" aria-hidden="true" />
                <span className="font-mono text-xs text-accent tabular-nums">
                  {stages.length} stages online · {items.length} playbooks · updated 2026
                </span>
              </div>

              <h1 className="mb-6 font-mono text-4xl leading-[1.15] font-extrabold tracking-tight text-cream sm:text-5xl lg:text-[3.4rem]">
                <span className="text-foreground">master real</span>{" "}
                <span className="glow-green text-accent">security</span>
                <br />
                one{" "}
                <span className="relative inline-block">
                  <span className="relative z-10">boundary</span>
                  <span
                    aria-hidden="true"
                    className="absolute inset-x-0 bottom-1.5 z-0 h-3.5 bg-accent/20"
                  />
                </span>{" "}
                at a time
                <span className="cursor-blink" aria-hidden="true" />
              </h1>

              <p className="mb-8 max-w-lg font-mono text-sm leading-relaxed text-muted-foreground sm:text-base">
                <span className="prompt-prefix">~$</span> every stage runs foundations →
                intermediate → advanced → expert. no toy checklists: real exploit mechanics,
                hardened rewrites, production caveats, and detection signals.
              </p>

              <div className="flex flex-wrap items-center gap-3">
                <Link href="#tracks" className="btn btn-primary btn-lg">
                  <span>browse stages</span>
                  <ArrowRight className="size-4" aria-hidden="true" />
                </Link>
                {activeItem && (
                  <Link
                    href={`/techniques/${activeItem.slug}/`}
                    className="btn btn-secondary btn-lg"
                  >
                    <span>
                      {masteredCount > 0 ? `continue #${pad(activeItem.id)}` : "start #001"}
                    </span>
                    <ArrowUpRight className="size-4" aria-hidden="true" />
                  </Link>
                )}
              </div>

              <div className="mt-10 grid max-w-md grid-cols-3 gap-6">
                <div>
                  <p className="glow-green font-mono text-2xl font-extrabold text-accent tabular-nums">
                    {stages.length}
                  </p>
                  <p className="mt-1 font-mono text-xs text-muted-foreground">stages</p>
                </div>
                <div>
                  <p className="font-mono text-2xl font-extrabold text-cyan tabular-nums">
                    {items.length}
                  </p>
                  <p className="mt-1 font-mono text-xs text-muted-foreground">playbooks</p>
                </div>
                <div>
                  <p className="font-mono text-2xl font-extrabold text-warn tabular-nums">
                    {masteredCount > 0 ? `${pct}%` : `${roadmapMonths}mo`}
                  </p>
                  <p className="mt-1 font-mono text-xs text-muted-foreground">
                    {masteredCount > 0 ? "mastered" : "roadmap"}
                  </p>
                </div>
              </div>
            </div>

            {/* Right: terminal window */}
            <div className="relative">
              <div className="card-elevated overflow-hidden bg-surface">
                <div className="flex items-center justify-between gap-2 border-b border-border-subtle bg-surface-tint px-4 py-3">
                  <div className="flex items-center gap-2">
                    <span className="size-3 rounded-full bg-[#ff5f56]" aria-hidden="true" />
                    <span className="size-3 rounded-full bg-[#ffbd2e]" aria-hidden="true" />
                    <span className="size-3 rounded-full bg-[#27c93f]" aria-hidden="true" />
                    <span className="ml-2 font-mono text-xs text-muted-foreground">
                      sec:~/curriculum.map
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                    {masteredCount}/{items.length} done
                  </span>
                </div>

                <div className="p-6 font-mono sm:p-7">
                  <p className="mb-4 text-xs text-muted-foreground">
                    <span className="text-accent">sec@lab</span>:
                    <span className="text-cyan">~</span>$ ls stages/
                  </p>
                  <div className="space-y-4">
                    {CURRICULUM_TIERS.map((tier) => (
                      <Link
                        key={tier.code}
                        href={tier.href}
                        className="group -mx-2 flex items-center gap-4 rounded-control p-2 transition hover:bg-surface-tint"
                      >
                        <span className="flex size-9 shrink-0 items-center justify-center rounded-[0.25rem] border border-accent/40 bg-accent-soft font-mono text-xs font-bold text-accent">
                          {tier.code}
                        </span>
                        <div className="min-w-0 flex-1">
                          <p className="text-sm font-semibold text-cream">{tier.title}</p>
                          <p className="truncate text-xs text-muted-foreground">{tier.subtitle}</p>
                        </div>
                        <Check
                          className="size-4 shrink-0 text-accent opacity-60 transition group-hover:opacity-100"
                          aria-hidden="true"
                        />
                      </Link>
                    ))}
                  </div>

                  {activeItem && (
                    <div className="mt-5 rounded-card border border-border-subtle bg-code p-4">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[11px] text-muted-foreground tabular-nums">
                          <span className="text-warn">up next</span> · #{pad(activeItem.id)} · stage{" "}
                          {activeItem.stageId}
                        </span>
                        <div className="flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => setQueueOffset((o) => o - 1)}
                            aria-label="Previous playbook in queue"
                            className="inline-flex size-7 cursor-pointer items-center justify-center rounded-[0.25rem] border border-border-subtle bg-surface-tint text-muted-foreground transition hover:border-accent hover:text-accent"
                          >
                            <ChevronLeft className="size-3.5" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            onClick={() => setQueueOffset((o) => o + 1)}
                            aria-label="Next playbook in queue"
                            className="inline-flex size-7 cursor-pointer items-center justify-center rounded-[0.25rem] border border-border-subtle bg-surface-tint text-muted-foreground transition hover:border-accent hover:text-accent"
                          >
                            <ChevronRight className="size-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      </div>
                      <Link
                        href={`/techniques/${activeItem.slug}/`}
                        className="group mt-2 flex items-center justify-between gap-3"
                      >
                        <span className="truncate text-sm font-semibold text-cream group-hover:text-accent">
                          {activeItem.title}
                        </span>
                        <ArrowUpRight
                          className="size-4 shrink-0 text-muted-foreground transition group-hover:-translate-y-0.5 group-hover:translate-x-0.5 group-hover:text-accent"
                          aria-hidden="true"
                        />
                      </Link>
                      <p className="mt-2 line-clamp-2 font-sans text-xs leading-relaxed text-cream-dim">
                        <span className="mr-1.5 font-mono text-[10px] font-bold tracking-wider text-accent uppercase">
                          ex:
                        </span>
                        <ProseText text={activeItem.quickExample} />
                      </p>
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
                        <span className="text-[11px] text-accent tabular-nums">{pct}%</span>
                      </div>
                    </div>
                  )}

                  <p className="mt-5 text-xs text-muted-foreground">
                    <span className="text-accent">sec@lab</span>:
                    <span className="text-cyan">~</span>$ <span className="cursor-blink" aria-hidden="true" />
                  </p>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Stage tracks: terminal cards */}
      <section
        id="tracks"
        aria-labelledby="tracks-heading"
        className="border-b border-border-subtle"
      >
        <div className="mx-auto max-w-[1440px] px-4 py-14 sm:px-8 md:py-16">
          <div className="mb-8 flex flex-wrap items-end justify-between gap-4">
            <div className="space-y-1.5">
              <p className="eyebrow">$ ls stages/</p>
              <h2 id="tracks-heading" className="display-heading text-2xl text-cream sm:text-3xl">
                pick a security stage
              </h2>
            </div>
            <Link href="/stages/" className="btn btn-secondary btn-sm">
              <span>all {stages.length} stages</span>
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
                  className="card card-link group relative flex flex-col gap-5 p-6"
                >
                  <div className="flex items-start justify-between gap-3">
                    <span className="flex size-11 shrink-0 items-center justify-center rounded-[0.25rem] border border-border-strong bg-code font-mono text-base font-bold text-foreground tabular-nums">
                      {String(stage.id).padStart(2, "0")}
                    </span>
                    <div className="flex items-center gap-2">
                      <span className="rounded-[0.25rem] border border-border-subtle px-2 py-1 font-mono text-[10px] text-muted-foreground tabular-nums">
                        #{pad(startId)}-{pad(endId)}
                      </span>
                      <ArrowUpRight
                        className="size-4 text-muted-foreground transition group-hover:-translate-y-0.5 group-hover:translate-x-0.5 group-hover:text-accent"
                        aria-hidden="true"
                      />
                    </div>
                  </div>

                  <div className="space-y-2.5">
                    <h3 className="font-mono text-base font-bold leading-snug text-cream">
                      {stage.shortTitle}
                    </h3>
                    <p className="line-clamp-2 text-xs leading-relaxed text-muted-foreground">
                      {stage.overview}
                    </p>
                    <p className="line-clamp-3 rounded-control border border-border-subtle bg-code px-2.5 py-2 text-[11px] leading-relaxed text-cream">
                      <ProseText text={stage.quickExample} />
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
                    <span className="font-mono text-xs text-accent tabular-nums">
                      {counts.mastered > 0
                        ? `${counts.mastered}/${counts.total} done`
                        : (stage.keyFrameworks[0]?.split(" ")[0] ?? "standards").toLowerCase()}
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
