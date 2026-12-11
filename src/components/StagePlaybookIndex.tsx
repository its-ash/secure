import Link from "next/link";
import { ArrowUpRight, Ban, Radar, TriangleAlert, Wrench } from "lucide-react";
import { STAGES, getTechniquesByStage } from "@/data/curriculum";
import { getStageGuide } from "@/data/learning";
import { ProseText } from "@/components/ProseText";

const STAGE_DOTS = [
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

const COLUMNS = [
  {
    key: "implement" as const,
    title: "Implement",
    icon: Wrench,
    tone: "tone-defensive",
  },
  {
    key: "prevent" as const,
    title: "Prevent",
    icon: Ban,
    tone: "tone-offensive",
  },
  {
    key: "detect" as const,
    title: "Detect",
    icon: Radar,
    tone: "tone-both",
  },
];

/**
 * Landing-page index of the engineering work behind each stage: the concrete
 * controls to build, the structural change that removes the weakness class, the
 * telemetry that proves it is working, and one real caveat and edge case pulled
 * from that stage's playbooks so the trade-offs are visible before you commit.
 */
export function StagePlaybookIndex({ limit }: { limit?: number }) {
  const stages = typeof limit === "number" ? STAGES.slice(0, limit) : STAGES;

  return (
    <section
      id="stage-playbook-index"
      aria-labelledby="stage-playbook-heading"
      className="scroll-mt-24 space-y-6"
    >
      <div className="max-w-[68ch] space-y-2">
        <h2
          id="stage-playbook-heading"
          className="display-heading text-3xl text-cream sm:text-4xl"
        >
          <span className="text-accent">$</span> implement, prevent, detect
        </h2>
        <p className="text-sm leading-relaxed font-medium text-pretty text-muted-foreground sm:text-base">
          Every stage below answers the same three questions in engineering terms, then shows one
          caveat and one edge case taken from its own playbooks. Open a stage to see what you would
          actually build, what breaks the naive version, and which signal catches the behaviour in
          production.
        </p>
      </div>

      <ol className="space-y-4">
        {stages.map((stage, idx) => {
          const guide = getStageGuide(stage.id);
          if (!guide) return null;

          const techniques = getTechniquesByStage(stage.id);
          const caveat = techniques.flatMap((t) => t.caveats.map((c) => ({ tech: t, caveat: c })))[0];
          const edge = techniques.flatMap((t) => t.edgeCases.map((e) => ({ tech: t, edge: e })))[0];
          const [startId, endId] = stage.techniqueRange;
          const dotColor = STAGE_DOTS[idx % STAGE_DOTS.length];

          return (
            <li key={stage.id}>
              <details className="edge-accordion group card overflow-hidden bg-surface">
                <summary className="flex cursor-pointer flex-wrap items-center justify-between gap-3 px-5 py-4 select-none">
                  <span className="flex items-center gap-3">
                    <span
                      className="relative flex size-9 shrink-0 items-center justify-center rounded-xl border border-border-subtle bg-surface-tint font-mono text-xs font-bold text-foreground tabular-nums"
                      aria-hidden="true"
                    >
                      {String(stage.id).padStart(2, "0")}
                      <span
                        className="absolute -top-0.5 -right-0.5 size-2 rounded-full"
                        style={{ backgroundColor: dotColor }}
                      />
                    </span>
                    <span className="space-y-0.5">
                      <span className="block display-heading text-lg leading-tight text-cream">
                        {stage.shortTitle}
                      </span>
                      <span className="block font-mono text-xs font-medium text-muted-foreground tabular-nums">
                        #{String(startId).padStart(3, "0")} to #{String(endId).padStart(3, "0")} ·{" "}
                        {techniques.length} playbooks
                      </span>
                    </span>
                  </span>
                  <span className="font-mono text-[11px] font-bold tracking-wider text-muted-foreground uppercase group-open:hidden">
                    Open
                  </span>
                  <span className="hidden font-mono text-[11px] font-bold tracking-wider text-muted-foreground uppercase group-open:inline">
                    Close
                  </span>
                </summary>

                  <div className="space-y-5 border-t border-border-subtle bg-canvas/60 px-5 pt-5 pb-6">
                  <p className="max-w-[68ch] text-sm leading-relaxed font-medium text-cream">
                    <ProseText text={guide.threatInOneLine} />
                  </p>

                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                    {guide.instantExamples.map((item) => (
                      <div
                        key={item.label}
                        className={`rounded-control border bg-code px-3.5 py-3 space-y-1.5 ${
                          item.kind === "tricky" ? "border-warn/35" : "border-accent/30"
                        }`}
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <span
                            className={`badge font-mono uppercase ${
                              item.kind === "tricky" ? "tone-warn" : "tone-accent"
                            }`}
                          >
                            {item.kind === "tricky" ? "tricky" : "small"}
                          </span>
                          <span className="font-mono text-xs font-bold text-cream">
                            {item.label}
                          </span>
                        </div>
                        <p className="text-xs leading-relaxed text-cream">
                          <ProseText text={item.example} />
                        </p>
                      </div>
                    ))}
                  </div>

                  <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
                    {COLUMNS.map((column) => {
                      const Icon = column.icon;
                      return (
                        <div
                          key={column.key}
                          className="rounded-control border border-border-strong bg-surface p-4"
                        >
                          <p className="flex items-center gap-2">
                            <Icon className="size-3.5 shrink-0 text-foreground" aria-hidden="true" />
                            <span className={`badge ${column.tone} font-mono uppercase`}>
                              {column.title}
                            </span>
                          </p>
                          <ul className="mt-3 space-y-2.5">
                            {guide[column.key].map((item) => (
                              <li
                                key={item}
                                className="text-sm leading-relaxed text-cream"
                              >
                                <ProseText text={item} />
                              </li>
                            ))}
                          </ul>
                        </div>
                      );
                    })}
                  </div>

                  {caveat && edge && (
                    <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                      <div className="rounded-card border border-warn/30 border-l-2 border-l-warn bg-warn-soft/40 p-4">
                        <p className="flex items-center gap-2 font-mono text-[11px] font-bold tracking-wider text-foreground uppercase">
                          <TriangleAlert className="size-3.5 shrink-0" aria-hidden="true" />
                          Caveat to plan for
                        </p>
                        <p className="mt-1.5 text-sm font-bold text-foreground">
                          {caveat.caveat.title}
                        </p>
                        <p className="mt-1 text-sm leading-relaxed text-foreground">
                          <ProseText text={caveat.caveat.detail} />
                        </p>
                        <p className="mt-2 rounded-control border border-border-subtle bg-code px-3 py-2 text-xs leading-relaxed text-cream">
                          <span className="mr-1.5 font-mono text-[11px] font-bold tracking-wider text-warn uppercase">
                            ex:
                          </span>
                          <ProseText text={caveat.caveat.example} />
                        </p>
                        <Link
                          href={`/techniques/${caveat.tech.slug}/#caveats`}
                          className="mt-2 inline-flex items-center gap-1 font-mono text-[11px] font-bold text-foreground uppercase underline underline-offset-2"
                        >
                          #{String(caveat.tech.id).padStart(3, "0")} caveats
                          <ArrowUpRight className="size-3" aria-hidden="true" />
                        </Link>
                      </div>

                      <div className="rounded-control border border-border-strong bg-surface-muted/70 p-4">
                        <p className="flex items-center gap-2 font-mono text-[11px] font-bold tracking-wider text-foreground uppercase">
                          <TriangleAlert className="size-3.5 shrink-0" aria-hidden="true" />
                          Edge case that bypasses a naive fix
                        </p>
                        <p className="mt-1.5 text-sm font-bold text-foreground">{edge.edge.title}</p>
                        <p className="mt-1 text-sm leading-relaxed text-foreground">
                          <ProseText text={edge.edge.scenario} />
                        </p>
                        <p className="mt-2 rounded-control border border-warn/30 bg-code px-3 py-2 text-xs leading-relaxed text-cream">
                          <span className="mr-1.5 font-mono text-[11px] font-bold tracking-wider text-warn uppercase">
                            tricky:
                          </span>
                          <ProseText text={edge.edge.example} />
                        </p>
                        <p className="mt-2 text-sm leading-relaxed text-foreground">
                          <span className="font-mono text-[11px] font-bold tracking-wider text-muted-foreground uppercase">
                            Mitigation
                          </span>{" "}
                          <ProseText text={edge.edge.mitigation} />
                        </p>
                        <Link
                          href={`/techniques/${edge.tech.slug}/#edge-cases`}
                          className="mt-2 inline-flex items-center gap-1 font-mono text-[11px] font-bold text-foreground uppercase underline underline-offset-2"
                        >
                          #{String(edge.tech.id).padStart(3, "0")} edge cases
                          <ArrowUpRight className="size-3" aria-hidden="true" />
                        </Link>
                      </div>
                    </div>
                  )}

                  <div className="rounded-control border border-border-strong bg-code px-4 py-3">
                    <p className="font-mono text-[11px] font-bold tracking-wider text-accent uppercase">
                      misconception this stage corrects
                    </p>
                    <p className="mt-1 text-sm font-bold text-cream">
                      {guide.misconception.title}
                    </p>
                    <p className="mt-1 max-w-[68ch] text-sm leading-relaxed text-cream">
                      <ProseText text={guide.misconception.detail} />
                    </p>
                    <p className="mt-2 rounded-control border border-border-subtle bg-surface px-3 py-2 text-xs leading-relaxed text-cream">
                      <span className="mr-1.5 font-mono text-[11px] font-bold tracking-wider text-warn uppercase">
                        ex:
                      </span>
                      <ProseText text={guide.misconception.example} />
                    </p>
                  </div>

                  <Link
                    href={`/stages/${stage.slug}/`}
                    className="btn btn-primary btn-sm"
                    aria-label={`Open stage ${stage.id}: ${stage.shortTitle}`}
                  >
                    <span>Open stage {stage.id}</span>
                    <ArrowUpRight className="size-3.5" aria-hidden="true" />
                  </Link>
                </div>
              </details>
            </li>
          );
        })}
      </ol>

      {typeof limit === "number" && limit < STAGES.length && (
        <Link href="/stages/#stage-playbook-index" className="btn btn-secondary btn-sm">
          <span>All {STAGES.length} stage breakdowns</span>
          <ArrowUpRight className="size-4" aria-hidden="true" />
        </Link>
      )}
    </section>
  );
}
