import type { Metadata } from "next";
import Link from "next/link";
import { ArrowUpRight } from "lucide-react";
import { STAGES, TOTAL_STAGES, TOTAL_TECHNIQUES, getTechniquesByStage } from "@/data/curriculum";
import { getStageGuide } from "@/data/learning";
import { StageProgressPill } from "@/components/StageProgressPill";
import { StagePlaybookIndex } from "@/components/StagePlaybookIndex";
import { ProseText } from "@/components/ProseText";

export const metadata: Metadata = {
  title: `All ${TOTAL_STAGES} Curriculum Stages`,
  description:
    `Browse all ${TOTAL_STAGES} progressive cybersecurity learning stages from classic Web/API security to Modern AI, Agentic, MCP defense, and Adversary Tradecraft.`,
};

const pad = (n: number) => String(n).padStart(3, "0");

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

export default function StagesIndexPage() {
  return (
    <div className="w-full">
      <header className="relative overflow-hidden border-b border-border-subtle bg-canvas">
        <div className="grid-fade pointer-events-none absolute inset-0" aria-hidden="true" />
        <div className="relative mx-auto max-w-5xl space-y-4 px-4 py-12 sm:px-6 sm:py-14 lg:px-8">
          <div className="flex flex-wrap items-center gap-2">
            <span className="tag-flat">
              <span className="size-2 rounded-full bg-live" aria-hidden="true" />
              curriculum
            </span>
            <span className="badge badge-neutral tabular-nums">
              {TOTAL_STAGES} stages · {TOTAL_TECHNIQUES} playbooks
            </span>
          </div>
          <h1 className="editorial-caps text-4xl text-cream sm:text-5xl">
            progressive <span className="glow-green text-accent">stages</span>
          </h1>
          <p className="max-w-[60ch] text-base leading-relaxed text-pretty text-muted-foreground">
            Work through them in order to build trust-boundary intuition, or jump into one domain
            to review attacks, hardened fixes, production caveats, and edge cases. Every stage below
            also answers how to implement the control, how to prevent the whole class of weakness,
            and how to detect the behaviour in production.
          </p>
        </div>
      </header>

      <div className="mx-auto max-w-5xl px-4 py-10 sm:px-6 sm:py-14 lg:px-8">
        <ol className="space-y-5">
          {STAGES.map((stage, idx) => {
            const [startId, endId] = stage.techniqueRange;
            const techs = getTechniquesByStage(stage.id);
            const counts = {
              offensive: techs.filter((t) => t.type === "Offensive").length,
              defensive: techs.filter((t) => t.type === "Defensive").length,
              both: techs.filter((t) => t.type === "Both").length,
            };
            const dotColor = STAGE_DOT_COLORS[idx % STAGE_DOT_COLORS.length];
            const guide = getStageGuide(stage.id);

            return (
              <li key={stage.id}>
                <article className="card card-link grid grid-cols-1 gap-5 bg-surface p-6 sm:grid-cols-[4rem_minmax(0,1fr)] sm:gap-6">
                  <span className="relative flex size-12 shrink-0 items-center justify-center rounded-xl border border-border-subtle bg-surface-tint font-mono text-xl font-bold text-foreground tabular-nums">
                    {String(stage.id).padStart(2, "0")}
                    <span
                      className="absolute -top-1 -right-1 size-2.5 rounded-full border-2 border-surface"
                      style={{ backgroundColor: dotColor }}
                      aria-hidden="true"
                    />
                  </span>

                  <div className="space-y-4">
                    <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
                      <div className="space-y-1">
                        <p className="font-mono text-xs font-bold text-muted-foreground tabular-nums">
                          #{pad(startId)} to #{pad(endId)}
                        </p>
                        <h2 className="display-heading text-2xl text-cream sm:text-3xl">
                          <Link
                            href={`/stages/${stage.slug}/`}
                            className="transition-colors hover:text-accent"
                          >
                            {stage.title}
                          </Link>
                        </h2>
                      </div>
                      <StageProgressPill startId={startId} endId={endId} />
                    </div>

                    <p className="max-w-[68ch] text-sm leading-relaxed text-pretty text-muted-foreground sm:text-base">
                      {stage.overview}
                    </p>

                    {guide && (
                      <div className="space-y-3">
                        <div className="rounded-card border border-border-subtle bg-code px-4 py-3">
                          <p className="font-mono text-[11px] font-bold tracking-wider text-accent uppercase">
                            <span className="text-muted-foreground">~$</span> cat threat.txt
                          </p>
                          <p className="mt-1 max-w-[68ch] text-sm leading-relaxed text-cream">
                            <ProseText text={guide.threatInOneLine} />
                          </p>
                        </div>

                        <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
                          {[
                            guide.instantExamples.find((ex) => ex.kind === "small"),
                            guide.instantExamples.find((ex) => ex.kind === "tricky"),
                          ]
                            .filter((ex): ex is NonNullable<typeof ex> => Boolean(ex))
                            .map((ex) => (
                              <div
                                key={ex.label}
                                className={`rounded-control border bg-code px-3.5 py-2.5 space-y-1 ${
                                  ex.kind === "tricky" ? "border-warn/35" : "border-accent/30"
                                }`}
                              >
                                <p className="flex items-center gap-2 font-mono text-[11px] font-bold">
                                  <span
                                    className={
                                      ex.kind === "tricky" ? "text-warn uppercase" : "text-accent uppercase"
                                    }
                                  >
                                    {ex.kind === "tricky" ? "! tricky" : "> small"}
                                  </span>
                                  <span className="truncate text-cream-dim">{ex.label}</span>
                                </p>
                                <p className="text-xs leading-relaxed text-cream">
                                  <ProseText text={ex.example} />
                                </p>
                              </div>
                            ))}
                        </div>
                      </div>
                    )}

                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      <span className="badge tone-offensive tabular-nums">
                        {counts.offensive} offensive
                      </span>
                      <span className="badge tone-defensive tabular-nums">
                        {counts.defensive} defensive
                      </span>
                      <span className="badge tone-both tabular-nums">
                        {counts.both} dual-use
                      </span>
                      {stage.keyFrameworks.slice(0, 2).map((fw) => (
                        <span key={fw} className="badge badge-neutral hidden sm:inline-flex">
                          {fw}
                        </span>
                      ))}
                      <Link
                        href={`/stages/${stage.slug}/`}
                        className="btn btn-primary btn-sm ml-auto"
                        aria-label={`Open stage ${stage.id}: ${stage.shortTitle}`}
                      >
                        <span>Open stage</span>
                        <ArrowUpRight className="size-3.5" aria-hidden="true" />
                      </Link>
                    </div>
                  </div>
                </article>
              </li>
            );
          })}
        </ol>

        <div className="mt-14">
          <StagePlaybookIndex />
        </div>
      </div>
    </div>
  );
}
