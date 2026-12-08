import type { Metadata } from "next";
import Link from "next/link";
import { ArrowUpRight } from "lucide-react";
import { STAGES, getTechniquesByStage } from "@/data/curriculum";
import { getStageGuide } from "@/data/learning";
import { StageProgressPill } from "@/components/StageProgressPill";
import { StagePlaybookIndex } from "@/components/StagePlaybookIndex";
import { ProseText } from "@/components/ProseText";

export const metadata: Metadata = {
  title: "All 9 Curriculum Stages",
  description:
    "Browse all 9 progressive cybersecurity learning stages from classic Web/API security to Modern AI, Agentic, and MCP defense.",
};

const pad = (n: number) => String(n).padStart(3, "0");

const STAGE_TILE_COLORS = [
  "bg-pop-pink text-on-pop",
  "bg-pop-yellow text-on-pop",
  "bg-pop-coral text-on-dark-pop",
  "bg-pop-blue text-on-dark-pop",
  "bg-pop-teal text-on-dark-pop",
  "bg-pop-stone text-foreground",
  "bg-pop-yellow text-on-pop",
  "bg-pop-blue text-on-dark-pop",
  "bg-pop-pink text-on-pop",
];

export default function StagesIndexPage() {
  return (
    <div className="w-full">
      <header className="border-b border-border-strong bg-surface">
        <div className="mx-auto max-w-5xl space-y-4 px-4 py-12 sm:px-6 sm:py-14 lg:px-8">
          <div className="flex flex-wrap items-center gap-2">
            <span className="tag-flat bg-pop-pink text-on-pop">Curriculum</span>
            <span className="badge badge-neutral tabular-nums">9 stages · 121 playbooks</span>
          </div>
          <h1 className="editorial-caps text-4xl text-foreground sm:text-5xl">
            Nine progressive stages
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
            const tileColor = STAGE_TILE_COLORS[idx % STAGE_TILE_COLORS.length];
            const guide = getStageGuide(stage.id);

            return (
              <li key={stage.id}>
                <article className="card card-link grid grid-cols-1 gap-5 bg-surface p-6 sm:grid-cols-[4rem_minmax(0,1fr)] sm:gap-6">
                  <span
                    className={`flex size-12 shrink-0 items-center justify-center rounded-control font-display text-2xl font-extrabold tabular-nums ${tileColor}`}
                  >
                    {String(stage.id).padStart(2, "0")}
                  </span>

                  <div className="space-y-4">
                    <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
                      <div className="space-y-1">
                        <p className="font-mono text-xs font-bold text-muted-foreground tabular-nums">
                          #{pad(startId)} to #{pad(endId)}
                        </p>
                        <h2 className="display-heading text-2xl text-foreground sm:text-3xl">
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
                      <div className="rounded-control border border-border-strong bg-canvas px-4 py-3">
                        <p className="font-mono text-[11px] font-bold tracking-wider text-muted-foreground uppercase">
                          What breaks here
                        </p>
                        <p className="mt-1 max-w-[68ch] text-sm leading-relaxed text-foreground">
                          <ProseText text={guide.threatInOneLine} />
                        </p>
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
