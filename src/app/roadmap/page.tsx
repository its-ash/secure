import type { Metadata } from "next";
import Link from "next/link";
import { ArrowUpRight, Check } from "lucide-react";
import { ROADMAP_PHASE_COUNT, ROADMAP_PHASES, ROADMAP_TOTAL_MONTHS, STAGES, TOTAL_TECHNIQUES } from "@/data/curriculum";
import { PhaseProgressPill } from "@/components/StageProgressPill";
import { LearningMethod } from "@/components/LearningMethod";
import { ProseText } from "@/components/ProseText";

export const metadata: Metadata = {
  title: `${ROADMAP_TOTAL_MONTHS}-Month Practical Learning Roadmap`,
  description:
    `${ROADMAP_PHASE_COUNT}-phase hands-on progression mirroring CIS Controls v8.1 and OWASP ASVS 5.0 using free, open-source labs.`,
};

const PHASE_DOT_COLORS = ["#4ade80", "#f1e05a", "#38bdf8", "#c084fc", "#f87171"];

export default function RoadmapPage() {
  const stageMap = new Map(STAGES.map((s) => [s.id, s]));

  return (
    <div className="w-full">
      <header className="relative overflow-hidden border-b border-border-subtle bg-canvas">
        <div className="grid-fade pointer-events-none absolute inset-0" aria-hidden="true" />
        <div className="relative mx-auto max-w-5xl space-y-4 px-4 py-12 sm:px-6 sm:py-14 lg:px-8">
          <div className="flex flex-wrap items-center gap-2">
            <span className="tag-flat">
              <span className="size-2 rounded-full bg-live" aria-hidden="true" />
              roadmap
            </span>
            <span className="badge badge-neutral">
              {ROADMAP_PHASE_COUNT} phases · {ROADMAP_TOTAL_MONTHS} months · Free labs
            </span>
          </div>
          <h1 className="editorial-caps text-4xl text-cream sm:text-5xl">
            {ROADMAP_TOTAL_MONTHS} <span className="glow-green text-accent">months</span>,{" "}
            {ROADMAP_PHASE_COUNT} phases
          </h1>
          <p className="max-w-[60ch] text-base leading-relaxed text-pretty text-muted-foreground">
            Do not try to learn all {TOTAL_TECHNIQUES} techniques at once. Sequence practice like CIS
            Controls v8.1 (IG1 before IG2 and IG3) and OWASP ASVS 5.0 (Level 1 to Level 3), using
            free labs.
          </p>
        </div>
      </header>

      <div className="mx-auto max-w-5xl space-y-14 px-4 py-10 sm:px-6 sm:py-14 lg:px-8">
        <LearningMethod />

        <ol className="space-y-8">
          {ROADMAP_PHASES.map((phase, idx) => {
            const coveredStages = phase.stageIds
              .map((id) => stageMap.get(id))
              .filter((s): s is NonNullable<typeof s> => Boolean(s));
            const ranges = coveredStages.map((s) => s.techniqueRange);
            const dotColor = PHASE_DOT_COLORS[idx % PHASE_DOT_COLORS.length];

            return (
              <li key={phase.id} id={phase.id} className="scroll-mt-24">
                <section
                  aria-labelledby={`phase-title-${phase.id}`}
                  className="card-elevated overflow-hidden bg-surface"
                >
                  <div className="flex flex-wrap items-center justify-between gap-4 border-b border-border-subtle bg-surface-tint px-6 py-4">
                    <div className="flex flex-wrap items-center gap-3">
                      <span
                        className="size-2.5 rounded-full"
                        style={{ backgroundColor: dotColor }}
                        aria-hidden="true"
                      />
                      <span className="rounded-[0.25rem] bg-accent px-2.5 py-0.5 font-mono text-xs font-bold text-accent-foreground uppercase tabular-nums">
                        phase {idx + 1}
                      </span>
                      <span className="font-mono text-sm font-semibold text-foreground">
                        {phase.months}
                      </span>
                    </div>
                    <div className="rounded-lg border border-border-subtle bg-surface px-3 py-1">
                      <PhaseProgressPill ranges={ranges} />
                    </div>
                  </div>

                  <div className="space-y-8 p-6 sm:p-8">
                    <div className="space-y-2">
                      <h2
                        id={`phase-title-${phase.id}`}
                        className="display-heading text-3xl text-foreground sm:text-4xl"
                      >
                        {phase.title}
                      </h2>
                      <p className="max-w-[64ch] text-sm leading-relaxed text-pretty text-muted-foreground sm:text-base">
                        {phase.summary}
                      </p>
                      <p className="rounded-control border border-border-subtle bg-code px-4 py-3 text-sm leading-relaxed text-cream">
                        <span className="mr-2 font-mono text-[11px] font-bold tracking-wider text-accent uppercase">
                          ex:
                        </span>
                        <ProseText text={phase.quickExample} />
                      </p>
                    </div>

                    <div className="space-y-3">
                      <h3 className="display-heading text-xl text-foreground">Goals</h3>
                      <ul className="space-y-2.5">
                        {phase.goals.map((goal) => (
                          <li
                            key={goal}
                            className="flex items-start gap-3 text-sm leading-relaxed text-foreground sm:text-base"
                          >
                            <span className="mt-0.5 flex size-5 shrink-0 items-center justify-center rounded-[0.25rem] border border-defensive/40 bg-defensive-soft text-defensive">
                              <Check className="size-3 stroke-[3]" aria-hidden="true" />
                            </span>
                            <span>{goal}</span>
                          </li>
                        ))}
                      </ul>
                    </div>

                    <div className="space-y-3">
                      <h3 className="display-heading text-xl text-foreground">Free labs</h3>
                      <dl className="divide-y divide-border-subtle overflow-hidden rounded-xl border border-border-subtle bg-canvas">
                        {phase.freeLabs.map((lab) => (
                          <div key={lab.name} className="px-4 py-3.5">
                            <dt className="font-bold text-foreground">{lab.name}</dt>
                            <dd className="mt-0.5 text-sm leading-relaxed text-muted-foreground">
                              {lab.focus}
                            </dd>
                          </div>
                        ))}
                      </dl>
                    </div>

                    <div className="rounded-card border border-border-subtle border-l-2 border-l-accent bg-code px-5 py-4">
                      <p className="font-mono text-xs font-bold tracking-wider text-accent uppercase">
                        &gt; milestone deliverable
                      </p>
                      <p className="mt-1.5 text-sm leading-relaxed text-cream sm:text-base">
                        {phase.milestoneDeliverable}
                      </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 pt-1">
                      {coveredStages.map((stage) => (
                        <Link
                          key={stage.id}
                          href={`/stages/${stage.slug}/`}
                          className="chip"
                        >
                          <span className="font-mono tabular-nums">{stage.id}.</span>
                          <span>{stage.shortTitle}</span>
                          <ArrowUpRight className="size-3.5" aria-hidden="true" />
                        </Link>
                      ))}
                    </div>
                  </div>
                </section>
              </li>
            );
          })}
        </ol>

        <section
          aria-labelledby="roadmap-next-heading"
          className="card bg-surface p-6 text-foreground"
        >
          <span className="tag-flat">stage index</span>
          <h2
            id="roadmap-next-heading"
            className="display-heading mt-3 text-2xl text-cream sm:text-3xl"
          >
            what you build in each stage
          </h2>
          <p className="mt-2 max-w-[68ch] text-sm leading-relaxed text-muted-foreground sm:text-base">
            The roadmap tells you when to study a domain. The stage index tells you what to
            implement, which structural change removes the weakness class, which telemetry proves it
            works, and which caveat or edge case will break a naive version.
          </p>
          <Link
            href="/stages/#stage-playbook-index"
            className="btn btn-primary btn-sm mt-4"
          >
            <span>Implement, prevent, detect by stage</span>
            <ArrowUpRight className="size-3.5" aria-hidden="true" />
          </Link>
        </section>
      </div>
    </div>
  );
}
