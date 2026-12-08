import type { Metadata } from "next";
import Link from "next/link";
import { ArrowUpRight, Check } from "lucide-react";
import { ROADMAP_PHASES, STAGES } from "@/data/curriculum";
import { PhaseProgressPill } from "@/components/StageProgressPill";
import { LearningMethod } from "@/components/LearningMethod";

export const metadata: Metadata = {
  title: "8-Month Practical Learning Roadmap",
  description:
    "Four-phase hands-on progression mirroring CIS Controls v8.1 and OWASP ASVS 5.0 using free, open-source labs.",
};

const PHASE_HEADER_STYLES = [
  "bg-pop-teal text-on-dark-pop",
  "bg-pop-yellow text-on-pop",
  "bg-pop-blue text-on-dark-pop",
  "bg-pop-pink text-on-pop",
];

export default function RoadmapPage() {
  const stageMap = new Map(STAGES.map((s) => [s.id, s]));

  return (
    <div className="w-full">
      <header className="border-b border-border-strong bg-surface">
        <div className="mx-auto max-w-5xl space-y-4 px-4 py-12 sm:px-6 sm:py-14 lg:px-8">
          <div className="flex flex-wrap items-center gap-2">
            <span className="tag-flat bg-pop-coral text-on-dark-pop">Roadmap</span>
            <span className="badge badge-neutral">4 phases · 8 months · Free labs</span>
          </div>
          <h1 className="editorial-caps text-4xl text-foreground sm:text-5xl">
            Eight months, four phases
          </h1>
          <p className="max-w-[60ch] text-base leading-relaxed text-pretty text-muted-foreground">
            Do not try to learn all 121 techniques at once. Sequence practice like CIS Controls
            v8.1 (IG1 before IG2 and IG3) and OWASP ASVS 5.0 (Level 1 to Level 3), using free labs.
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
            const headerBg = PHASE_HEADER_STYLES[idx % PHASE_HEADER_STYLES.length];

            return (
              <li key={phase.id} id={phase.id} className="scroll-mt-24">
                <section
                  aria-labelledby={`phase-title-${phase.id}`}
                  className="card-elevated overflow-hidden bg-surface"
                >
                  <div
                    className={`flex flex-wrap items-center justify-between gap-4 border-b border-border-strong px-6 py-4 ${headerBg}`}
                  >
                    <div className="flex flex-wrap items-center gap-3">
                      <span className="rounded-control bg-surface px-2.5 py-0.5 font-mono text-xs font-bold text-foreground uppercase tabular-nums">
                        Phase {idx + 1}
                      </span>
                      <span className="font-display text-base font-extrabold tracking-wide uppercase">
                        {phase.months}
                      </span>
                    </div>
                    <div className="rounded-full bg-surface px-3 py-1">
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
                    </div>

                    <div className="space-y-3">
                      <h3 className="display-heading text-xl text-foreground">Goals</h3>
                      <ul className="space-y-2.5">
                        {phase.goals.map((goal) => (
                          <li
                            key={goal}
                            className="flex items-start gap-3 text-sm leading-relaxed text-foreground sm:text-base"
                          >
                            <span className="mt-0.5 flex size-5 shrink-0 items-center justify-center rounded-full bg-pop-yellow text-on-pop">
                              <Check className="size-3 stroke-[3]" aria-hidden="true" />
                            </span>
                            <span>{goal}</span>
                          </li>
                        ))}
                      </ul>
                    </div>

                    <div className="space-y-3">
                      <h3 className="display-heading text-xl text-foreground">Free labs</h3>
                      <dl className="divide-y divide-border-subtle overflow-hidden rounded-control border border-border-strong bg-canvas">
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

                    <div className="rounded-control border border-border-strong bg-pop-yellow/20 px-5 py-4">
                      <p className="font-mono text-xs font-bold tracking-wider text-foreground uppercase">
                        Milestone deliverable
                      </p>
                      <p className="mt-1.5 text-sm leading-relaxed font-medium text-foreground sm:text-base">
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
          <span className="tag-flat bg-pop-yellow text-on-pop">Stage index</span>
          <h2
            id="roadmap-next-heading"
            className="mt-3 display-heading text-2xl text-foreground sm:text-3xl"
          >
            What you build in each stage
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
