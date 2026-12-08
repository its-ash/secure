import Link from "next/link";
import { ArrowUpRight } from "lucide-react";
import { REAL_WORLD_CASES } from "@/data/learning";
import { getStageById, getTechniqueById } from "@/data/curriculum";
import { ProseText } from "@/components/ProseText";

const CASE_TONES = [
  "bg-pop-pink text-on-pop",
  "bg-pop-yellow text-on-pop",
  "bg-pop-teal text-on-dark-pop",
  "bg-pop-blue text-on-dark-pop",
  "bg-pop-coral text-on-dark-pop",
  "bg-pop-stone text-foreground",
];

/**
 * Landing-page incident library: the failure modes behind each stage, told as
 * what happened, why the control was missing, and which playbook fixes it.
 */
export function RealWorldCases({ limit }: { limit?: number }) {
  const sorted = [...REAL_WORLD_CASES].toSorted((a, b) => b.year - a.year);
  const cases = typeof limit === "number" ? sorted.slice(0, limit) : sorted;

  return (
    <section aria-labelledby="cases-heading" className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="max-w-[68ch] space-y-2">
          <h2 id="cases-heading" className="display-heading text-3xl text-foreground sm:text-4xl">
            Real cases, real root causes
          </h2>
          <p className="text-sm leading-relaxed font-medium text-pretty text-muted-foreground sm:text-base">
            Every stage exists because real systems failed there. These are the public incidents
            that show what the missing control costs, and the playbooks that close the gap.
          </p>
        </div>
        {typeof limit === "number" ? (
          <Link href="/cases/" className="btn btn-secondary btn-sm">
            <span>All {REAL_WORLD_CASES.length} cases</span>
            <ArrowUpRight className="size-4" aria-hidden="true" />
          </Link>
        ) : (
          <span className="badge badge-neutral font-mono tabular-nums">
            {REAL_WORLD_CASES.length} documented cases
          </span>
        )}
      </div>

      <ul className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
        {cases.map((incident, idx) => {
          const stage = getStageById(incident.stageId);
          const tone = CASE_TONES[idx % CASE_TONES.length];
          return (
            <li key={incident.id} className="card flex flex-col gap-3 overflow-hidden bg-surface">
              <div
                className={`flex items-center justify-between gap-2 border-b border-border-strong px-4 py-2 ${tone}`}
              >
                <span className="font-mono text-xs font-bold tabular-nums">{incident.year}</span>
                {stage && (
                  <Link
                    href={`/stages/${stage.slug}/`}
                    className="font-mono text-[11px] font-bold uppercase underline underline-offset-2"
                  >
                    Stage {stage.id}
                  </Link>
                )}
              </div>

              <div className="flex flex-1 flex-col gap-3 px-4 pb-4">
                <h3 className="display-heading text-lg leading-tight text-foreground">
                  {incident.title}
                </h3>
                <p className="text-sm leading-relaxed text-muted-foreground">
                  <ProseText text={incident.whatHappened} />
                </p>
                <div className="mt-auto space-y-2 border-t border-border-subtle pt-3">
                  <p className="text-sm leading-relaxed text-foreground">
                    <span className="font-mono text-[11px] font-bold tracking-wider text-muted-foreground uppercase">
                      Root cause
                    </span>{" "}
                    <ProseText text={incident.rootCause} />
                  </p>
                  <p className="text-sm leading-relaxed text-foreground">
                    <span className="font-mono text-[11px] font-bold tracking-wider text-muted-foreground uppercase">
                      What to build instead
                    </span>{" "}
                    <ProseText text={incident.lesson} />
                  </p>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {incident.techniqueIds.slice(0, 2).map((id) => {
                    const technique = getTechniqueById(id);
                    if (!technique) return null;
                    return (
                      <Link key={id} href={`/techniques/${technique.slug}/`} className="chip">
                        <span className="font-mono tabular-nums">
                          #{String(id).padStart(3, "0")}
                        </span>
                        <span className="max-w-[18ch] truncate">{technique.title}</span>
                        <ArrowUpRight className="size-3 shrink-0" aria-hidden="true" />
                      </Link>
                    );
                  })}
                  {incident.techniqueIds.length > 2 && (
                    <span className="badge badge-neutral font-mono tabular-nums">
                      +{incident.techniqueIds.length - 2} more
                    </span>
                  )}
                </div>
              </div>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
