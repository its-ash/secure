import Link from "next/link";
import { ArrowUpRight } from "lucide-react";
import { REAL_WORLD_CASES } from "@/data/learning";
import { getStageById, getTechniqueById } from "@/data/curriculum";
import { ProseText } from "@/components/ProseText";

const CASE_DOTS = ["#ff6b6b", "#fde047", "#00ff9d", "#22d3ee", "#fb923c", "#e879f9"];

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
          <h2 id="cases-heading" className="display-heading text-3xl text-cream sm:text-4xl">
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
          const dotColor = CASE_DOTS[idx % CASE_DOTS.length];
          return (
            <li key={incident.id} className="card flex flex-col gap-3 overflow-hidden bg-surface">
              <div className="flex items-center justify-between gap-2 border-b border-border-subtle bg-surface-tint px-4 py-2.5">
                <span className="inline-flex items-center gap-2 font-mono text-xs font-bold text-cream tabular-nums">
                  <span
                    className="size-2 rounded-full"
                    style={{ backgroundColor: dotColor }}
                    aria-hidden="true"
                  />
                  {incident.year}
                </span>
                {stage && (
                  <Link
                    href={`/stages/${stage.slug}/`}
                    className="font-mono text-[11px] font-medium text-muted-foreground transition hover:text-foreground"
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
                <p className="rounded-control border border-border-subtle bg-code px-3 py-2 text-xs leading-relaxed text-cream">
                  <span className="mr-1.5 font-mono text-[10px] font-bold tracking-wider text-accent uppercase">
                    trigger:
                  </span>
                  <ProseText text={incident.example} />
                </p>
                <div className="mt-auto space-y-2 border-t border-border-subtle pt-3">
                  <p className="text-sm leading-relaxed text-cream">
                    <span className="font-mono text-[11px] font-bold tracking-wider text-cyan uppercase">
                      root cause
                    </span>{" "}
                    <ProseText text={incident.rootCause} />
                  </p>
                  <p className="text-sm leading-relaxed text-cream">
                    <span className="font-mono text-[11px] font-bold tracking-wider text-defensive uppercase">
                      what to build instead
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
