import Link from "next/link";
import { ArrowUpRight } from "lucide-react";
import { REAL_WORLD_CASES } from "@/data/learning";
import { getStageById } from "@/data/curriculum";
import { ProseText } from "@/components/ProseText";

/**
 * Quiet editorial incident footnote shown when a documented breach turned on this primitive.
 */
export function TechniqueCaseNote({ techniqueId }: { techniqueId: number }) {
  const cases = REAL_WORLD_CASES.filter((item) => item.techniqueIds.includes(techniqueId));
  if (cases.length === 0) return null;

  return (
    <aside
      aria-labelledby="case-note-heading"
      className="rounded-card border border-border-subtle bg-surface px-5 py-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 pb-3">
      <h3
            id="case-note-heading"
            className="font-mono text-xs font-bold tracking-wider text-accent uppercase"
          >
        real-world incident
      </h3>
        <Link
          href="/cases/"
          className="inline-flex items-center gap-1 text-xs font-semibold text-accent hover:underline"
        >
          All cases
          <ArrowUpRight className="size-3" aria-hidden="true" />
        </Link>
      </div>
      <ul className="space-y-4">
        {cases.map((incident) => {
          const stage = getStageById(incident.stageId);
          return (
            <li key={incident.id} className="space-y-1.5">
              <p className="display-heading font-display text-base font-bold text-cream">
                {incident.title}{" "}
                <span className="font-mono text-xs font-medium text-muted-foreground tabular-nums">
                  ({incident.year})
                </span>
              </p>
              <p className="reader-prose text-sm text-foreground">
                <ProseText text={incident.rootCause} />
              </p>
              <p className="rounded-control border border-border-subtle bg-code px-3 py-2 text-xs leading-relaxed text-cream">
                <span className="mr-1.5 font-mono text-[10px] font-bold tracking-wider text-accent uppercase">
                  trigger:
                </span>
                <ProseText text={incident.example} />
              </p>
              <p className="reader-prose text-sm text-muted-foreground">
                <span className="font-semibold text-foreground">Build instead: </span>
                <ProseText text={incident.lesson} />
              </p>
              {stage && (
                <Link
                  href={`/stages/${stage.slug}/`}
                  className="inline-flex items-center gap-1 pt-1 text-xs font-semibold text-accent hover:underline"
                >
                  Stage {stage.id} study guide
                  <ArrowUpRight className="size-3" aria-hidden="true" />
                </Link>
              )}
            </li>
          );
        })}
      </ul>
    </aside>
  );
}
