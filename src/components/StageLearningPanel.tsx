import Link from "next/link";
import { ArrowUpRight, Ban, Radar, Wrench } from "lucide-react";
import { getCasesForStage, getStageGuide } from "@/data/learning";
import { getTechniqueById } from "@/data/curriculum";
import { ProseText } from "@/components/ProseText";

const COLUMNS = [
  {
    key: "implement" as const,
    title: "implement",
    blurb: "Concrete engineering moves, in the order you would actually make them.",
    icon: Wrench,
    tone: "border-b border-l-2 border-l-defensive text-defensive",
  },
  {
    key: "prevent" as const,
    title: "prevent",
    blurb: "The structural change that removes the whole class of weakness.",
    icon: Ban,
    tone: "border-b border-l-2 border-l-offensive text-offensive",
  },
  {
    key: "detect" as const,
    title: "detect",
    blurb: "Telemetry that shows the behaviour, so a rule can be written today.",
    icon: Radar,
    tone: "border-b border-l-2 border-l-both text-both",
  },
];

/**
 * Per-stage study guide: what the threat looks like, how to build and verify the
 * control, and which real incidents failed at exactly this layer.
 */
export function StageLearningPanel({ stageId }: { stageId: number }) {
  const guide = getStageGuide(stageId);
  if (!guide) return null;
  const cases = getCasesForStage(stageId);

  return (
    <section aria-labelledby="stage-guide-heading" className="space-y-8">
      <div className="max-w-[68ch] space-y-2">
        <h2
          id="stage-guide-heading"
          className="display-heading text-3xl text-cream sm:text-4xl"
        >
          <span className="text-accent">$</span> study guide
        </h2>
        <p className="text-sm leading-relaxed font-medium text-pretty text-muted-foreground sm:text-base">
          <ProseText text={guide.threatInOneLine} />
        </p>
      </div>

      <div className="space-y-3">
        <h3 className="font-mono text-xs font-bold tracking-wider text-accent uppercase">
          <span aria-hidden="true">&gt;</span> instant examples (small &amp; tricky)
        </h3>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {guide.instantExamples.map((item) => (
            <div
              key={item.label}
              className={`rounded-card border bg-code p-4 space-y-2 ${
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
                <p className="font-mono text-xs font-bold text-cream">{item.label}</p>
              </div>
              <p className="text-sm leading-relaxed text-cream">
                <ProseText text={item.example} />
              </p>
            </div>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {COLUMNS.map((column) => {
          const Icon = column.icon;
          return (
            <div key={column.key} className="card flex flex-col overflow-hidden bg-surface">
              <div
                className={`flex items-start gap-3 border-b border-border-strong px-4 py-3 ${column.tone}`}
              >
                <Icon className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                <div>
                  <h3 className="font-display text-sm font-bold tracking-wide uppercase">
                    {column.title}
                  </h3>
                  <p className="text-xs font-medium opacity-85">{column.blurb}</p>
                </div>
              </div>
              <ul className="flex-1 divide-y divide-border-subtle">
                {guide[column.key].map((item) => (
                  <li key={item} className="px-4 py-3 text-sm leading-relaxed text-cream">
                    <ProseText text={item} />
                  </li>
                ))}
              </ul>
            </div>
          );
        })}
      </div>

      <div className="rounded-card border border-warn/30 border-l-2 border-l-warn bg-warn-soft/40 p-5 space-y-2.5">
        <span className="badge tone-warn">common misconception</span>
        <p className="display-heading text-lg text-cream">{guide.misconception.title}</p>
        <p className="max-w-[68ch] text-sm leading-relaxed text-muted-foreground sm:text-base">
          <ProseText text={guide.misconception.detail} />
        </p>
        <p className="rounded-control border border-border-subtle bg-code px-3.5 py-2.5 text-sm leading-relaxed text-cream">
          <span className="mr-2 font-mono text-[11px] font-bold tracking-wider text-warn uppercase">
            ex:
          </span>
          <ProseText text={guide.misconception.example} />
        </p>
      </div>

      {cases.length > 0 && (
        <div className="space-y-3">
          <h3 className="display-heading text-2xl text-cream">real-world cases</h3>
          <p className="max-w-[68ch] text-sm leading-relaxed text-muted-foreground">
            Public incidents where this stage decided the outcome. Read the root cause first, then
            the playbook that would have changed it.
          </p>
          <ul className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {cases.map((incident) => (
              <li key={incident.id} className="card flex flex-col gap-3 bg-surface p-5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="badge badge-neutral font-mono tabular-nums">
                    {incident.year}
                  </span>
                  <h4 className="display-heading text-lg text-foreground">{incident.title}</h4>
                </div>
                <p className="text-sm leading-relaxed text-foreground">
                  <ProseText text={incident.whatHappened} />
                </p>
                <p className="rounded-control border border-border-subtle bg-code px-3.5 py-2.5 text-xs leading-relaxed text-cream">
                  <span className="mr-2 font-mono text-[11px] font-bold tracking-wider text-accent uppercase">
                    trigger:
                  </span>
                  <ProseText text={incident.example} />
                </p>
                <div className="space-y-2 border-t border-border-subtle pt-3">
                  <p className="text-sm leading-relaxed text-muted-foreground">
                    <span className="font-mono text-[11px] font-bold tracking-wider text-foreground uppercase">
                      Root cause
                    </span>{" "}
                    <ProseText text={incident.rootCause} />
                  </p>
                  <p className="text-sm leading-relaxed text-muted-foreground">
                    <span className="font-mono text-[11px] font-bold tracking-wider text-foreground uppercase">
                      Lesson
                    </span>{" "}
                    <ProseText text={incident.lesson} />
                  </p>
                </div>
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {incident.techniqueIds.map((id) => {
                    const technique = getTechniqueById(id);
                    if (!technique) return null;
                    return (
                      <Link
                        key={id}
                        href={`/techniques/${technique.slug}/`}
                        className="chip"
                      >
                        <span className="font-mono tabular-nums">
                          #{String(id).padStart(3, "0")}
                        </span>
                        <span>{technique.title}</span>
                        <ArrowUpRight className="size-3" aria-hidden="true" />
                      </Link>
                    );
                  })}
                </div>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
