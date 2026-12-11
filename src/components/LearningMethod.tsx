import { PLAYBOOK_ANATOMY, STUDY_LOOP } from "@/data/learning";
import { TOTAL_TECHNIQUES } from "@/data/curriculum";
import { ProseText } from "@/components/ProseText";

/**
 * Explains what a playbook contains and how to work through one, so a first
 * visit answers "what will I actually learn here?" before any technique is opened.
 */
export function LearningMethod() {
  return (
    <section aria-labelledby="learning-method-heading" className="space-y-8">
      <div className="max-w-[68ch] space-y-2">
        <h2
          id="learning-method-heading"
          className="display-heading text-3xl text-cream sm:text-4xl"
        >
          <span className="text-accent">$</span> what every playbook teaches
        </h2>
        <p className="text-sm leading-relaxed font-medium text-pretty text-muted-foreground sm:text-base">
          Each of the {TOTAL_TECHNIQUES} entries uses the same {PLAYBOOK_ANATOMY.length}-part structure, so you always know where to
          find the mechanism, the exploitable code, the hardened rewrite, the caveat that breaks a
          naive fix, the edge case that bypasses it, and the telemetry that catches it.
        </p>
      </div>

      <ol className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {PLAYBOOK_ANATOMY.map((part) => (
          <li key={part.title} className="card flex flex-col gap-3 bg-surface p-5">
            <div className="flex items-center gap-3">
              <span
                className="flex size-8 shrink-0 items-center justify-center rounded-lg border border-border-subtle bg-surface-tint font-mono text-xs font-bold text-foreground tabular-nums"
                aria-hidden="true"
              >
                {part.label}
              </span>
              <h3 className="display-heading text-base text-foreground">{part.title}</h3>
            </div>
            <p className="text-sm leading-relaxed text-muted-foreground">
              <ProseText text={part.detail} />
            </p>
            <p className="mt-auto rounded-control border border-border-subtle bg-code px-3 py-2 text-xs leading-relaxed text-cream">
              <span className="mr-1.5 font-mono text-[10px] font-bold tracking-wider text-accent uppercase">
                ex:
              </span>
              <ProseText text={part.example} />
            </p>
          </li>
        ))}
      </ol>

      <div className="card overflow-hidden bg-surface">
        <div className="border-b border-border-subtle bg-code px-5 py-3.5">
          <h3 className="font-mono text-sm font-bold tracking-wide text-accent uppercase">
            &gt; the study loop
          </h3>
          <p className="mt-0.5 text-xs text-muted-foreground">
            Reading alone does not build the recall you need during a real review.
          </p>
        </div>
        <ol className="divide-y divide-border-subtle">
          {STUDY_LOOP.map((step, idx) => (
            <li key={step.title} className="flex items-start gap-4 px-5 py-4">
              <span
                className="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-[0.25rem] border border-accent/40 bg-accent-soft font-mono text-xs font-bold text-accent tabular-nums"
                aria-hidden="true"
              >
                {idx + 1}
              </span>
              <div className="min-w-0 space-y-1">
                <p className="text-sm font-bold text-cream">
                  <span className="font-mono text-xs font-bold tracking-wider text-cyan uppercase">
                    {step.label}
                  </span>
                  {" · "}
                  {step.title}
                </p>
                <p className="max-w-[68ch] text-sm leading-relaxed text-muted-foreground">
                  <ProseText text={step.detail} />
                </p>
                <p className="max-w-[68ch] rounded-control border border-border-subtle bg-code px-3 py-2 text-xs leading-relaxed text-cream">
                  <span className="mr-1.5 font-mono text-[10px] font-bold tracking-wider text-accent uppercase">
                    ex:
                  </span>
                  <ProseText text={step.example} />
                </p>
              </div>
            </li>
          ))}
        </ol>
      </div>
    </section>
  );
}
