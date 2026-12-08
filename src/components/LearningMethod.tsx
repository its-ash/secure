import { PLAYBOOK_ANATOMY, STUDY_LOOP } from "@/data/learning";
import { ProseText } from "@/components/ProseText";

const PART_TONES = [
  "bg-pop-pink text-on-pop",
  "bg-pop-yellow text-on-pop",
  "bg-pop-blue text-on-dark-pop",
  "bg-pop-teal text-on-dark-pop",
  "bg-pop-coral text-on-dark-pop",
  "bg-pop-stone text-foreground",
  "bg-pop-yellow text-on-pop",
  "bg-pop-blue text-on-dark-pop",
  "bg-pop-pink text-on-pop",
];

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
          className="display-heading text-3xl text-foreground sm:text-4xl"
        >
          What every playbook teaches
        </h2>
        <p className="text-sm leading-relaxed font-medium text-pretty text-muted-foreground sm:text-base">
          Each of the 121 entries uses the same nine-part structure, so you always know where to
          find the mechanism, the exploitable code, the hardened rewrite, the caveat that breaks a
          naive fix, the edge case that bypasses it, and the telemetry that catches it.
        </p>
      </div>

      <ol className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {PLAYBOOK_ANATOMY.map((part, idx) => (
          <li key={part.title} className="card flex flex-col gap-3 bg-surface p-5">
            <div className="flex items-center gap-3">
              <span
                className={`flex size-8 shrink-0 items-center justify-center rounded-control font-mono text-xs font-bold tabular-nums ${
                  PART_TONES[idx % PART_TONES.length]
                }`}
                aria-hidden="true"
              >
                {part.label}
              </span>
              <h3 className="display-heading text-lg text-foreground">{part.title}</h3>
            </div>
            <p className="text-sm leading-relaxed text-muted-foreground">
              <ProseText text={part.detail} />
            </p>
          </li>
        ))}
      </ol>

      <div className="card overflow-hidden bg-surface">
        <div className="border-b border-border-strong bg-pop-yellow px-5 py-3.5 text-on-pop">
          <h3 className="font-display text-base font-extrabold tracking-wide uppercase">
            The study loop
          </h3>
          <p className="text-xs font-medium text-on-pop/85">
            Reading alone does not build the recall you need during a real review.
          </p>
        </div>
        <ol className="divide-y divide-border-subtle">
          {STUDY_LOOP.map((step, idx) => (
            <li key={step.title} className="flex items-start gap-4 px-5 py-4">
              <span
                className="mt-0.5 flex size-6 shrink-0 items-center justify-center rounded-full border border-border-strong bg-canvas font-mono text-xs font-bold text-foreground tabular-nums"
                aria-hidden="true"
              >
                {idx + 1}
              </span>
              <div className="min-w-0 space-y-1">
                <p className="text-sm font-bold text-foreground">
                  <span className="font-mono text-xs font-bold tracking-wider text-muted-foreground uppercase">
                    {step.label}
                  </span>
                  {" · "}
                  {step.title}
                </p>
                <p className="max-w-[68ch] text-sm leading-relaxed text-muted-foreground">
                  <ProseText text={step.detail} />
                </p>
              </div>
            </li>
          ))}
        </ol>
      </div>
    </section>
  );
}
