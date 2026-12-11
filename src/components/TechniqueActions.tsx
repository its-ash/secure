"use client";

import { Bookmark, Check } from "lucide-react";
import { useProgress } from "@/lib/progress";
import { ProseText } from "@/components/ProseText";

export function TechniqueActions({ techniqueId }: { techniqueId: number }) {
  const { hydrated, isMastered, isBookmarked, toggleMastered, toggleBookmarked } = useProgress();
  const mastered = hydrated && isMastered(techniqueId);
  const bookmarked = hydrated && isBookmarked(techniqueId);

  return (
    <div className="flex flex-wrap items-center gap-2">
      <button
        type="button"
        onClick={() => toggleMastered(techniqueId)}
        aria-pressed={mastered}
        title="Mark as mastered (m)"
        className={`btn btn-sm ${
          mastered
            ? "!border-defensive !bg-defensive-soft !text-defensive"
            : "btn-secondary"
        }`}
      >
        <Check className="size-3.5" aria-hidden="true" />
        <span>{mastered ? "Mastered" : "Mark mastered"}</span>
      </button>

      <button
        type="button"
        onClick={() => toggleBookmarked(techniqueId)}
        aria-pressed={bookmarked}
        aria-label={bookmarked ? "Remove bookmark" : "Bookmark"}
        title={bookmarked ? "Remove bookmark" : "Bookmark"}
        className={`btn btn-sm btn-icon ${bookmarked ? "" : "btn-secondary"}`}
      >
        <Bookmark className={`size-3.5 ${bookmarked ? "fill-current" : ""}`} aria-hidden="true" />
      </button>
    </div>
  );
}

export function VerificationChecklist({
  techniqueId,
  steps,
}: {
  techniqueId: number;
  steps: string[];
}) {
  const { hydrated, isStepChecked, toggleStep } = useProgress();
  const checkedCount = hydrated
    ? steps.filter((_, idx) => isStepChecked(techniqueId, idx)).length
    : 0;

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-3">
        <h3 className="display-heading text-lg text-cream">
          <span className="text-accent">&gt;</span> verification checklist
        </h3>
        <span className="font-mono text-xs font-semibold text-muted-foreground tabular-nums">
          {checkedCount} / {steps.length} done
        </span>
      </div>
      <ul className="divide-y divide-border-subtle overflow-hidden rounded-card border border-border-subtle bg-surface">
        {steps.map((step, idx) => {
          const checked = hydrated && isStepChecked(techniqueId, idx);
          return (
            <li key={idx}>
              <label className="flex cursor-pointer items-start gap-3.5 px-5 py-4 transition-colors hover:bg-surface-muted/40">
                <input
                  type="checkbox"
                  checked={checked}
                  onChange={() => toggleStep(techniqueId, idx)}
                  className="mt-1.5 size-4 shrink-0 accent-accent"
                />
                <span
                  className={`reader-prose min-w-0 flex-1 transition-colors duration-150 ${
                    checked ? "text-muted-foreground line-through" : "text-cream"
                  }`}
                >
                  <ProseText text={step} />
                </span>
              </label>
            </li>
          );
        })}
      </ul>
    </div>
  );
}
