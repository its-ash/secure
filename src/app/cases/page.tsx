import type { Metadata } from "next";
import { REAL_WORLD_CASES } from "@/data/learning";
import { STAGES } from "@/data/curriculum";
import { RealWorldCases } from "@/components/RealWorldCases";
import { LearningMethod } from "@/components/LearningMethod";
import { StagePlaybookIndex } from "@/components/StagePlaybookIndex";

export const metadata: Metadata = {
  title: "Real-World Security Cases & Root Causes",
  description:
    "Documented breaches mapped to the stage and playbook that would have prevented them, from Heartbleed and Log4Shell to session-token theft and MCP tool poisoning.",
};

export default function CasesPage() {
  return (
    <div className="w-full">
      <header className="relative overflow-hidden border-b border-border-subtle bg-canvas">
        <div className="grid-fade pointer-events-none absolute inset-0" aria-hidden="true" />
        <div className="relative mx-auto max-w-7xl space-y-4 px-4 py-12 sm:px-6 sm:py-14 lg:px-8">
          <div className="flex flex-wrap items-center gap-2">
            <span className="tag-flat">
              <span className="size-2 rounded-full bg-live" aria-hidden="true" />
              case library
            </span>
            <span className="badge badge-neutral tabular-nums">
              {REAL_WORLD_CASES.length} incidents · {STAGES.length} stages
            </span>
          </div>
          <h1 className="editorial-caps text-4xl text-cream sm:text-5xl">
            what happens when the <span className="text-offensive">control is missing</span>
          </h1>
          <p className="max-w-[64ch] text-base leading-relaxed text-pretty text-muted-foreground">
            Every stage in this curriculum exists because real systems failed there. Each case
            below states what happened, the specific control that was absent, and the playbook that
            closes the gap, so the lesson is something you can implement rather than a story you
            remember.
          </p>
        </div>
      </header>

      <div className="mx-auto max-w-7xl space-y-16 px-4 py-10 sm:space-y-20 sm:px-6 sm:py-14 lg:px-8">
        <RealWorldCases />
        <LearningMethod />
        <StagePlaybookIndex />
      </div>
    </div>
  );
}
