import type { CatalogItem, Stage, Technique } from "@/types/curriculum";
import { ROADMAP_PHASES, ROADMAP_PHASE_COUNT, ROADMAP_TOTAL_MONTHS, STAGES } from "@/data/stages-meta";
import { stage1aTechniques } from "@/data/stages/stage-1a";
import { stage1bTechniques } from "@/data/stages/stage-1b";
import { stage2Techniques } from "@/data/stages/stage-2";
import { stage3Techniques } from "@/data/stages/stage-3";
import { stage4Techniques } from "@/data/stages/stage-4";
import { stage5Techniques } from "@/data/stages/stage-5";
import { stage6Techniques } from "@/data/stages/stage-6";
import { stage7Techniques } from "@/data/stages/stage-7";
import { stage8Techniques } from "@/data/stages/stage-8";
import { stage9Techniques } from "@/data/stages/stage-9";
import { stage10Techniques } from "@/data/stages/stage-10";

export { ROADMAP_PHASE_COUNT, ROADMAP_PHASES, ROADMAP_TOTAL_MONTHS, STAGES };

export const TECHNIQUES: Technique[] = [
  ...stage1aTechniques,
  ...stage1bTechniques,
  ...stage2Techniques,
  ...stage3Techniques,
  ...stage4Techniques,
  ...stage5Techniques,
  ...stage6Techniques,
  ...stage7Techniques,
  ...stage8Techniques,
  ...stage9Techniques,
  ...stage10Techniques,
].toSorted((a, b) => a.id - b.id);

const stageByIdMap = new Map<number, Stage>(STAGES.map((s) => [s.id, s]));
const stageBySlugMap = new Map<string, Stage>(STAGES.map((s) => [s.slug, s]));
const techniqueByIdMap = new Map<number, Technique>(TECHNIQUES.map((t) => [t.id, t]));
const techniqueBySlugMap = new Map<string, Technique>(TECHNIQUES.map((t) => [t.slug, t]));

export function getStageById(id: number): Stage | undefined {
  return stageByIdMap.get(id);
}

export function getStageBySlug(slug: string): Stage | undefined {
  return stageBySlugMap.get(slug);
}

export function getTechniqueById(id: number): Technique | undefined {
  return techniqueByIdMap.get(id);
}

export function getTechniqueBySlug(slug: string): Technique | undefined {
  return techniqueBySlugMap.get(slug);
}

export function getTechniquesByStage(stageId: number): Technique[] {
  return TECHNIQUES.filter((t) => t.stageId === stageId);
}

export function getAdjacentTechniques(id: number): {
  prev: Technique | null;
  next: Technique | null;
} {
  return {
    prev: techniqueByIdMap.get(id - 1) ?? null,
    next: techniqueByIdMap.get(id + 1) ?? null,
  };
}

export function getFirstTechniqueSlug(): string {
  return TECHNIQUES[0]?.slug ?? "01-sql-injection";
}

export const TOTAL_TECHNIQUES = TECHNIQUES.length;

export const TOTAL_STAGES = STAGES.length;

/** Highest technique id, used to validate persisted progress without a magic number. */
export const MAX_TECHNIQUE_ID = TECHNIQUES.at(-1)?.id ?? TOTAL_TECHNIQUES;

export function getCatalogItems(): CatalogItem[] {
  return TECHNIQUES.map((t) => ({
    id: t.id,
    slug: t.slug,
    stageId: t.stageId,
    title: t.title,
    type: t.type,
    difficulty: t.difficulty,
    summary: t.summary,
    quickExample: t.instantExamples.small,
    standards: t.standards,
    tools: t.handsOnPractice.tools,
    subtopicTitles: t.subtopics.map((s) => s.title),
  }));
}
