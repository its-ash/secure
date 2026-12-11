import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { ArrowLeft, ArrowRight, ArrowUpRight } from "lucide-react";
import { STAGES, ROADMAP_TOTAL_MONTHS, getStageBySlug, getTechniquesByStage } from "@/data/curriculum";
import { StageProgressPill } from "@/components/StageProgressPill";
import { StageTechniqueList } from "@/components/StageTechniqueList";
import { StageLearningPanel } from "@/components/StageLearningPanel";

export function generateStaticParams() {
  return STAGES.map((stage) => ({ slug: stage.slug }));
}

export async function generateMetadata({
  params,
}: {
  params: Promise<{ slug: string }>;
}): Promise<Metadata> {
  const { slug } = await params;
  const stage = getStageBySlug(slug);
  if (!stage) return { title: "Stage Not Found" };
  return {
    title: `Stage ${stage.id}: ${stage.shortTitle}`,
    description: stage.overview,
  };
}

const pad = (n: number) => String(n).padStart(3, "0");

export default async function StageDetailPage({
  params,
}: {
  params: Promise<{ slug: string }>;
}) {
  const { slug } = await params;
  const stage = getStageBySlug(slug);
  if (!stage) notFound();

  const stageTechs = getTechniquesByStage(stage.id);
  const [startId, endId] = stage.techniqueRange;
  const prevStage = STAGES.find((s) => s.id === stage.id - 1) ?? null;
  const nextStage = STAGES.find((s) => s.id === stage.id + 1) ?? null;

  const syllabusRows = stageTechs.map((t) => ({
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
    subtopicCount: t.subtopics.length,
    caveatCount: t.caveats.length,
    edgeCount: t.edgeCases.length,
  }));

  return (
    <div className="w-full">
      <header className="relative overflow-hidden border-b border-border-subtle bg-canvas">
        <div className="grid-fade pointer-events-none absolute inset-0" aria-hidden="true" />
        <div className="relative mx-auto max-w-5xl space-y-6 px-4 py-10 sm:px-6 sm:py-14 lg:px-8">
          <nav
            aria-label="Breadcrumb"
            className="flex items-center gap-2 font-mono text-[11px] font-semibold tracking-wider text-muted-foreground uppercase"
          >
            <Link href="/stages/" className="transition-colors hover:text-foreground hover:underline">
              Stages
            </Link>
            <span aria-hidden="true">/</span>
            <span className="text-foreground tabular-nums">Stage {stage.id}</span>
          </nav>

          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">
              <span className="tag-flat tabular-nums">
                <span className="size-2 rounded-full bg-live" aria-hidden="true" />
                Stage {stage.id}
              </span>
              <span className="badge badge-neutral tabular-nums">
                #{pad(startId)} to #{pad(endId)}
              </span>
            </div>

            <h1 className="editorial-caps text-3xl text-cream sm:text-5xl">
              <span className="text-accent">stage {stage.id}</span>: {stage.title}
            </h1>

            <p className="max-w-[64ch] text-base leading-relaxed text-pretty text-muted-foreground">
              {stage.overview}
            </p>
          </div>

          <div className="rounded-card border border-border-subtle border-l-2 border-l-warn bg-code p-5">
            <p className="font-mono text-[11px] font-bold tracking-wider text-warn uppercase">
              <span aria-hidden="true">&gt;</span> field context
            </p>
            <p className="mt-1.5 max-w-[68ch] text-sm leading-relaxed text-cream sm:text-base">
              {stage.contextNote}
            </p>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-4 pt-1">
            <div className="flex flex-wrap gap-2">
              {stage.keyFrameworks.map((fw) => (
                <span key={fw} className="badge badge-neutral">
                  {fw}
                </span>
              ))}
            </div>
            <StageProgressPill startId={startId} endId={endId} />
          </div>
        </div>
      </header>

      <div className="mx-auto max-w-5xl space-y-12 px-4 py-10 sm:px-6 sm:py-14 lg:px-8">
        <section aria-labelledby="syllabus-heading" className="space-y-5">
          <div className="flex flex-wrap items-end justify-between gap-3">
            <h2
              id="syllabus-heading"
              className="display-heading text-3xl text-cream sm:text-4xl"
            >
              <span className="text-accent">$</span> syllabus{" "}
              <span className="text-muted-foreground tabular-nums">({stageTechs.length})</span>
            </h2>
            {stageTechs[0] && (
              <Link href={`/techniques/${stageTechs[0].slug}/`} className="btn btn-primary btn-sm">
                <span>Start with #{pad(stageTechs[0].id)}</span>
                <ArrowUpRight className="size-4" aria-hidden="true" />
              </Link>
            )}
          </div>
          <StageTechniqueList items={syllabusRows} />
        </section>

        <StageLearningPanel stageId={stage.id} />

        <nav
          aria-label="Stage navigation"
          className="grid grid-cols-1 gap-4 pt-2 sm:grid-cols-2"
        >
          {prevStage ? (
            <Link
              href={`/stages/${prevStage.slug}/`}
              className="group card card-link flex items-center gap-3 p-4"
            >
              <ArrowLeft className="size-4 shrink-0 text-cream" aria-hidden="true" />
              <div className="min-w-0">
                <p className="font-mono text-xs font-bold text-muted-foreground uppercase tabular-nums">
                  Previous · Stage {prevStage.id}
                </p>
                <p className="truncate text-sm font-bold text-cream">
                  {prevStage.shortTitle}
                </p>
              </div>
            </Link>
          ) : (
            <div className="hidden sm:block" />
          )}
          {nextStage ? (
            <Link
              href={`/stages/${nextStage.slug}/`}
              className="group card card-link flex items-center gap-3 p-4 text-right"
            >
              <div className="min-w-0 flex-1">
                <p className="font-mono text-xs font-bold text-muted-foreground uppercase tabular-nums">
                  Next · Stage {nextStage.id}
                </p>
                <p className="truncate text-sm font-bold text-cream">
                  {nextStage.shortTitle}
                </p>
              </div>
              <ArrowRight className="size-4 shrink-0 text-cream" aria-hidden="true" />
            </Link>
          ) : (
            <Link
              href="/roadmap/"
              className="group flex items-center gap-3 rounded-card border border-accent/40 bg-accent-soft p-4 text-right"
            >
              <div className="min-w-0 flex-1">
                <p className="font-mono text-xs font-bold uppercase text-accent opacity-80">
                  finished the stages?
                </p>
                <p className="truncate font-mono text-sm font-bold text-accent">
                  open the {ROADMAP_TOTAL_MONTHS}-month roadmap
                </p>
              </div>
              <ArrowUpRight className="size-4 shrink-0 text-accent" aria-hidden="true" />
            </Link>
          )}
        </nav>
      </div>
    </div>
  );
}
