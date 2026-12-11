import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { ArrowLeft, ArrowRight } from "lucide-react";
import {
  TECHNIQUES,
  getAdjacentTechniques,
  getStageById,
  getTechniqueById,
  getTechniqueBySlug,
  getTechniquesByStage,
} from "@/data/curriculum";
import { highlightCode } from "@/lib/highlight";
import { ExampleTabs } from "@/components/ExampleTabs";
import { TechniqueActions, VerificationChecklist } from "@/components/TechniqueActions";
import { ProseText } from "@/components/ProseText";
import { ReaderToolbar } from "@/components/ReaderToolbar";
import { ReadingToc } from "@/components/ReadingToc";
import { StageSidebar } from "@/components/StageSidebar";
import { EdgeCaseList } from "@/components/EdgeCaseList";
import { TechniqueReaderShell } from "@/components/TechniqueReaderShell";
import { TechniqueCaseNote } from "@/components/TechniqueCaseNote";

export function generateStaticParams() {
  return TECHNIQUES.map((t) => ({ slug: t.slug }));
}

export async function generateMetadata({
  params,
}: {
  params: Promise<{ slug: string }>;
}): Promise<Metadata> {
  const { slug } = await params;
  const tech = getTechniqueBySlug(slug);
  if (!tech) return { title: "Technique Not Found" };
  return {
    title: `#${String(tech.id).padStart(3, "0")} ${tech.title}`,
    description: tech.summary,
  };
}

const TOC_ITEMS = [
  { id: "mental-model", label: "Mental model" },
  { id: "subtopics", label: "Mechanics" },
  { id: "practical-example", label: "Practical example" },
  { id: "caveats", label: "Caveats" },
  { id: "edge-cases", label: "Edge cases" },
  { id: "detection", label: "Detection" },
  { id: "hands-on", label: "Hands-on lab" },
  { id: "related", label: "Related" },
];

const pad = (n: number) => String(n).padStart(3, "0");

const SECTION = "scroll-mt-24 space-y-5 border-t border-border-subtle pt-10 outline-none";
const H2 = "font-display text-2xl font-bold tracking-tight text-foreground";

function estimateReadMinutes(tech: (typeof TECHNIQUES)[number]): number {
  const text = [
    tech.summary,
    tech.mentalModel,
    tech.instantExamples.small,
    tech.instantExamples.tricky,
    ...tech.subtopics.map((s) => `${s.title} ${s.explanation} ${s.keyMechanism} ${s.example}`),
    tech.practicalExample.scenario,
    tech.practicalExample.vulnerableOrAttack.annotation,
    tech.practicalExample.hardenedOrDefense.annotation,
    ...tech.practicalExample.walkthrough,
    ...tech.caveats.map((c) => `${c.title} ${c.detail} ${c.example}`),
    ...tech.edgeCases.map((e) => `${e.title} ${e.scenario} ${e.mitigation} ${e.example}`),
    ...(tech.detection ?? []).map((d) => `${d.source} ${d.signal} ${d.example}`),
    tech.handsOnPractice.labIdea,
    ...tech.handsOnPractice.verificationSteps,
  ].join(" ");
  return Math.max(3, Math.round(text.trim().split(/\s+/).length / 200));
}

export default async function TechniqueDetailPage({
  params,
}: {
  params: Promise<{ slug: string }>;
}) {
  const { slug } = await params;
  const tech = getTechniqueBySlug(slug);
  if (!tech) notFound();

  const stage = getStageById(tech.stageId);
  const stageNavItems = stage
    ? getTechniquesByStage(stage.id).map((item) => ({
        id: item.id,
        slug: item.slug,
        title: item.title,
      }))
    : [];

  const { prev, next } = getAdjacentTechniques(tech.id);
  const related = tech.relatedIds
    .map((id) => getTechniqueById(id))
    .filter((item): item is NonNullable<typeof item> => Boolean(item));
  const tocItems = TOC_ITEMS.filter(
    (t) =>
      (t.id !== "related" || related.length > 0) &&
      (t.id !== "detection" || (tech.detection?.length ?? 0) > 0),
  );

  const readMinutes = estimateReadMinutes(tech);
  const { vulnerableOrAttack: attack, hardenedOrDefense: defense } = tech.practicalExample;

  const [attackHtml, defenseHtml] = await Promise.all([
    highlightCode(attack.code, attack.language),
    highlightCode(defense.code, defense.language),
  ]);

  return (
    <>
      <div className="reading-progress-bar" aria-hidden="true" />

      <TechniqueReaderShell
        techniqueId={tech.id}
        prevSlug={prev?.slug ?? null}
        nextSlug={next?.slug ?? null}
        leftSidebar={
          stage ? (
            <StageSidebar
              stageId={stage.id}
              stageSlug={stage.slug}
              stageTitle={stage.shortTitle}
              currentTechniqueId={tech.id}
              items={stageNavItems}
            />
          ) : null
        }
        rightSidebar={
          <ReadingToc
            items={tocItems}
            techniqueId={tech.id}
            totalSteps={tech.handsOnPractice.verificationSteps.length}
          />
        }
      >
        {/* Clean, borderless editorial article header */}
        <header className="space-y-5 border-b border-border-subtle pb-8">
          <nav
            aria-label="Breadcrumb"
            className="flex flex-wrap items-center gap-2 font-mono text-xs text-muted-foreground"
          >
            <Link href="/" className="transition-colors hover:text-accent">
              <span className="text-accent">~/</span>catalog
            </Link>
            {stage && (
              <>
                <span aria-hidden="true">/</span>
                <Link
                  href={`/stages/${stage.slug}/`}
                  className="transition-colors hover:text-accent"
                >
                  stage-{stage.id}
                </Link>
              </>
            )}
          </nav>

          <div className="space-y-3">
            <p className="flex flex-wrap items-center gap-x-2.5 gap-y-1 font-mono text-xs text-muted-foreground tabular-nums">
              <span className="font-semibold text-accent glow-green">#{pad(tech.id)}</span>
              <span aria-hidden="true">·</span>
              <span className={tech.type === "Offensive" ? "text-offensive" : tech.type === "Defensive" ? "text-defensive" : "text-both"}>
                {tech.type === "Both" ? "dual-use" : tech.type.toLowerCase()}
              </span>
              <span aria-hidden="true">·</span>
              <span className="text-cyan">{tech.difficulty.toLowerCase()}</span>
              <span aria-hidden="true">·</span>
              <span>{readMinutes} min read</span>
            </p>

            <h1 className="display-heading font-display text-3xl leading-[1.15] font-extrabold tracking-tight text-cream sm:text-4xl lg:text-[2.5rem]">
              <span className="prompt-prefix mr-2">$</span>
              {tech.title}
            </h1>
          </div>

          <p className="reader-prose text-[length:calc(var(--reader-body-size)*1.06)] text-muted-foreground">
            <ProseText text={tech.summary} />
          </p>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <TechniqueActions techniqueId={tech.id} />
            <ReaderToolbar />
          </div>

          {tech.standards.length > 0 && (
            <p className="flex flex-wrap items-center gap-x-2 gap-y-1.5 pt-1 font-mono text-xs text-muted-foreground">
              <span className="font-semibold text-accent">refs:</span>
              {tech.standards.map((std) => (
                <span
                  key={std}
                  className="rounded-[0.25rem] border border-border-subtle bg-code px-2 py-0.5 font-mono text-[11px] text-cream-dim"
                >
                  {std}
                </span>
              ))}
            </p>
          )}
        </header>

        {/* Mental model: pure calm prose + instant small & tricky examples */}
        <section id="mental-model" tabIndex={-1} className="scroll-mt-24 space-y-5 outline-none">
          <h2 className={H2}>Mental model</h2>
          <p className="reader-prose text-foreground">
            <ProseText text={tech.mentalModel} />
          </p>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="rounded-card border border-accent/30 bg-code p-4 space-y-1.5">
              <p className="font-mono text-[11px] font-bold tracking-wider text-accent uppercase">
                <span aria-hidden="true">&gt;</span> small example
              </p>
              <p className="text-sm leading-relaxed text-cream">
                <ProseText text={tech.instantExamples.small} />
              </p>
            </div>
            <div className="rounded-card border border-warn/30 bg-code p-4 space-y-1.5">
              <p className="font-mono text-[11px] font-bold tracking-wider text-warn uppercase">
                <span aria-hidden="true">!</span> tricky / edge case
              </p>
              <p className="text-sm leading-relaxed text-cream">
                <ProseText text={tech.instantExamples.tricky} />
              </p>
            </div>
          </div>
          <TechniqueCaseNote techniqueId={tech.id} />
        </section>

        {/* Mechanics */}
        <section id="subtopics" tabIndex={-1} className={SECTION}>
          <h2 className={H2}>
            <span className="text-cyan">01</span> mechanics
          </h2>
          <div className="space-y-9">
            {tech.subtopics.map((sub, idx) => (
              <div key={sub.title} className="space-y-3">
                <h3 className="flex items-baseline gap-2.5 font-display text-lg font-bold text-cream">
                  <span className="font-mono text-xs font-semibold text-accent tabular-nums">
                    {String(idx + 1).padStart(2, "0")}.
                  </span>
                  <span>{sub.title}</span>
                </h3>
                <p className="reader-prose text-cream">
                  <ProseText text={sub.explanation} />
                </p>
                <div className="rounded-card border border-border-subtle border-l-2 border-l-cyan bg-code px-5 py-4">
                  <p className="mb-1 font-mono text-xs font-semibold tracking-wide text-cyan uppercase">
                    <span aria-hidden="true">&gt;</span> key mechanism
                  </p>
                  <p className="reader-prose text-[0.96rem] text-cream">
                    <ProseText text={sub.keyMechanism} />
                  </p>
                </div>
                <div className="rounded-card border border-border-subtle bg-surface px-4 py-3 space-y-1">
                  <p className="font-mono text-[11px] font-bold tracking-wider text-accent uppercase">
                    <span aria-hidden="true">$</span> example
                  </p>
                  <p className="text-sm leading-relaxed text-cream">
                    <ProseText text={sub.example} />
                  </p>
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Practical example */}
        <section id="practical-example" tabIndex={-1} className={SECTION}>
          <div className="space-y-1.5">
            <h2 className={H2}>
              <span className="text-yellow">02</span> practical example
            </h2>
            <p className="font-mono text-sm font-semibold text-muted-foreground">
              {tech.practicalExample.title}
            </p>
          </div>
          <p className="reader-prose text-cream">
            <ProseText text={tech.practicalExample.scenario} />
          </p>

          <ExampleTabs
            attack={{
              filename: attack.filename,
              language: attack.language,
              rawCode: attack.code,
              highlightedHtml: attackHtml,
              annotation: attack.annotation,
            }}
            defense={{
              filename: defense.filename,
              language: defense.language,
              rawCode: defense.code,
              highlightedHtml: defenseHtml,
              annotation: defense.annotation,
            }}
          />

          <div className="space-y-3 pt-2">
            <h3 className="font-display text-lg font-bold text-cream">
              <span className="text-magenta">&gt;</span> walkthrough
            </h3>
            <ol className="space-y-3">
              {tech.practicalExample.walkthrough.map((step, i) => (
                <li key={i} className="flex items-baseline gap-3">
                  <span className="w-5 shrink-0 font-mono text-xs font-semibold text-accent tabular-nums">
                    {i + 1}.
                  </span>
                  <span className="reader-prose min-w-0 flex-1 text-cream">
                    <ProseText text={step} />
                  </span>
                </li>
              ))}
            </ol>
          </div>
        </section>

        {/* Real-world caveats: clean scannable typography */}
        <section id="caveats" tabIndex={-1} className={SECTION}>
            <h2 className={H2}>
              <span className="text-yellow">03</span> caveats
            </h2>
          <ul className="divide-y divide-border-subtle">
            {tech.caveats.map((cav) => (
              <li key={cav.title} className="space-y-1.5 py-4 first:pt-0 last:pb-0">
                <h3 className="flex items-baseline gap-2 display-heading text-base text-cream">
                  <span className="text-warn" aria-hidden="true">!</span>
                  {cav.title}
                </h3>
                <p className="reader-prose text-cream">
                  <ProseText text={cav.detail} />
                </p>
                <p className="rounded-control border border-border-subtle bg-code px-3.5 py-2.5 text-sm leading-relaxed text-cream">
                  <span className="mr-2 font-mono text-[11px] font-bold tracking-wider text-warn uppercase">
                    ex:
                  </span>
                  <ProseText text={cav.example} />
                </p>
              </li>
            ))}
          </ul>
        </section>

        <EdgeCaseList edgeCases={tech.edgeCases} />

        {/* Detection signals: clean scannable rows */}
        {tech.detection && tech.detection.length > 0 && (
          <section id="detection" tabIndex={-1} className={SECTION}>
            <div className="space-y-1">
              <h2 className={H2}>
                <span className="text-magenta">05</span> detection signals
              </h2>
              <p className="font-mono text-xs text-muted-foreground">
                where this shows up in telemetry, and what to alert on
              </p>
            </div>
            <ul className="divide-y divide-border-subtle">
              {tech.detection.map((d) => (
                <li
                  key={`${d.source}-${d.signal}`}
                  className="space-y-1 py-4 first:pt-0 last:pb-0"
                >
                  <p className="font-mono text-xs font-semibold text-cyan">$ {d.source}</p>
                  <p className="reader-prose text-cream">
                    <ProseText text={d.signal} />
                  </p>
                  <p className="rounded-control border border-border-subtle bg-code px-3.5 py-2 text-sm leading-relaxed text-cream">
                    <span className="mr-2 font-mono text-[11px] font-bold tracking-wider text-magenta uppercase">
                      sample:
                    </span>
                    <ProseText text={d.example} />
                  </p>
                </li>
              ))}
            </ul>
          </section>
        )}

        {/* Hands-on lab */}
        <section id="hands-on" tabIndex={-1} className={SECTION}>
            <h2 className={H2}>
              <span className="text-cyan">06</span> hands-on lab
            </h2>
          <p className="reader-prose text-cream">
            <ProseText text={tech.handsOnPractice.labIdea} />
          </p>
          {tech.handsOnPractice.tools.length > 0 && (
            <p className="flex flex-wrap items-center gap-1.5 font-mono text-xs text-muted-foreground">
              <span className="font-semibold text-accent">tools:</span>
              {tech.handsOnPractice.tools.map((tool) => (
                <span
                  key={tool}
                  className="rounded-[0.25rem] border border-border-subtle bg-code px-2.5 py-0.5 font-mono text-[11px] text-cream"
                >
                  {tool}
                </span>
              ))}
            </p>
          )}
          <div className="pt-2">
            <VerificationChecklist
              techniqueId={tech.id}
              steps={tech.handsOnPractice.verificationSteps}
            />
          </div>
        </section>

        {/* Related */}
        {related.length > 0 && (
          <section id="related" tabIndex={-1} className={SECTION}>
          <h2 className={H2}>
            <span className="text-orange">07</span> related reading
          </h2>
          <ul className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              {related.map((rel) => (
                <li key={rel.id} className="flex">
                  <Link
                    href={`/techniques/${rel.slug}/`}
                    className="group flex w-full flex-col gap-1.5 rounded-card border border-border-subtle bg-surface p-4 transition-colors hover:border-border-ink"
                  >
                    <span className="font-mono text-xs text-muted-foreground tabular-nums">
                      #{pad(rel.id)} · {rel.type === "Both" ? "dual-use" : rel.type.toLowerCase()}
                    </span>
                    <p className="display-heading font-display text-base leading-snug font-bold text-cream group-hover:text-accent">
                      {rel.title}
                    </p>
                    <p className="line-clamp-2 text-sm leading-relaxed text-muted-foreground">
                      {rel.summary}
                    </p>
                  </Link>
                </li>
              ))}
            </ul>
          </section>
        )}

        {/* Quiet prev / next footer navigation */}
        <nav
          aria-label="Technique pagination"
          className="grid grid-cols-1 gap-3 border-t border-border-subtle pt-8 sm:grid-cols-2"
        >
          {prev ? (
            <Link
              href={`/techniques/${prev.slug}/`}
              className="group flex items-center gap-3 rounded-card border border-border-subtle bg-surface p-4 transition-colors hover:border-border-ink"
            >
              <ArrowLeft
                className="size-4 shrink-0 text-muted-foreground transition-transform duration-150 group-hover:-translate-x-0.5 group-hover:text-foreground"
                aria-hidden="true"
              />
              <div className="min-w-0 flex-1">
                <p className="font-mono text-[11px] text-muted-foreground tabular-nums">
                  Previous · #{pad(prev.id)}
                </p>
                <p className="mt-0.5 truncate text-sm font-semibold text-cream">
                  {prev.title}
                </p>
              </div>
            </Link>
          ) : (
            <div className="hidden sm:block" />
          )}

          {next && (
            <Link
              href={`/techniques/${next.slug}/`}
              className="group flex items-center gap-3 rounded-card border border-border-subtle bg-surface p-4 text-right transition-colors hover:border-border-ink"
            >
              <div className="min-w-0 flex-1">
                <p className="font-mono text-[11px] text-muted-foreground tabular-nums">
                  Next · #{pad(next.id)}
                </p>
                <p className="mt-0.5 truncate text-sm font-semibold text-cream">
                  {next.title}
                </p>
              </div>
              <ArrowRight
                className="size-4 shrink-0 text-muted-foreground transition-transform duration-150 group-hover:translate-x-0.5 group-hover:text-foreground"
                aria-hidden="true"
              />
            </Link>
          )}
        </nav>
      </TechniqueReaderShell>
    </>
  );
}
