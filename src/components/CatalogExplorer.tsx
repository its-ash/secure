"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { Bookmark, CheckCircle2, LayoutGrid, List, RotateCcw, Search } from "lucide-react";
import type { CatalogItem, Difficulty, Stage, TechniqueType } from "@/types/curriculum";
import { TypeBadge } from "@/components/TypeBadge";
import { DifficultyBadge } from "@/components/DifficultyBadge";
import { ProseText } from "@/components/ProseText";
import { useProgress } from "@/lib/progress";

interface CatalogExplorerProps {
  items: CatalogItem[];
  stages: Stage[];
}

type TypeFilter = "All" | TechniqueType;
type DifficultyFilter = "All" | Difficulty;
type MasteryFilter = "All" | "Unread" | "Mastered" | "Bookmarked";
type ViewMode = "list" | "grid";

const TYPE_OPTIONS: Array<{ value: TypeFilter; label: string }> = [
  { value: "All", label: "All" },
  { value: "Offensive", label: "Offensive" },
  { value: "Defensive", label: "Defensive" },
  { value: "Both", label: "Dual-use" },
];

const DIFFICULTIES: Difficulty[] = ["Foundation", "Intermediate", "Advanced", "Expert"];

const pad = (n: number) => String(n).padStart(3, "0");

function StatusIcons({ mastered, bookmarked }: { mastered: boolean; bookmarked: boolean }) {
  return (
    <>
      {bookmarked && (
        <Bookmark
          className="size-3.5 shrink-0 fill-foreground text-foreground"
          aria-label="Bookmarked"
        />
      )}
      {mastered && (
        <CheckCircle2 className="size-3.5 shrink-0 text-defensive" aria-label="Mastered" />
      )}
    </>
  );
}

export function CatalogExplorer({ items, stages }: CatalogExplorerProps) {
  const [query, setQuery] = useState("");
  const [stageFilter, setStageFilter] = useState<number | "All">("All");
  const [typeFilter, setTypeFilter] = useState<TypeFilter>("All");
  const [difficultyFilter, setDifficultyFilter] = useState<DifficultyFilter>("All");
  const [masteryFilter, setMasteryFilter] = useState<MasteryFilter>("All");
  const [viewMode, setViewMode] = useState<ViewMode>("list");

  const { hydrated, isMastered, isBookmarked } = useProgress();

  const filtered = useMemo(() => {
    const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);

    return items.filter((item) => {
      if (stageFilter !== "All" && item.stageId !== stageFilter) return false;
      if (typeFilter !== "All" && item.type !== typeFilter) return false;
      if (difficultyFilter !== "All" && item.difficulty !== difficultyFilter) return false;

      if (hydrated && masteryFilter !== "All") {
        const mastered = isMastered(item.id);
        if (masteryFilter === "Unread" && mastered) return false;
        if (masteryFilter === "Mastered" && !mastered) return false;
        if (masteryFilter === "Bookmarked" && !isBookmarked(item.id)) return false;
      }

      if (terms.length > 0) {
        const haystack = [
          String(item.id),
          `#${item.id}`,
          item.title,
          item.summary,
          item.quickExample,
          ...item.standards,
          ...item.tools,
          ...item.subtopicTitles,
        ]
          .join(" ")
          .toLowerCase();
        if (!terms.every((t) => haystack.includes(t))) return false;
      }

      return true;
    });
  }, [
    items,
    query,
    stageFilter,
    typeFilter,
    difficultyFilter,
    masteryFilter,
    hydrated,
    isMastered,
    isBookmarked,
  ]);

  const groupedByStage = useMemo(() => {
    const stageMap = new Map<number, CatalogItem[]>();
    for (const item of filtered) {
      const list = stageMap.get(item.stageId);
      if (list) list.push(item);
      else stageMap.set(item.stageId, [item]);
    }
    return stages
      .filter((s) => stageMap.has(s.id))
      .map((s) => ({ stage: s, items: stageMap.get(s.id) ?? [] }));
  }, [filtered, stages]);

  const hasFilters =
    query !== "" ||
    stageFilter !== "All" ||
    typeFilter !== "All" ||
    difficultyFilter !== "All" ||
    masteryFilter !== "All";

  const clearFilters = () => {
    setQuery("");
    setStageFilter("All");
    setTypeFilter("All");
    setDifficultyFilter("All");
    setMasteryFilter("All");
  };

  return (
    <section aria-labelledby="catalog-heading" className="space-y-8">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="space-y-1">
          <p className="eyebrow">Full index</p>
          <h2 id="catalog-heading" className="display-heading text-2xl text-cream sm:text-3xl">
            all {items.length} techniques
          </h2>
          <p className="text-sm text-muted-foreground">
            Filter by stage, discipline, level, tool, or your saved study progress.
          </p>
        </div>
        <span
          className="badge tone-both font-mono tabular-nums"
          aria-live="polite"
        >
          {filtered.length} / {items.length}
        </span>
      </div>

      <div className="card space-y-4 bg-surface p-4 sm:p-5">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-[minmax(0,1fr)_13rem_10rem_10rem]">
          <div className="relative sm:col-span-2 lg:col-span-1">
            <Search
              className="pointer-events-none absolute top-1/2 left-3.5 size-4 -translate-y-1/2 text-foreground"
              aria-hidden="true"
            />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              aria-label="Filter techniques by keyword"
              placeholder="Filter by title, tool, CWE, OWASP or ID"
              className="field pl-10"
            />
          </div>

          <select
            aria-label="Filter by stage"
            value={stageFilter}
            onChange={(e) =>
              setStageFilter(e.target.value === "All" ? "All" : Number(e.target.value))
            }
            className="field"
          >
            <option value="All">All stages</option>
            {stages.map((s) => (
              <option key={s.id} value={s.id}>
                {s.id}. {s.shortTitle}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by difficulty"
            value={difficultyFilter}
            onChange={(e) => setDifficultyFilter(e.target.value as DifficultyFilter)}
            className="field"
          >
            <option value="All">All levels</option>
            {DIFFICULTIES.map((d) => (
              <option key={d} value={d}>
                {d}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by study progress"
            value={masteryFilter}
            onChange={(e) => setMasteryFilter(e.target.value as MasteryFilter)}
            className="field"
          >
            <option value="All">Any progress</option>
            <option value="Unread">Not mastered</option>
            <option value="Mastered">Mastered</option>
            <option value="Bookmarked">Bookmarked</option>
          </select>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div role="group" aria-label="Filter by discipline" className="segmented">
            {TYPE_OPTIONS.map((opt) => (
              <button
                key={opt.value}
                type="button"
                aria-pressed={typeFilter === opt.value}
                onClick={() => setTypeFilter(opt.value)}
                className="segmented-item"
              >
                {opt.label}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-2">
            {hasFilters && (
              <button type="button" onClick={clearFilters} className="btn btn-secondary btn-sm">
                <RotateCcw className="size-3.5" aria-hidden="true" />
                <span>Reset</span>
              </button>
            )}
            <div role="group" aria-label="Layout" className="segmented">
              <button
                type="button"
                onClick={() => setViewMode("list")}
                aria-pressed={viewMode === "list"}
                aria-label="List view"
                className="segmented-item px-2.5"
              >
                <List className="size-4" aria-hidden="true" />
              </button>
              <button
                type="button"
                onClick={() => setViewMode("grid")}
                aria-pressed={viewMode === "grid"}
                aria-label="Grid view"
                className="segmented-item px-2.5"
              >
                <LayoutGrid className="size-4" aria-hidden="true" />
              </button>
            </div>
          </div>
        </div>
      </div>

      {groupedByStage.length === 0 ? (
        <div className="card bg-surface px-6 py-14 text-center">
          <p className="display-heading text-2xl text-cream">
            no techniques match these filters
          </p>
          <p className="mt-2 font-mono text-xs text-muted-foreground">
            try a broader keyword, or reset your active filters
          </p>
          <button type="button" onClick={clearFilters} className="btn btn-primary btn-sm mt-5">
            Show all {items.length}
          </button>
        </div>
      ) : (
        <div className="space-y-10">
          {groupedByStage.map(({ stage, items: stageItems }) => (
            <div key={stage.id} className="space-y-3">
              <div className="flex items-center justify-between gap-3">
                <h3 className="flex items-center gap-2.5">
                  <span className="tag-flat bg-code text-cream tabular-nums">
                    Stage {stage.id}
                  </span>
                  <Link
                    href={`/stages/${stage.slug}/`}
                    className="font-display text-lg font-bold text-cream transition-colors hover:text-accent sm:text-xl"
                  >
                    {stage.shortTitle}
                  </Link>
                </h3>
                <span className="font-mono text-xs font-bold text-muted-foreground tabular-nums">
                  {stageItems.length} playbooks
                </span>
              </div>

              {viewMode === "list" ? (
                <ul className="card divide-y divide-border-subtle overflow-hidden bg-surface">
                  {stageItems.map((item) => {
                    const mastered = hydrated && isMastered(item.id);
                    const bookmarked = hydrated && isBookmarked(item.id);
                    return (
                      <li key={item.id}>
                        <Link
                          href={`/techniques/${item.slug}/`}
                          className="group flex flex-col gap-2 px-4 py-4 row-link sm:flex-row sm:items-center sm:gap-4 sm:px-5"
                        >
                          <span className="w-11 shrink-0 font-mono text-xs font-bold text-muted-foreground tabular-nums">
                            #{pad(item.id)}
                          </span>
                          <div className="min-w-0 flex-1">
                            <p className="flex items-center gap-2 font-semibold text-cream group-hover:text-accent">
                              <span className="truncate">{item.title}</span>
                              <StatusIcons mastered={mastered} bookmarked={bookmarked} />
                            </p>
                            <p className="mt-0.5 line-clamp-1 text-sm text-muted-foreground">
                              {item.summary}
                            </p>
                            <p className="mt-1 line-clamp-1 text-xs text-cream-dim">
                              <span className="mr-1.5 font-mono text-[10px] font-bold tracking-wider text-accent uppercase">
                                ex:
                              </span>
                              <ProseText text={item.quickExample} />
                            </p>
                          </div>
                          <div className="flex shrink-0 items-center gap-2">
                            <DifficultyBadge difficulty={item.difficulty} />
                            <TypeBadge type={item.type} />
                          </div>
                        </Link>
                      </li>
                    );
                  })}
                </ul>
              ) : (
                <ul className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,19rem),1fr))] gap-4">
                  {stageItems.map((item) => {
                    const mastered = hydrated && isMastered(item.id);
                    const bookmarked = hydrated && isBookmarked(item.id);
                    return (
                      <li key={item.id} className="flex">
                        <Link
                          href={`/techniques/${item.slug}/`}
                          className="group card card-link flex w-full flex-col gap-3 p-5"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-xs font-bold text-muted-foreground tabular-nums">
                              #{pad(item.id)}
                            </span>
                            <span className="flex items-center gap-1.5">
                              <StatusIcons mastered={mastered} bookmarked={bookmarked} />
                            </span>
                          </div>
                          <p className="font-bold leading-snug text-cream group-hover:text-accent">
                            {item.title}
                          </p>
                          <p className="line-clamp-2 text-sm leading-relaxed text-muted-foreground">
                            {item.summary}
                          </p>
                          <p className="line-clamp-2 flex-1 rounded-control border border-border-subtle bg-code px-2.5 py-2 text-xs leading-relaxed text-cream">
                            <span className="mr-1.5 font-mono text-[10px] font-bold tracking-wider text-accent uppercase">
                              ex:
                            </span>
                            <ProseText text={item.quickExample} />
                          </p>
                          <div className="flex flex-wrap items-center gap-2 pt-1">
                            <TypeBadge type={item.type} />
                            <DifficultyBadge difficulty={item.difficulty} />
                          </div>
                        </Link>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
