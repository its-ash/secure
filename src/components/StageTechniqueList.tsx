"use client";

import Link from "next/link";
import { Bookmark, CheckCircle2 } from "lucide-react";
import type { CatalogItem } from "@/types/curriculum";
import { TypeBadge } from "@/components/TypeBadge";
import { DifficultyBadge } from "@/components/DifficultyBadge";
import { useProgress } from "@/lib/progress";

interface StageTechniqueRow extends CatalogItem {
  subtopicCount: number;
  caveatCount: number;
  edgeCount: number;
}

export function StageTechniqueList({ items }: { items: StageTechniqueRow[] }) {
  const { hydrated, isMastered, isBookmarked } = useProgress();

  return (
    <ol className="card divide-y divide-border-subtle overflow-hidden bg-surface">
      {items.map((tech) => {
        const mastered = hydrated && isMastered(tech.id);
        const bookmarked = hydrated && isBookmarked(tech.id);

        return (
          <li key={tech.id}>
            <Link
              href={`/techniques/${tech.slug}/`}
              className="group grid grid-cols-1 gap-2 px-5 py-5 row-link sm:grid-cols-[3.5rem_minmax(0,1fr)] sm:gap-4"
            >
              <span className="pt-0.5 font-mono text-xs font-bold text-muted-foreground tabular-nums">
                #{String(tech.id).padStart(3, "0")}
              </span>
              <div className="min-w-0 space-y-2">
                <h3 className="flex items-center gap-2 font-bold leading-snug text-foreground group-hover:text-accent">
                  <span>{tech.title}</span>
                  {bookmarked && (
                    <Bookmark
                      className="size-3.5 shrink-0 fill-foreground text-foreground"
                      aria-label="Bookmarked"
                    />
                  )}
                  {mastered && (
                    <CheckCircle2
                      className="size-3.5 shrink-0 text-defensive"
                      aria-label="Mastered"
                    />
                  )}
                </h3>
                <p className="line-clamp-2 max-w-[68ch] text-sm leading-relaxed text-muted-foreground">
                  {tech.summary}
                </p>
                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <TypeBadge type={tech.type} />
                  <DifficultyBadge difficulty={tech.difficulty} />
                  <span className="font-mono text-xs font-medium text-muted-foreground tabular-nums">
                    {tech.subtopicCount} topics · {tech.edgeCount} edge cases
                  </span>
                </div>
              </div>
            </Link>
          </li>
        );
      })}
    </ol>
  );
}
