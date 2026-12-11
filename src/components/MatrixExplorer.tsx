"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { CheckCircle2 } from "lucide-react";
import type { CatalogItem, TechniqueType } from "@/types/curriculum";
import { ProseText } from "@/components/ProseText";
import { useProgress } from "@/lib/progress";

const FRAMEWORK_FILTERS = [
  { label: "All", match: "" },
  { label: "OWASP Top 10:2025", match: "OWASP Top 10" },
  { label: "ASVS 5.0", match: "ASVS" },
  { label: "API Top 10", match: "API" },
  { label: "LLM 2026", match: "LLM" },
  { label: "Agentic ASI", match: "ASI" },
  { label: "MCP Top 10", match: "MCP" },
  { label: "ATT&CK / D3FEND", match: "MITRE" },
  { label: "ATLAS", match: "ATLAS" },
  { label: "NIST / FIPS", match: "NIST" },
  { label: "CISA BOD / KEV", match: "BOD" },
];

const COLUMNS: Array<{
  type: TechniqueType;
  heading: string;
  subtitle: string;
  headerBg: string;
}> = [
  {
    type: "Offensive",
    heading: "offensive",
    subtitle: "Exploit mechanics, discovery, and adversary emulation.",
    headerBg: "border-b border-l-2 border-l-offensive text-offensive",
  },
  {
    type: "Defensive",
    heading: "defensive",
    subtitle: "Guardrails, kernel enforcement, and detection engineering.",
    headerBg: "border-b border-l-2 border-l-defensive text-defensive",
  },
  {
    type: "Both",
    heading: "dual-use",
    subtitle: "Traffic inspection, binary and graph auditing, purple teaming.",
    headerBg: "border-b border-l-2 border-l-both text-both",
  },
];

export function MatrixExplorer({ items }: { items: CatalogItem[] }) {
  const [frameworkMatch, setFrameworkMatch] = useState("");
  const { hydrated, isMastered } = useProgress();

  const filtered = useMemo(() => {
    if (!frameworkMatch) return items;
    const needle = frameworkMatch.toLowerCase();
    return items.filter((item) =>
      [...item.standards, item.title, item.summary].some((s) => s.toLowerCase().includes(needle)),
    );
  }, [items, frameworkMatch]);

  return (
    <div className="space-y-8">
      <div className="card space-y-4 bg-surface p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h2 className="display-heading text-xl text-foreground">Filter by framework</h2>
          <span className="badge tone-both font-mono tabular-nums" aria-live="polite">
            {filtered.length} techniques
          </span>
        </div>
        <div role="group" aria-label="Filter by framework" className="flex flex-wrap gap-2">
          {FRAMEWORK_FILTERS.map((fw) => (
            <button
              key={fw.label}
              type="button"
              aria-pressed={frameworkMatch === fw.match}
              onClick={() => setFrameworkMatch(fw.match)}
              className="chip"
            >
              {fw.label}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        {COLUMNS.map((col) => {
          const colItems = filtered.filter((item) => item.type === col.type);
          return (
            <section
              key={col.type}
              aria-labelledby={`col-${col.type}`}
              className="card flex min-w-0 flex-col overflow-hidden bg-surface"
            >
              <div
                className={`flex flex-col justify-between gap-1.5 border-b border-border-strong px-5 py-4 lg:min-h-[6rem] ${col.headerBg}`}
              >
                <div className="flex items-center justify-between gap-2">
                  <h3 id={`col-${col.type}`} className="display-heading text-xl">
                    {col.heading}
                  </h3>
                  <span className="rounded-control bg-surface px-2 py-0.5 font-mono text-xs font-bold text-foreground tabular-nums">
                    {colItems.length}
                  </span>
                </div>
                <p className="text-xs font-medium opacity-90">{col.subtitle}</p>
              </div>

              {colItems.length === 0 ? (
                <p className="px-5 py-10 text-center text-sm font-medium text-muted-foreground">
                  Nothing matches this framework.
                </p>
              ) : (
                <ul className="divide-y divide-border-subtle">
                  {colItems.map((item) => {
                    const mastered = hydrated && isMastered(item.id);
                    return (
                      <li key={item.id}>
                        <Link
                          href={`/techniques/${item.slug}/`}
                          className="group flex items-start gap-3 px-4 py-3 text-sm row-link"
                        >
                          <span className="mt-px w-10 shrink-0 font-mono text-xs font-bold text-muted-foreground tabular-nums">
                            #{String(item.id).padStart(3, "0")}
                          </span>
                          <span className="min-w-0 flex-1 space-y-1">
                            <span className="block font-medium leading-snug text-cream group-hover:text-accent">
                              {item.title}
                            </span>
                            <span className="line-clamp-2 block text-xs leading-relaxed text-muted-foreground">
                              <span className="mr-1 font-mono text-[10px] font-bold text-accent uppercase">
                                ex:
                              </span>
                              <ProseText text={item.quickExample} />
                            </span>
                          </span>
                          {mastered && (
                            <CheckCircle2
                              className="mt-0.5 size-4 shrink-0 text-defensive"
                              aria-label="Mastered"
                            />
                          )}
                        </Link>
                      </li>
                    );
                  })}
                </ul>
              )}
            </section>
          );
        })}
      </div>
    </div>
  );
}
