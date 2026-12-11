"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { CornerDownLeft } from "lucide-react";
import type { CatalogItem } from "@/types/curriculum";
import { TypeBadge } from "@/components/TypeBadge";
import { ProseText } from "@/components/ProseText";

interface SearchDialogProps {
  items: CatalogItem[];
  open: boolean;
  initialQuery?: string;
  onClose: () => void;
}

const LISTBOX_ID = "search-results";
const optionId = (id: number) => `search-option-${id}`;

export function SearchDialog({
  items,
  open,
  initialQuery = "",
  onClose,
}: SearchDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const router = useRouter();
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open && !dialog.open) {
      dialog.showModal();
      setQuery(initialQuery);
      setActiveIndex(0);
      requestAnimationFrame(() => {
        inputRef.current?.focus();
        inputRef.current?.select();
      });
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open, initialQuery]);

  const results = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items.slice(0, 12);
    const terms = q.split(/\s+/).filter(Boolean);
    return items
      .filter((item) => {
        const haystack = [
          String(item.id),
          `#${item.id}`,
          item.title,
          item.summary,
          item.quickExample,
          item.type,
          item.difficulty,
          `stage ${item.stageId}`,
          ...item.standards,
          ...item.tools,
          ...item.subtopicTitles,
        ]
          .join(" ")
          .toLowerCase();
        return terms.every((t) => haystack.includes(t));
      })
      .slice(0, 20);
  }, [items, query]);

  const active = results[activeIndex];

  useEffect(() => {
    if (!active) return;
    document.getElementById(optionId(active.id))?.scrollIntoView({ block: "nearest" });
  }, [active]);

  const navigateTo = (slug: string) => {
    onClose();
    router.push(`/techniques/${slug}/`);
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (!results.length) return;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActiveIndex((prev) => (prev + 1) % results.length);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActiveIndex((prev) => (prev - 1 + results.length) % results.length);
    } else if (e.key === "Enter" && active) {
      e.preventDefault();
      navigateTo(active.slug);
    }
  };

  return (
    <dialog
      ref={dialogRef}
      onClose={onClose}
      onClick={(e) => {
        if (e.target === dialogRef.current) onClose();
      }}
      aria-label="Search techniques"
      className="search-modal mx-auto mt-[10vh] w-[min(calc(100vw-2rem),42rem)] overflow-hidden rounded-card border border-border-strong bg-surface p-0 text-cream shadow-[var(--shadow-elevated)]"
    >
      <div className="flex items-center gap-3 border-b border-border-subtle bg-surface px-5">
        <span className="prompt-prefix shrink-0 text-sm">$</span>
        <input
          ref={inputRef}
          type="search"
          role="combobox"
          aria-expanded={results.length > 0}
          aria-controls={LISTBOX_ID}
          aria-activedescendant={active ? optionId(active.id) : undefined}
          aria-autocomplete="list"
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setActiveIndex(0);
          }}
          onKeyDown={handleKeyDown}
          placeholder={`search ${items.length} playbooks --topic, --tool, --cwe, --owasp`}
          className="h-14 w-full bg-transparent font-mono text-[15px] font-medium text-cream placeholder:text-muted-foreground focus:outline-none"
        />
        <kbd className="kbd shrink-0">Esc</kbd>
      </div>

      <div className="max-h-[min(60dvh,28rem)] overflow-y-auto bg-canvas p-2.5">
        {results.length === 0 ? (
          <div className="rounded-xl border border-border-subtle bg-surface px-4 py-12 text-center">
            <p className="font-mono text-sm font-semibold text-cream">
              no matches for &ldquo;{query}&rdquo;
            </p>
            <p className="mt-1 font-mono text-xs text-muted-foreground">
              try a stage number, tool name, or OWASP/CWE id
            </p>
          </div>
        ) : (
          <>
            {!query.trim() && <p className="eyebrow px-3 pt-1.5 pb-2">ls ./reading-queue</p>}
            <ul id={LISTBOX_ID} role="listbox" aria-label="Techniques" className="space-y-1">
              {results.map((item, idx) => {
                const selected = idx === activeIndex;
                return (
                  <li
                    key={item.id}
                    id={optionId(item.id)}
                    role="option"
                    aria-selected={selected}
                    onClick={() => navigateTo(item.slug)}
                    onMouseMove={() => idx !== activeIndex && setActiveIndex(idx)}
                    className={`flex cursor-pointer items-center gap-3 rounded-control px-3.5 py-2.5 transition-colors duration-100 ${
                      selected
                        ? "bg-accent-soft text-accent"
                        : "bg-transparent hover:bg-surface-tint"
                    }`}
                  >
                    <span
                      className={`w-10 shrink-0 font-mono text-xs font-semibold tabular-nums ${
                        selected ? "text-accent" : "text-muted-foreground"
                      }`}
                    >
                      #{String(item.id).padStart(3, "0")}
                    </span>
                    <div className="min-w-0 flex-1">
                      <p
                        className={`truncate font-mono text-sm font-semibold ${
                          selected ? "text-accent" : "text-cream"
                        }`}
                      >
                        {item.title}
                      </p>
                      <p
                        className={`truncate font-mono text-xs ${
                          selected ? "text-accent/75" : "text-muted-foreground"
                        }`}
                      >
                        Stage {item.stageId} · {item.difficulty}
                      </p>
                      <p className="mt-0.5 truncate text-xs text-cream-dim">
                        <span className="mr-1 font-mono text-[10px] font-bold text-accent uppercase">
                          ex:
                        </span>
                        <ProseText text={item.quickExample} />
                      </p>
                    </div>
                    <span className="hidden shrink-0 sm:inline-flex">
                      <TypeBadge type={item.type} />
                    </span>
                    <CornerDownLeft
                      className={`size-3.5 shrink-0 ${
                        selected ? "text-accent opacity-100" : "opacity-0"
                      }`}
                      aria-hidden="true"
                    />
                  </li>
                );
              })}
            </ul>
          </>
        )}
      </div>

      <div className="flex items-center justify-between gap-4 border-t border-border-subtle bg-surface px-5 py-2.5 text-xs font-medium text-muted-foreground">
        <span className="flex items-center gap-1.5 font-mono text-[11px] text-muted-foreground">
          ↑↓ select
          <kbd className="kbd ml-2">↵</kbd>
          open
        </span>
        <span className="font-mono text-xs font-semibold text-accent tabular-nums">
          {results.length} results
        </span>
      </div>
    </dialog>
  );
}
