"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { CornerDownLeft, Search } from "lucide-react";
import type { CatalogItem } from "@/types/curriculum";
import { TypeBadge } from "@/components/TypeBadge";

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
      className="search-modal mx-auto mt-[10vh] w-[min(calc(100vw-2rem),42rem)] overflow-hidden rounded-2xl border border-border-strong bg-surface-elevated p-0 text-foreground shadow-[var(--shadow-elevated)]"
    >
      <div className="flex items-center gap-3 border-b border-border-subtle bg-surface px-5">
        <Search className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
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
          placeholder={`Search ${items.length} playbooks by topic, tool, CWE, OWASP, or ID...`}
          className="h-14 w-full bg-transparent text-[15px] font-medium text-foreground placeholder:text-muted-foreground focus:outline-none"
        />
        <kbd className="kbd shrink-0">Esc</kbd>
      </div>

      <div className="max-h-[min(60dvh,28rem)] overflow-y-auto bg-canvas p-2.5">
        {results.length === 0 ? (
          <div className="rounded-xl border border-border-subtle bg-surface px-4 py-12 text-center">
            <p className="text-sm font-semibold text-foreground">
              No results for &ldquo;{query}&rdquo;
            </p>
            <p className="mt-1 text-sm text-muted-foreground">
              Try a stage number, a tool name, or an OWASP or CWE ID.
            </p>
          </div>
        ) : (
          <>
            {!query.trim() && <p className="eyebrow px-3 pt-1.5 pb-2">Start reading</p>}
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
                    className={`flex cursor-pointer items-center gap-3 rounded-xl px-3.5 py-2.5 transition-colors duration-100 ${
                      selected
                        ? "bg-ink-solid text-ink-foreground"
                        : "bg-transparent hover:bg-surface-tint"
                    }`}
                  >
                    <span
                      className={`w-10 shrink-0 font-mono text-xs font-semibold tabular-nums ${
                        selected ? "text-ink-foreground/80" : "text-muted-foreground"
                      }`}
                    >
                      #{String(item.id).padStart(3, "0")}
                    </span>
                    <div className="min-w-0 flex-1">
                      <p
                        className={`truncate text-sm font-semibold ${
                          selected ? "text-ink-foreground" : "text-foreground"
                        }`}
                      >
                        {item.title}
                      </p>
                      <p
                        className={`truncate text-xs ${
                          selected ? "text-ink-foreground/75" : "text-muted-foreground"
                        }`}
                      >
                        Stage {item.stageId} · {item.difficulty}
                      </p>
                    </div>
                    <span className="hidden shrink-0 sm:inline-flex">
                      <TypeBadge type={item.type} />
                    </span>
                    <CornerDownLeft
                      className={`size-3.5 shrink-0 ${
                        selected ? "text-ink-foreground opacity-100" : "opacity-0"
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
        <span className="flex items-center gap-1.5">
          <kbd className="kbd">↑</kbd>
          <kbd className="kbd">↓</kbd>
          <span className="ml-1">move</span>
          <kbd className="kbd ml-3">↵</kbd>
          <span className="ml-1">open</span>
        </span>
        <span className="font-mono font-semibold text-foreground tabular-nums">
          {results.length} results
        </span>
      </div>
    </dialog>
  );
}
