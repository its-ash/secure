"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { ArrowUpRight, Menu, Search, X } from "lucide-react";
import type { CatalogItem } from "@/types/curriculum";
import { ThemeToggle } from "@/components/ThemeToggle";
import { SearchDialog } from "@/components/SearchDialog";
import { useProgress } from "@/lib/progress";

const NAV_LINKS = [
  { href: "/", label: "Home" },
  { href: "/stages/", label: "Stages" },
  { href: "/roadmap/", label: "Roadmap" },
  { href: "/matrix/", label: "Matrix" },
  { href: "/cases/", label: "Cases" },
];

const isTypingTarget = (el: Element | null) =>
  el instanceof HTMLElement &&
  (el.tagName === "INPUT" ||
    el.tagName === "TEXTAREA" ||
    el.tagName === "SELECT" ||
    el.isContentEditable);

export function SiteHeader({ searchItems }: { searchItems: CatalogItem[] }) {
  const pathname = usePathname();
  const [searchOpen, setSearchOpen] = useState(false);
  const [initialSearchQuery, setInitialSearchQuery] = useState("");
  const [menuOpen, setMenuOpen] = useState(false);
  const { hydrated, masteredIds } = useProgress();

  const masteredCount = hydrated ? masteredIds.length : 0;
  const nextItem =
    (hydrated ? searchItems.find((item) => !masteredIds.includes(item.id)) : searchItems[0]) ??
    searchItems[0];
  const startHref = nextItem ? `/techniques/${nextItem.slug}/` : "/stages/";

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setInitialSearchQuery("");
        setSearchOpen((prev) => !prev);
      } else if (e.key === "/" && !searchOpen && !isTypingTarget(document.activeElement)) {
        e.preventDefault();
        setInitialSearchQuery("");
        setSearchOpen(true);
      } else if (e.key === "Escape" && menuOpen) {
        setMenuOpen(false);
      }
    };
    const onOpenSearch = (e: Event) => {
      const detail = (e as CustomEvent<{ query?: string }>).detail;
      setInitialSearchQuery(detail?.query ?? "");
      setSearchOpen(true);
    };
    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("sec-open-search", onOpenSearch);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("sec-open-search", onOpenSearch);
    };
  }, [searchOpen, menuOpen]);

  const isActive = (href: string) =>
    href === "/" ? pathname === "/" : pathname.startsWith(href);

  return (
    <>
      <header className="sticky top-0 z-40 w-full rounded-none border-b border-border-subtle bg-canvas/95 backdrop-blur-md">
        <div className="flex h-[var(--header-height)] w-full items-center justify-between gap-4 px-4 sm:px-6 lg:px-8">
          {/* Brand matching reference MUSIC APP [BETA] */}
          <Link
            href="/"
            className="flex shrink-0 items-center gap-2 text-foreground transition-opacity duration-150 hover:opacity-80"
          >
            <span className="font-display text-xl font-extrabold tracking-tight uppercase sm:text-2xl">
              SecMastery
            </span>
            <span className="-translate-y-1 -rotate-6 rounded-md bg-ink-solid px-2 py-0.5 font-mono text-[10px] font-bold tracking-wider text-ink-foreground uppercase tabular-nums">
              121
            </span>
          </Link>

          {/* Clean primary nav */}
          <nav aria-label="Primary" className="hidden items-center gap-1 md:flex">
            {NAV_LINKS.map((link) => {
              const active = isActive(link.href);
              return (
                <Link
                  key={link.href}
                  href={link.href}
                  aria-current={active ? "page" : undefined}
                  className={`inline-flex h-9 items-center rounded-full px-3.5 text-sm font-semibold transition-colors duration-150 ${
                    active
                      ? "bg-pop-blue text-on-dark-pop"
                      : "text-muted-foreground hover:bg-surface-muted hover:text-foreground"
                  }`}
                >
                  {link.label}
                </Link>
              );
            })}
          </nav>

          {/* Pill Search Bar + Theme + Progress badge */}
          <div className="flex items-center gap-2 sm:gap-3">
            <button
              type="button"
              onClick={() => {
                setInitialSearchQuery("");
                setSearchOpen(true);
              }}
              aria-label="Search 121 techniques"
              className="flex h-10 cursor-pointer items-center justify-between gap-3 rounded-full border-[1.25px] border-border-ink bg-surface px-3.5 text-sm text-muted-foreground transition-colors duration-150 hover:border-pop-blue hover:text-foreground sm:w-56 lg:w-64"
            >
              <span className="hidden truncate text-xs font-medium sm:inline">
                Search playbooks...
              </span>
              <span className="flex items-center gap-1.5">
                <kbd className="kbd hidden lg:inline-flex">⌘K</kbd>
                <Search className="size-4 shrink-0 text-foreground" aria-hidden="true" />
              </span>
            </button>

            <ThemeToggle />

            <Link
              href={startHref}
              title={
                masteredCount > 0
                  ? `${masteredCount}/121 mastered — continue reading`
                  : "Start reading playbook #001"
              }
              className="hidden h-10 items-center gap-1.5 rounded-full border-[1.25px] border-border-ink bg-pop-lavender px-3 text-xs font-bold text-on-pop tabular-nums transition-transform duration-150 hover:-translate-y-0.5 sm:inline-flex"
            >
              <span>{masteredCount > 0 ? `${masteredCount}/121` : "Start"}</span>
              <ArrowUpRight className="size-3.5" aria-hidden="true" />
            </Link>

            <button
              type="button"
              onClick={() => setMenuOpen((prev) => !prev)}
              aria-expanded={menuOpen}
              aria-controls="mobile-nav"
              aria-label="Toggle navigation menu"
              className="btn-circle md:hidden"
            >
              {menuOpen ? (
                <X className="size-4" aria-hidden="true" />
              ) : (
                <Menu className="size-4" aria-hidden="true" />
              )}
            </button>
          </div>
        </div>

        {menuOpen && (
          <nav
            id="mobile-nav"
            aria-label="Mobile navigation"
            className="border-t border-border-subtle bg-surface px-4 py-4 md:hidden"
          >
            <div className="flex flex-col gap-1.5">
              {NAV_LINKS.map((link) => {
                const active = isActive(link.href);
                return (
                  <Link
                    key={link.href}
                    href={link.href}
                    aria-current={active ? "page" : undefined}
                    onClick={() => setMenuOpen(false)}
                    className={`flex h-11 items-center rounded-full px-4 text-sm font-semibold ${
                      active
                        ? "bg-pop-blue text-on-dark-pop"
                        : "text-foreground hover:bg-surface-muted"
                    }`}
                  >
                    {link.label}
                  </Link>
                );
              })}
              <Link
                href={startHref}
                onClick={() => setMenuOpen(false)}
                className="btn btn-primary mt-2 w-full justify-between"
              >
                <span>{masteredCount > 0 ? "Continue reading" : "Start reading"}</span>
                <ArrowUpRight className="size-4" aria-hidden="true" />
              </Link>
            </div>
          </nav>
        )}
      </header>

      <SearchDialog
        items={searchItems}
        open={searchOpen}
        initialQuery={initialSearchQuery}
        onClose={() => setSearchOpen(false)}
      />
    </>
  );
}
