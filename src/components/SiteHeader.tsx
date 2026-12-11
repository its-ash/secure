"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { ArrowUpRight, Search, Terminal, X } from "lucide-react";
import type { CatalogItem } from "@/types/curriculum";
import { ThemeToggle } from "@/components/ThemeToggle";
import { SearchDialog } from "@/components/SearchDialog";
import { useProgress } from "@/lib/progress";

const NAV_LINKS = [
  { href: "/stages/", label: "stages" },
  { href: "/roadmap/", label: "roadmap" },
  { href: "/matrix/", label: "matrix" },
  { href: "/cases/", label: "cases" },
];

const isTypingTarget = (el: Element | null) =>
  el instanceof HTMLElement &&
  (el.tagName === "INPUT" ||
    el.tagName === "TEXTAREA" ||
    el.tagName === "SELECT" ||
    el.isContentEditable);

export function SiteHeader({ searchItems }: { searchItems: CatalogItem[] }) {
  const TOTAL_TECHNIQUES = String(searchItems.length);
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

  const navLinkClass = (active: boolean) =>
    `font-mono text-sm transition ${
      active ? "font-semibold text-accent glow-green" : "text-muted-foreground hover:text-cream"
    }`;

  return (
    <>
      <header className="sticky top-0 z-50 w-full border-b border-border-subtle bg-canvas/95 backdrop-blur">
        <div className="mx-auto flex h-[var(--header-height)] max-w-[1440px] items-center justify-between gap-4 px-4 sm:px-8">
          <Link
            href="/"
            className="group flex shrink-0 items-center gap-2.5 transition-opacity hover:opacity-85"
          >
            <span className="flex size-8 items-center justify-center rounded-control bg-accent font-mono text-sm font-extrabold text-accent-foreground shadow-[0_0_18px_-2px_#00ff9d88]">
              <Terminal className="size-4" aria-hidden="true" />
            </span>
            <span className="font-mono text-lg font-bold tracking-tight text-foreground">
              sec<span className="text-accent">://</span>
            </span>
          </Link>

          <button
            type="button"
            onClick={() => {
              setInitialSearchQuery("");
              setSearchOpen(true);
            }}
            aria-label={`Search ${TOTAL_TECHNIQUES} techniques`}
            className="hidden max-w-md flex-1 cursor-pointer items-center gap-2.5 rounded-control border border-border-subtle bg-code px-4 py-2 text-left transition hover:border-accent/50 md:flex"
          >
            <span className="prompt-prefix text-sm">$</span>
            <span className="truncate font-mono text-xs text-muted-foreground">
              grep -r &quot;xss, kerberos, mcp&quot;
            </span>
            <span className="cursor-blink ml-auto" aria-hidden="true" />
            <kbd className="kbd shrink-0">⌘K</kbd>
          </button>

          <div className="flex items-center gap-2 sm:gap-5">
            <nav aria-label="Primary" className="hidden items-center gap-5 lg:flex">
              {NAV_LINKS.map((link) => {
                const active = isActive(link.href);
                return (
                  <Link
                    key={link.href}
                    href={link.href}
                    aria-current={active ? "page" : undefined}
                    className={navLinkClass(active)}
                  >
                    <span className="hover:underline underline-offset-4">
                      {active ? `./${link.label}` : link.label}
                    </span>
                  </Link>
                );
              })}
            </nav>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  setInitialSearchQuery("");
                  setSearchOpen(true);
                }}
                aria-label={`Search ${TOTAL_TECHNIQUES} techniques`}
                className="btn-square md:hidden"
              >
                <Search className="size-4" aria-hidden="true" />
              </button>

              <ThemeToggle />

              <Link
                href={startHref}
                title={
                  masteredCount > 0
                    ? `${masteredCount}/${TOTAL_TECHNIQUES} mastered: continue reading`
                    : "Start reading playbook #001"
                }
                className="hidden h-9 items-center gap-1.5 rounded-control bg-accent px-3.5 font-mono text-xs font-semibold text-accent-foreground tabular-nums shadow-[0_0_18px_-4px_#00ff9d88] transition hover:shadow-[0_0_26px_-4px_#00ff9daa] sm:inline-flex"
              >
                <span>{masteredCount > 0 ? `${masteredCount}/${TOTAL_TECHNIQUES}` : "./start"}</span>
                <ArrowUpRight className="size-3.5" aria-hidden="true" />
              </Link>

              <button
                type="button"
                onClick={() => setMenuOpen((prev) => !prev)}
                aria-expanded={menuOpen}
                aria-controls="mobile-nav"
                aria-label="Toggle navigation menu"
                className="btn-square lg:hidden"
              >
                {menuOpen ? (
                  <X className="size-4" aria-hidden="true" />
                ) : (
                  <Search className="size-4" aria-hidden="true" />
                )}
              </button>
            </div>
          </div>
        </div>

        {menuOpen && (
          <nav
            id="mobile-nav"
            aria-label="Mobile navigation"
            className="border-t border-border-subtle bg-surface px-4 py-4 lg:hidden"
          >
            <div className="flex flex-col gap-1.5">
              <Link
                href="/"
                aria-current={isActive("/") ? "page" : undefined}
                onClick={() => setMenuOpen(false)}
                className={`flex h-10 items-center gap-2 rounded-control px-3.5 font-mono text-sm ${
                  isActive("/")
                    ? "bg-accent-soft font-semibold text-accent"
                    : "text-muted-foreground hover:bg-surface-tint hover:text-cream"
                }`}
              >
                <span className="prompt-prefix">~$</span> home
              </Link>
              {NAV_LINKS.map((link) => {
                const active = isActive(link.href);
                return (
                  <Link
                    key={link.href}
                    href={link.href}
                    aria-current={active ? "page" : undefined}
                    onClick={() => setMenuOpen(false)}
                    className={`flex h-10 items-center gap-2 rounded-control px-3.5 font-mono text-sm ${
                      active
                        ? "bg-accent-soft font-semibold text-accent"
                        : "text-muted-foreground hover:bg-surface-tint hover:text-cream"
                    }`}
                  >
                    <span className="prompt-prefix">~$</span> {link.label}
                  </Link>
                );
              })}
              <Link
                href={startHref}
                onClick={() => setMenuOpen(false)}
                className="btn btn-primary mt-2 w-full justify-between"
              >
                <span>{masteredCount > 0 ? "continue reading" : "start #001"}</span>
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
