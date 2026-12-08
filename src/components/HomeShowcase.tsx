"use client";

import { useState } from "react";
import Link from "next/link";
import {
  ArrowRight,
  BookOpen,
  Compass,
  Grid2x2,
  Heart,
  Home,
  Layers,
  Map as MapIcon,
  Play,
  Search,
  Shuffle,
  SkipBack,
  SkipForward,
  Star,
} from "lucide-react";
import type { CatalogItem, Stage } from "@/types/curriculum";
import { useProgress } from "@/lib/progress";

interface HomeShowcaseProps {
  items: CatalogItem[];
  stages: Stage[];
}

const PLAYLIST_IDS = [1, 2, 120];
const SPOTLIGHT_IDS = [120, 2, 79, 94, 28, 106, 69, 114];
const QUEUE_IDS = [1, 9, 28, 79];

const pad = (n: number) => String(n).padStart(3, "0");

export function HomeShowcase({ items, stages }: HomeShowcaseProps) {
  const { hydrated, masteredIds, bookmarkedIds, toggleBookmarked } = useProgress();
  const [spotlightIdx, setSpotlightIdx] = useState(0);
  const [playerOffset, setPlayerOffset] = useState(0);

  const itemMap = new Map(items.map((item) => [item.id, item]));
  const stageMap = new Map(stages.map((stage) => [stage.id, stage]));

  const playlistItems = PLAYLIST_IDS.map((id) => itemMap.get(id)).filter(
    (item): item is CatalogItem => Boolean(item),
  );
  const spotlightPool = SPOTLIGHT_IDS.map((id) => itemMap.get(id)).filter(
    (item): item is CatalogItem => Boolean(item),
  );
  const queueItems = QUEUE_IDS.map((id) => itemMap.get(id)).filter(
    (item): item is CatalogItem => Boolean(item),
  );

  const spotlight = spotlightPool[spotlightIdx % spotlightPool.length] ?? items[0];
  const spotlightStage = spotlight ? stageMap.get(spotlight.stageId) : undefined;

  const masteredCount = hydrated ? masteredIds.length : 0;
  const bookmarkedCount = hydrated ? bookmarkedIds.length : 0;
  const pct = items.length > 0 ? Math.round((masteredCount / items.length) * 100) : 0;

  const unreadItems = hydrated
    ? items.filter((item) => !masteredIds.includes(item.id))
    : items;
  const activePool = unreadItems.length > 0 ? unreadItems : items;
  const activeItem =
    activePool[((playerOffset % activePool.length) + activePool.length) % activePool.length] ??
    items[0];
  const activeStage = activeItem ? stageMap.get(activeItem.stageId) : undefined;
  const activeBookmarked = hydrated && activeItem ? bookmarkedIds.includes(activeItem.id) : false;

  return (
    <div className="relative overflow-x-clip">
      {/* Soft pastel geometric accents behind cards matching reference */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute top-72 -left-16 size-56 rotate-12 rounded-3xl bg-pop-mint/35"
      />
      <div
        aria-hidden="true"
        className="pointer-events-none absolute top-56 -right-12 size-52 -rotate-12 rounded-3xl bg-pop-coral/20"
      />
      <div
        aria-hidden="true"
        className="pointer-events-none absolute bottom-12 left-1/4 size-44 rounded-full bg-pop-mint/25"
      />

      <div className="relative mx-auto max-w-7xl space-y-8 px-4 pt-8 pb-6 sm:px-6 sm:pt-10 lg:px-8">
        {/* Row 1: 3 Reference Cards (Playlist / Spotlight / Reader Profile) */}
        <div className="grid grid-cols-1 gap-6 md:grid-cols-2 lg:grid-cols-3">
          {/* Card 1: Coral-Header Starter Playlist Card */}
          <div className="flex flex-col gap-2">
            <p className="eyebrow pl-1">Starter Playlist</p>
            <div className="showcase-card flex flex-1 flex-col overflow-hidden">
              <div className="flex items-center gap-3.5 bg-pop-coral p-4 text-on-dark-pop">
                <div
                  aria-hidden="true"
                  className="flex size-16 shrink-0 items-center justify-center rounded-xl bg-pop-mint text-on-pop"
                >
                  <svg viewBox="0 0 48 48" fill="none" className="size-11">
                    <circle cx="24" cy="18" r="9" fill="var(--color-pop-blue)" />
                    <path
                      d="M11 40C11 32 17 28 24 28C31 28 37 32 37 40"
                      fill="var(--color-pop-yellow)"
                    />
                    <circle cx="34" cy="14" r="4" fill="var(--color-pop-coral)" />
                  </svg>
                </div>
                <div className="min-w-0">
                  <p className="font-mono text-[10px] font-bold tracking-widest uppercase opacity-90">
                    Curated Tracks
                  </p>
                  <h2 className="font-display text-xl leading-tight font-extrabold uppercase">
                    Core Security
                  </h2>
                  <p className="mt-0.5 text-xs font-medium opacity-90">3 essential first reads</p>
                </div>
              </div>

              <ul className="flex flex-1 flex-col divide-y divide-border-subtle px-4 py-1">
                {playlistItems.map((item, idx) => {
                  const saved = hydrated && bookmarkedIds.includes(item.id);
                  const dotColors = ["bg-pop-mint", "bg-pop-lavender", "bg-pop-coral"];
                  return (
                    <li key={item.id} className="flex items-center gap-3 py-3">
                      <Link
                        href={`/techniques/${item.slug}/`}
                        className="group flex min-w-0 flex-1 items-center gap-3"
                      >
                        <span
                          className={`flex size-9 shrink-0 items-center justify-center rounded-xl font-mono text-xs font-bold text-on-pop ${
                            dotColors[idx % dotColors.length]
                          }`}
                        >
                          {pad(item.id)}
                        </span>
                        <span className="min-w-0 flex-1">
                          <span className="block truncate text-sm font-bold text-foreground transition-colors group-hover:text-accent">
                            {item.title}
                          </span>
                          <span className="block truncate text-xs text-muted-foreground">
                            Stage {item.stageId} · {item.difficulty}
                          </span>
                        </span>
                      </Link>
                      <button
                        type="button"
                        onClick={() => toggleBookmarked(item.id)}
                        aria-label={saved ? "Remove bookmark" : "Save playbook"}
                        aria-pressed={saved}
                        className="inline-flex size-8 shrink-0 cursor-pointer items-center justify-center rounded-full text-muted-foreground transition-colors hover:bg-surface-muted hover:text-pop-coral"
                      >
                        <Heart
                          className={`size-4 ${saved ? "fill-pop-coral text-pop-coral" : ""}`}
                          aria-hidden="true"
                        />
                      </button>
                    </li>
                  );
                })}
              </ul>
            </div>
          </div>

          {/* Card 2: Full Royal Cobalt Spotlight Card */}
          <div className="flex flex-col gap-2">
            <p className="eyebrow pl-1">Featured Playbook</p>
            <div className="flex flex-1 flex-col justify-between rounded-[1.25rem] border-[1.25px] border-pop-blue bg-pop-blue p-4 text-on-dark-pop">
              {/* Framed inner illustration tile */}
              <Link
                href={`/techniques/${spotlight.slug}/`}
                className="group relative flex h-36 flex-col justify-between overflow-hidden rounded-xl border border-white/25 bg-pop-lavender/35 p-4 transition-colors hover:bg-pop-lavender/45"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] font-bold tracking-wider uppercase">
                    Stage {String(spotlight.stageId).padStart(2, "0")}
                  </span>
                  <span className="rounded-full bg-white/20 px-2.5 py-0.5 font-mono text-[10px] font-bold uppercase tabular-nums">
                    #{pad(spotlight.id)}
                  </span>
                </div>

                {/* Minimal geometric wave/shield illustration */}
                <svg
                  viewBox="0 0 220 72"
                  fill="none"
                  aria-hidden="true"
                  className="mx-auto h-16 w-full max-w-[13rem]"
                >
                  <circle cx="110" cy="40" r="30" fill="#FDFBF7" fillOpacity="0.18" />
                  <path
                    d="M110 12L134 21V36C134 50 123 60 110 65C97 60 86 50 86 36V21L110 12Z"
                    fill="#FDFBF7"
                    fillOpacity="0.92"
                  />
                  <path
                    d="M101 38L107 44L120 31"
                    stroke="var(--color-pop-blue)"
                    strokeWidth="3.5"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  />
                  <circle cx="52" cy="36" r="6" fill="var(--color-pop-yellow)" />
                  <circle cx="168" cy="26" r="5" fill="var(--color-pop-mint)" />
                  <circle cx="174" cy="50" r="3.5" fill="var(--color-pop-coral)" />
                </svg>
              </Link>

              <div className="mt-4 space-y-1">
                <p className="font-mono text-[11px] font-semibold tracking-wider uppercase opacity-80">
                  {spotlightStage?.shortTitle ?? `Stage ${spotlight.stageId}`} · {spotlight.type}
                </p>
                <Link
                  href={`/techniques/${spotlight.slug}/`}
                  className="line-clamp-2 font-display text-lg leading-snug font-extrabold hover:underline"
                >
                  {spotlight.title}
                </Link>
              </div>

              <div className="mt-4 flex items-center justify-between pt-1">
                <Link
                  href={`/techniques/${spotlight.slug}/`}
                  aria-label={`Read ${spotlight.title}`}
                  className="inline-flex size-11 items-center justify-center rounded-full bg-white text-pop-blue transition-transform duration-150 hover:scale-105"
                >
                  <Play className="ml-0.5 size-5 fill-current" aria-hidden="true" />
                </Link>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setSpotlightIdx((i) => (i + 1) % spotlightPool.length)}
                    aria-label="Next featured playbook"
                    title="Shuffle featured playbook"
                    className="inline-flex size-9 cursor-pointer items-center justify-center rounded-full bg-white/15 text-on-dark-pop transition-colors hover:bg-white/25"
                  >
                    <Shuffle className="size-4" aria-hidden="true" />
                  </button>
                  <Link
                    href={`/techniques/${spotlight.slug}/`}
                    className="inline-flex h-9 items-center gap-1.5 rounded-full bg-white/15 px-3.5 text-xs font-bold transition-colors hover:bg-white/25"
                  >
                    <span>Read</span>
                    <ArrowRight className="size-3.5" aria-hidden="true" />
                  </Link>
                </div>
              </div>
            </div>
          </div>

          {/* Card 3: Reader Profile Card with tilted TRENDING/ACTIVE sticker */}
          <div className="flex flex-col gap-2 md:col-span-2 lg:col-span-1">
            <p className="eyebrow pl-1">Reader Profile</p>
            <div className="showcase-card relative flex flex-1 flex-col justify-between">
              <span className="sticker absolute -top-3 right-4 rotate-6 bg-pop-lavender text-on-pop">
                {masteredCount > 0 ? `${pct}% Done` : "121 Guides"}
              </span>

              <div className="flex flex-col items-center px-5 pt-7 pb-5 text-center">
                <div className="flex size-20 items-center justify-center rounded-full border-2 border-pop-blue bg-pop-lavender/35">
                  <span className="font-display text-2xl font-extrabold text-foreground tabular-nums">
                    {masteredCount}
                  </span>
                </div>

                <h2 className="mt-3 font-display text-lg font-extrabold tracking-wide text-foreground uppercase">
                  Your Reading Log
                </h2>
                <p className="mt-1 text-xs font-medium text-muted-foreground tabular-nums">
                  {masteredCount} Mastered · {bookmarkedCount} Saved · {items.length - masteredCount}{" "}
                  Left
                </p>

                <div className="mt-4 flex w-full items-center justify-center gap-2.5">
                  <Link href="/roadmap/" className="btn btn-secondary btn-sm flex-1">
                    Roadmap
                  </Link>
                  <Link
                    href={`/techniques/${activeItem.slug}/`}
                    className="btn btn-primary btn-sm flex-1"
                  >
                    {masteredCount > 0 ? "Continue" : "Start #001"}
                  </Link>
                </div>
              </div>

              <div className="grid grid-cols-3 border-t border-border-subtle">
                <Link
                  href="/"
                  className="flex h-11 items-center justify-center text-foreground transition-colors hover:bg-surface-muted"
                  title="Home"
                  aria-label="Home"
                >
                  <Home className="size-4" aria-hidden="true" />
                </Link>
                <Link
                  href="/stages/"
                  className="flex h-11 items-center justify-center border-x border-border-subtle text-muted-foreground transition-colors hover:bg-surface-muted hover:text-foreground"
                  title="All 9 stages"
                  aria-label="All 9 stages"
                >
                  <Layers className="size-4" aria-hidden="true" />
                </Link>
                <Link
                  href="/cases/"
                  className="flex h-11 items-center justify-center text-muted-foreground transition-colors hover:bg-surface-muted hover:text-foreground"
                  title="Real-world cases"
                  aria-label="Real-world cases"
                >
                  <BookOpen className="size-4" aria-hidden="true" />
                </Link>
              </div>
            </div>
          </div>
        </div>

        {/* Row 2: Full-Width "NOW READING" Player-Style Card */}
        <div className="space-y-2">
          <p className="eyebrow pl-1">Up Next in Your Reading Queue</p>
          <div className="showcase-card relative p-5 sm:p-6">
            <span className="sticker absolute -top-3.5 left-1/2 hidden -translate-x-1/2 -rotate-3 bg-pop-mint text-on-pop sm:inline-flex">
              Reading
            </span>

            <div className="flex flex-col gap-5 md:flex-row md:items-center">
              {/* Square dark cover tile with tilted yellow badge */}
              <Link
                href={`/techniques/${activeItem.slug}/`}
                className="relative flex size-24 shrink-0 flex-col items-center justify-center rounded-2xl bg-[#1F2937] text-on-dark-pop transition-transform duration-150 hover:scale-[1.02] sm:size-28"
              >
                <span className="sticker absolute -top-2 -right-3 rotate-6 bg-pop-yellow px-2 py-0.5 text-[9px] text-on-pop">
                  Up Next
                </span>
                <span className="font-mono text-[10px] font-semibold tracking-widest uppercase opacity-70">
                  Playbook
                </span>
                <span className="font-display text-3xl font-extrabold tabular-nums">
                  {pad(activeItem.id)}
                </span>
              </Link>

              {/* Center info + controls + progress bar */}
              <div className="min-w-0 flex-1 space-y-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <p className="font-mono text-[11px] font-bold tracking-wider text-muted-foreground uppercase">
                      Stage {activeItem.stageId} · {activeStage?.shortTitle ?? "Curriculum"} ·{" "}
                      {activeItem.type}
                    </p>
                    <Link
                      href={`/techniques/${activeItem.slug}/`}
                      className="block truncate font-display text-xl font-extrabold text-foreground transition-colors hover:text-accent sm:text-2xl"
                    >
                      {activeItem.title}
                    </Link>
                    <p className="line-clamp-1 text-sm text-muted-foreground">
                      {activeItem.summary}
                    </p>
                  </div>

                  <button
                    type="button"
                    onClick={() => toggleBookmarked(activeItem.id)}
                    aria-label={activeBookmarked ? "Remove bookmark" : "Bookmark playbook"}
                    aria-pressed={activeBookmarked}
                    className="inline-flex size-9 shrink-0 cursor-pointer items-center justify-center rounded-full text-muted-foreground transition-colors hover:bg-surface-muted hover:text-pop-coral"
                  >
                    <Heart
                      className={`size-5 ${activeBookmarked ? "fill-pop-coral text-pop-coral" : ""}`}
                      aria-hidden="true"
                    />
                  </button>
                </div>

                {/* Controls + Mastery progress bar */}
                <div className="flex flex-wrap items-center gap-4 pt-1">
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setPlayerOffset((o) => o - 1)}
                      aria-label="Previous unread playbook"
                      className="inline-flex size-8 cursor-pointer items-center justify-center rounded-full text-foreground transition-colors hover:bg-surface-muted"
                    >
                      <SkipBack className="size-4 fill-current" aria-hidden="true" />
                    </button>
                    <Link
                      href={`/techniques/${activeItem.slug}/`}
                      className="inline-flex h-10 items-center gap-2 rounded-full bg-ink-solid px-5 text-xs font-bold text-ink-foreground transition-colors hover:bg-pop-blue hover:text-on-dark-pop"
                    >
                      <Play className="size-3.5 fill-current" aria-hidden="true" />
                      <span>Read article</span>
                    </Link>
                    <button
                      type="button"
                      onClick={() => setPlayerOffset((o) => o + 1)}
                      aria-label="Next unread playbook"
                      className="inline-flex size-8 cursor-pointer items-center justify-center rounded-full text-foreground transition-colors hover:bg-surface-muted"
                    >
                      <SkipForward className="size-4 fill-current" aria-hidden="true" />
                    </button>
                  </div>

                  <div className="flex min-w-[12rem] flex-1 items-center gap-3">
                    <span className="font-mono text-xs font-semibold text-muted-foreground tabular-nums">
                      {masteredCount}/{items.length}
                    </span>
                    <div
                      className="meter flex-1"
                      role="progressbar"
                      aria-valuemin={0}
                      aria-valuemax={items.length}
                      aria-valuenow={masteredCount}
                      aria-label="Overall curriculum progress"
                    >
                      <span style={{ width: `${Math.max(pct, 2)}%` }} />
                    </div>
                    <span className="font-mono text-xs font-bold text-foreground tabular-nums">
                      {pct}%
                    </span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>

        {/* Row 3: 2-Column Split (Essential List + Yellow Baseline Card & Quick Dock) */}
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          {/* Left: Quick Picks List with bottom 3-tab bar */}
          <div className="flex flex-col gap-2 lg:col-span-6">
            <p className="eyebrow pl-1">Recommended Reads</p>
            <div className="showcase-card flex flex-1 flex-col overflow-hidden">
              <ul className="flex-1 divide-y divide-border-subtle px-4 py-1">
                {queueItems.map((item, idx) => {
                  const saved = hydrated && bookmarkedIds.includes(item.id);
                  return (
                    <li key={item.id} className="flex items-center gap-3 py-3">
                      <Link
                        href={`/techniques/${item.slug}/`}
                        className="group flex min-w-0 flex-1 items-center gap-3"
                      >
                        <span
                          className={`flex size-9 shrink-0 items-center justify-center rounded-full border border-border-ink ${
                            idx === 1
                              ? "bg-surface text-foreground"
                              : "bg-pop-lavender text-on-pop"
                          }`}
                        >
                          <Play className="ml-0.5 size-3.5 fill-current" aria-hidden="true" />
                        </span>
                        <span className="min-w-0 flex-1">
                          <span className="block truncate text-sm font-bold text-foreground transition-colors group-hover:text-accent">
                            {item.title}
                          </span>
                          <span className="block truncate text-xs text-muted-foreground">
                            Stage {item.stageId} · {item.type}
                          </span>
                        </span>
                      </Link>
                      <button
                        type="button"
                        onClick={() => toggleBookmarked(item.id)}
                        aria-label={saved ? "Remove star" : "Star playbook"}
                        aria-pressed={saved}
                        className="inline-flex size-8 shrink-0 cursor-pointer items-center justify-center rounded-full text-pop-coral transition-transform hover:scale-110"
                      >
                        <Star
                          className={`size-4 ${saved ? "fill-pop-coral" : "fill-pop-coral/30"}`}
                          aria-hidden="true"
                        />
                      </button>
                      <span className="w-10 text-right font-mono text-xs font-semibold text-muted-foreground tabular-nums">
                        #{pad(item.id)}
                      </span>
                    </li>
                  );
                })}
              </ul>

              <div className="grid grid-cols-3 border-t border-border-subtle bg-surface-muted/40">
                <Link
                  href="/stages/"
                  className="flex flex-col items-center justify-center gap-1 py-2.5 text-[11px] font-bold text-foreground transition-colors hover:bg-surface-muted"
                >
                  <Layers className="size-4" aria-hidden="true" />
                  <span>STAGES</span>
                </Link>
                <Link
                  href="/matrix/"
                  className="flex flex-col items-center justify-center gap-1 border-x border-border-subtle py-2.5 text-[11px] font-bold text-muted-foreground transition-colors hover:bg-surface-muted hover:text-foreground"
                >
                  <Grid2x2 className="size-4" aria-hidden="true" />
                  <span>MATRIX</span>
                </Link>
                <Link
                  href="/cases/"
                  className="flex flex-col items-center justify-center gap-1 py-2.5 text-[11px] font-bold text-muted-foreground transition-colors hover:bg-surface-muted hover:text-foreground"
                >
                  <Compass className="size-4" aria-hidden="true" />
                  <span>CASES</span>
                </Link>
              </div>
            </div>
          </div>

          {/* Right: Butter Yellow Release Alert Banner + Floating Stickers + 5-Icon Quick Dock */}
          <div className="flex flex-col justify-between gap-5 lg:col-span-6">
            <div className="space-y-2">
              <p className="eyebrow pl-1">Curriculum Baseline</p>
              <div className="relative pt-3 pb-4">
                <span className="sticker absolute top-0 right-4 z-10 rotate-6 bg-pop-lavender text-on-pop">
                  2026 Ready
                </span>
                <span className="sticker absolute bottom-1 left-3 z-10 -rotate-6 bg-pop-mint text-on-pop">
                  9 Stages
                </span>
                <span className="sticker absolute right-3 bottom-0 z-10 -rotate-3 bg-pop-coral text-on-pop">
                  OWASP · MCP
                </span>

                <Link
                  href="/stages/"
                  className="block rounded-[1.25rem] border-[1.25px] border-border-ink bg-pop-yellow px-6 py-7 text-on-pop transition-transform duration-150 hover:-translate-y-0.5"
                >
                  <p className="font-display text-xl font-extrabold tracking-tight uppercase sm:text-2xl">
                    121 Structured Playbooks
                  </p>
                  <p className="mt-1.5 max-w-[44ch] text-sm font-medium text-on-pop/85">
                    Every article pairs a clean mental model, vulnerable vs. hardened code, caveats,
                    edge cases, and a hands-on verification checklist.
                  </p>
                </Link>
              </div>
            </div>

            {/* Clean rounded 5-icon quick action dock matching bottom-right of reference */}
            <div className="showcase-card grid grid-cols-5 overflow-hidden">
              <Link
                href="/"
                title="Home"
                aria-label="Home"
                className="flex h-13 items-center justify-center text-foreground transition-colors hover:bg-surface-muted"
              >
                <Home className="size-5" aria-hidden="true" />
              </Link>
              <Link
                href="/stages/"
                title="All 9 stages"
                aria-label="All 9 stages"
                className="flex h-13 items-center justify-center text-muted-foreground transition-colors hover:bg-surface-muted hover:text-foreground"
              >
                <Layers className="size-5" aria-hidden="true" />
              </Link>
              <Link
                href="/roadmap/"
                title="8-month roadmap"
                aria-label="8-month roadmap"
                className="flex h-13 items-center justify-center text-muted-foreground transition-colors hover:bg-surface-muted hover:text-foreground"
              >
                <MapIcon className="size-5" aria-hidden="true" />
              </Link>
              <button
                type="button"
                onClick={() => window.dispatchEvent(new CustomEvent("sec-open-search"))}
                title="Search playbooks"
                aria-label="Search playbooks"
                className="flex h-13 cursor-pointer items-center justify-center text-muted-foreground transition-colors hover:bg-surface-muted hover:text-foreground"
              >
                <Search className="size-5" aria-hidden="true" />
              </button>
              <a
                href="#catalog"
                title="Jump to all 121 techniques"
                aria-label="Jump to all 121 techniques"
                className="flex h-13 items-center justify-center text-foreground transition-colors hover:bg-pop-blue hover:text-on-dark-pop"
              >
                <ArrowRight className="size-5" aria-hidden="true" />
              </a>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
