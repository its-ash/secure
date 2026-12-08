"use client";

import { useEffect, type ReactNode } from "react";
import { useRouter } from "next/navigation";
import { useReaderPrefs } from "@/lib/reader-prefs";
import { useProgress } from "@/lib/progress";

interface TechniqueReaderShellProps {
  techniqueId: number;
  prevSlug: string | null;
  nextSlug: string | null;
  leftSidebar: ReactNode;
  rightSidebar: ReactNode;
  children: ReactNode;
}

export function TechniqueReaderShell({
  techniqueId,
  prevSlug,
  nextSlug,
  leftSidebar,
  rightSidebar,
  children,
}: TechniqueReaderShellProps) {
  const router = useRouter();
  const { prefs, toggleFocusMode } = useReaderPrefs();
  const { toggleMastered } = useProgress();

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      const target = e.target as HTMLElement | null;
      const tag = target?.tagName;
      if (
        tag === "INPUT" ||
        tag === "TEXTAREA" ||
        tag === "SELECT" ||
        target?.isContentEditable ||
        document.querySelector("dialog[open]")
      ) {
        return;
      }

      if (e.key === "[" && prevSlug) {
        e.preventDefault();
        router.push(`/techniques/${prevSlug}/`);
      } else if (e.key === "]" && nextSlug) {
        e.preventDefault();
        router.push(`/techniques/${nextSlug}/`);
      } else if (e.key.toLowerCase() === "f") {
        e.preventDefault();
        toggleFocusMode();
      } else if (e.key.toLowerCase() === "m") {
        e.preventDefault();
        toggleMastered(techniqueId);
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [prevSlug, nextSlug, techniqueId, router, toggleFocusMode, toggleMastered]);

  const articleWidth =
    prefs.measure === "comfortable" ? "mx-auto w-full max-w-[46rem]" : "w-full";

  if (prefs.focusMode) {
    return (
      <div className="w-full px-4 py-10 sm:px-8 sm:py-14 lg:px-14">
        <article className={`${articleWidth} min-w-0 space-y-12`}>{children}</article>
      </div>
    );
  }

  return (
    <div className="w-full px-4 py-8 sm:px-6 sm:py-10 lg:px-8">
      <div className="grid grid-cols-1 gap-8 lg:grid-cols-[15rem_minmax(0,1fr)] xl:grid-cols-[15rem_minmax(0,1fr)_13rem] xl:gap-12">
        <div>{leftSidebar}</div>
        <article className={`${articleWidth} min-w-0 space-y-12 lg:px-2`}>{children}</article>
        <div className="hidden xl:block">{rightSidebar}</div>
      </div>
    </div>
  );
}
