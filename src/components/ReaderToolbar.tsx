"use client";

import { Maximize2, Minimize2, SlidersHorizontal } from "lucide-react";
import {
  useReaderPrefs,
  type ReaderFont,
  type ReaderMeasure,
  type ReaderScale,
} from "@/lib/reader-prefs";

const SCALE_OPTIONS: Array<{ value: ReaderScale; label: string; title: string }> = [
  { value: "compact", label: "S", title: "Compact text" },
  { value: "comfortable", label: "M", title: "Comfortable text" },
  { value: "large", label: "L", title: "Large text" },
];

const FONT_OPTIONS: Array<{ value: ReaderFont; label: string; className: string }> = [
  { value: "sans", label: "Sans", className: "font-sans" },
  { value: "serif", label: "Serif", className: "font-serif" },
];

const MEASURE_OPTIONS: Array<{ value: ReaderMeasure; label: string }> = [
  { value: "full", label: "Full" },
  { value: "comfortable", label: "Comfort" },
];

const POPOVER_ID = "reader-settings";

export function ReaderToolbar() {
  const { prefs, setScale, setFont, setMeasure, toggleFocusMode, toggleWrapCode } =
    useReaderPrefs();

  return (
    <div className="flex items-center gap-2">
      <button
        type="button"
        popoverTarget={POPOVER_ID}
        className="reader-settings-trigger btn btn-secondary btn-sm"
        title="Reading settings"
      >
        <SlidersHorizontal className="size-3.5" aria-hidden="true" />
        <span>Reading</span>
      </button>

      <div
        id={POPOVER_ID}
        popover="auto"
        aria-label="Reading settings"
        className="popover-panel reader-settings-popover w-72 rounded-2xl border border-border-strong bg-surface-elevated p-4 text-foreground shadow-[var(--shadow-elevated)]"
      >
        <div className="space-y-4">
          <fieldset className="space-y-2">
            <legend className="eyebrow mb-1.5">Text size</legend>
            <div className="segmented flex w-full">
              {SCALE_OPTIONS.map((opt) => (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => setScale(opt.value)}
                  aria-pressed={prefs.scale === opt.value}
                  title={opt.title}
                  className="segmented-item flex-1"
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </fieldset>

          <fieldset className="space-y-2">
            <legend className="eyebrow mb-1.5">Typeface</legend>
            <div className="segmented flex w-full">
              {FONT_OPTIONS.map((opt) => (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => setFont(opt.value)}
                  aria-pressed={prefs.font === opt.value}
                  className={`segmented-item flex-1 ${opt.className}`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </fieldset>

          <fieldset className="space-y-2">
            <legend className="eyebrow mb-1.5">Line width</legend>
            <div className="segmented flex w-full">
              {MEASURE_OPTIONS.map((opt) => (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => setMeasure(opt.value)}
                  aria-pressed={prefs.measure === opt.value}
                  className="segmented-item flex-1"
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </fieldset>

          <label className="flex cursor-pointer items-center justify-between gap-3 border-t border-border-subtle pt-3 text-xs font-medium text-foreground">
            <span>Wrap long code lines</span>
            <input
              type="checkbox"
              role="switch"
              checked={prefs.wrapCode}
              onChange={toggleWrapCode}
              className="size-4 accent-foreground"
            />
          </label>
        </div>
      </div>

      <button
        type="button"
        onClick={toggleFocusMode}
        aria-pressed={prefs.focusMode}
        title="Focus mode (f)"
        className="btn btn-secondary btn-sm"
      >
        {prefs.focusMode ? (
          <Minimize2 className="size-3.5" aria-hidden="true" />
        ) : (
          <Maximize2 className="size-3.5" aria-hidden="true" />
        )}
        <span>{prefs.focusMode ? "Exit focus" : "Focus"}</span>
      </button>
    </div>
  );
}
