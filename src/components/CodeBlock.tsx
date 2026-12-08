"use client";

import { useEffect, useRef, useState } from "react";
import { Check, Copy, WrapText } from "lucide-react";
import { ProseText } from "@/components/ProseText";
import { useReaderPrefs } from "@/lib/reader-prefs";

interface CodeBlockProps {
  filename: string;
  language: string;
  rawCode: string;
  highlightedHtml: string;
  annotation: string;
  variantLabel: string;
  variantTone: "attack" | "defense";
}

export function CodeBlock({
  filename,
  language,
  rawCode,
  highlightedHtml,
  annotation,
  variantLabel,
  variantTone,
}: CodeBlockProps) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<number | null>(null);
  const { prefs, toggleWrapCode } = useReaderPrefs();

  useEffect(
    () => () => {
      if (timerRef.current) window.clearTimeout(timerRef.current);
    },
    [],
  );

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(rawCode);
      setCopied(true);
      if (timerRef.current) window.clearTimeout(timerRef.current);
      timerRef.current = window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard can be unavailable in restricted contexts
    }
  };

  return (
    <figure className="min-w-0 overflow-hidden rounded-2xl border border-border-strong bg-surface">
      <figcaption className="flex items-center justify-between gap-2 border-b border-border-subtle bg-surface-muted/50 py-2.5 pr-2.5 pl-4">
        <div className="flex min-w-0 items-center gap-2.5">
          <span
            className={`size-2 shrink-0 rounded-full ${
              variantTone === "attack" ? "bg-offensive" : "bg-defensive"
            }`}
            aria-hidden="true"
          />
          <span className="text-xs font-semibold text-foreground">{variantLabel}</span>
          <span aria-hidden="true" className="text-border-strong">
            ·
          </span>
          <span className="truncate font-mono text-xs text-muted-foreground">{filename}</span>
          <span className="sr-only">Language: {language}</span>
        </div>
        <div className="flex shrink-0 items-center gap-1">
          <button
            type="button"
            onClick={toggleWrapCode}
            aria-pressed={prefs.wrapCode}
            aria-label="Wrap long lines"
            title="Wrap long lines"
            className="btn btn-ghost btn-icon size-8"
          >
            <WrapText className="size-3.5" aria-hidden="true" />
          </button>
          <button
            type="button"
            onClick={handleCopy}
            aria-label={copied ? "Copied" : "Copy code"}
            title="Copy code"
            className="btn btn-ghost btn-icon size-8"
          >
            {copied ? (
              <Check className="size-3.5 text-defensive" aria-hidden="true" />
            ) : (
              <Copy className="size-3.5" aria-hidden="true" />
            )}
          </button>
          <span className="sr-only" aria-live="polite">
            {copied ? "Code copied to clipboard" : ""}
          </span>
        </div>
      </figcaption>

      <div
        className={`shiki-wrapper ${prefs.wrapCode ? "shiki-wrap" : ""}`}
        dangerouslySetInnerHTML={{ __html: highlightedHtml }}
      />

      <div className="border-t border-border-subtle bg-surface px-4 py-3.5 text-sm leading-relaxed text-muted-foreground">
        <span className="font-semibold text-foreground">Why it matters: </span>
        <ProseText text={annotation} />
      </div>
    </figure>
  );
}
