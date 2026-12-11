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
    <figure className="min-w-0 overflow-hidden rounded-card border border-border-subtle bg-code">
      <figcaption className="flex items-center justify-between gap-2 border-b border-border-subtle bg-surface px-2.5 py-2 pl-4">
        <div className="flex min-w-0 items-center gap-2.5">
          <span
            className={`size-2 shrink-0 rounded-full ${
              variantTone === "attack" ? "bg-offensive" : "bg-defensive"
            }`}
            aria-hidden="true"
          />
          <span
            className={`font-mono text-xs font-semibold ${
              variantTone === "attack" ? "text-offensive" : "text-defensive"
            }`}
          >
            {variantLabel}
          </span>
          <span aria-hidden="true" className="text-border-ink">
            ·
          </span>
          <span className="truncate font-mono text-xs text-cream-dim">{filename}</span>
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

      <div className="border-t border-border-subtle bg-surface px-4 py-3.5 text-sm leading-relaxed">
        <span className="font-mono text-xs font-semibold tracking-wide text-cyan uppercase">{"// "}why it matters</span>
        <p className="mt-1 reader-prose text-cream">
          <ProseText text={annotation} />
        </p>
      </div>
    </figure>
  );
}
