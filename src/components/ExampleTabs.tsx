"use client";

import { useState } from "react";
import { CodeBlock } from "@/components/CodeBlock";

interface SnippetView {
  filename: string;
  language: string;
  rawCode: string;
  highlightedHtml: string;
  annotation: string;
}

interface ExampleTabsProps {
  attack: SnippetView;
  defense: SnippetView;
}

type ViewMode = "attack" | "defense" | "split";

const TABS: Array<{ value: ViewMode; label: string; dot?: string; desktopOnly?: boolean }> = [
  { value: "attack", label: "vulnerable", dot: "bg-offensive" },
  { value: "defense", label: "hardened", dot: "bg-defensive" },
  { value: "split", label: "diff side-by-side", desktopOnly: true },
];

export function ExampleTabs({ attack, defense }: ExampleTabsProps) {
  const [mode, setMode] = useState<ViewMode>("attack");

  return (
    <div className="space-y-4">
      <div role="tablist" aria-label="Code example view" className="segmented">
        {TABS.map((tab) => (
          <button
            key={tab.value}
            type="button"
            role="tab"
            aria-selected={mode === tab.value}
            onClick={() => setMode(tab.value)}
            className={`segmented-item ${tab.desktopOnly ? "hidden lg:inline-flex" : ""}`}
          >
            {tab.dot && (
              <span className={`size-2 rounded-full ${tab.dot}`} aria-hidden="true" />
            )}
            <span>{tab.label}</span>
          </button>
        ))}
      </div>

      {mode === "split" ? (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <CodeBlock {...attack} variantLabel="vulnerable" variantTone="attack" />
          <CodeBlock {...defense} variantLabel="hardened" variantTone="defense" />
        </div>
      ) : mode === "attack" ? (
        <CodeBlock {...attack} variantLabel="vulnerable" variantTone="attack" />
      ) : (
        <CodeBlock {...defense} variantLabel="hardened" variantTone="defense" />
      )}
    </div>
  );
}
