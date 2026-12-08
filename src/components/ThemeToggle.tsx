"use client";

import { useEffect } from "react";
import { Moon, Sun } from "lucide-react";

const STORAGE_KEY = "color-scheme";

function getSystemScheme(): "light" | "dark" {
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function getEffectiveScheme(): "light" | "dark" {
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  const content = meta?.content;
  if (content === "light" || content === "dark") return content;
  return getSystemScheme();
}

function applySchemeToMeta(stored: string | null) {
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (!meta) return;
  meta.content = stored === "light" || stored === "dark" ? stored : "light dark";
}

export function ThemeToggle() {
  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key === STORAGE_KEY) {
        applySchemeToMeta(e.newValue);
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const handleToggle = () => {
    const current = getEffectiveScheme();
    const target: "light" | "dark" = current === "dark" ? "light" : "dark";
    const system = getSystemScheme();

    try {
      if (target === system) {
        window.localStorage.removeItem(STORAGE_KEY);
        applySchemeToMeta(null);
      } else {
        window.localStorage.setItem(STORAGE_KEY, target);
        applySchemeToMeta(target);
      }
    } catch {
      applySchemeToMeta(target);
    }
  };

  return (
    <button
      type="button"
      onClick={handleToggle}
      aria-label="Toggle color theme"
      title="Toggle light or dark theme"
      className="inline-flex size-10 cursor-pointer items-center justify-center rounded-full border border-border-strong bg-surface text-foreground transition-colors duration-150 hover:border-border-ink hover:bg-surface-muted"
    >
      <span className="theme-icon-light-only items-center justify-center">
        <Moon className="size-4" aria-hidden="true" />
        <span className="sr-only">Switch to dark theme</span>
      </span>
      <span className="theme-icon-dark-only items-center justify-center">
        <Sun className="size-4" aria-hidden="true" />
        <span className="sr-only">Switch to light theme</span>
      </span>
    </button>
  );
}
