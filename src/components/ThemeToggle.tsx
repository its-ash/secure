"use client";

import { useEffect } from "react";
import { Moon, Sun } from "lucide-react";

const STORAGE_KEY = "color-scheme";

function getEffectiveScheme(): "light" | "dark" {
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  return meta?.content === "light" ? "light" : "dark";
}

function applySchemeToMeta(stored: string | null) {
  const meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (!meta) return;
  meta.content = stored === "light" ? "light" : "dark";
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

    try {
      window.localStorage.setItem(STORAGE_KEY, target);
    } catch {
      // Ignore storage failures in restricted contexts.
    }
    applySchemeToMeta(target);
  };

  return (
    <button
      type="button"
      onClick={handleToggle}
      aria-label="Toggle color theme"
      title="Toggle light or dark theme"
      className="btn-square shrink-0"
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
