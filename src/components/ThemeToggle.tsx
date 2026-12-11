"use client";

import { useEffect } from "react";
import { MonitorCog } from "lucide-react";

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

function ensureMeta(): HTMLMetaElement | null {
  let meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
  if (!meta) {
    meta = document.createElement("meta");
    meta.name = "color-scheme";
    meta.content = "dark";
    document.head.appendChild(meta);
  }
  return meta;
}

export function ThemeToggle() {
  useEffect(() => {
    ensureMeta();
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
      aria-label="Toggle terminal glow mode"
      title="Toggle terminal glow mode"
      className="btn-square shrink-0"
    >
      <MonitorCog className="size-4" aria-hidden="true" />
      <span className="sr-only">Toggle terminal glow mode</span>
    </button>
  );
}
