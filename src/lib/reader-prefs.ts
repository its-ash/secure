"use client";

import { useCallback, useSyncExternalStore } from "react";

export type ReaderScale = "compact" | "comfortable" | "large";
export type ReaderFont = "sans" | "serif";
export type ReaderMeasure = "full" | "comfortable";

export interface ReaderPrefs {
  scale: ReaderScale;
  font: ReaderFont;
  measure: ReaderMeasure;
  focusMode: boolean;
  wrapCode: boolean;
}

const STORAGE_KEY = "sec-reader-prefs-v1";
const CHANGE_EVENT = "sec-reader-prefs-change";

const DEFAULT_PREFS: ReaderPrefs = {
  scale: "comfortable",
  font: "sans",
  measure: "full",
  focusMode: false,
  wrapCode: false,
};

let cachedRaw: string | null = null;
let cachedParsed: ReaderPrefs = DEFAULT_PREFS;

function parsePrefs(raw: string | null): ReaderPrefs {
  if (!raw) return DEFAULT_PREFS;
  try {
    const parsed = JSON.parse(raw) as Partial<ReaderPrefs>;
    const scale: ReaderScale =
      parsed.scale === "compact" || parsed.scale === "comfortable" || parsed.scale === "large"
        ? parsed.scale
        : "comfortable";
    const measure: ReaderMeasure = parsed.measure === "comfortable" ? "comfortable" : "full";
    return {
      scale,
      font: parsed.font === "serif" ? "serif" : "sans",
      measure,
      focusMode: Boolean(parsed.focusMode),
      wrapCode: Boolean(parsed.wrapCode),
    };
  } catch {
    return DEFAULT_PREFS;
  }
}

function getClientSnapshot(): ReaderPrefs {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (raw !== cachedRaw) {
      cachedRaw = raw;
      cachedParsed = parsePrefs(raw);
    }
    return cachedParsed;
  } catch {
    return DEFAULT_PREFS;
  }
}

function getServerSnapshot(): ReaderPrefs {
  return DEFAULT_PREFS;
}

function subscribePrefs(callback: () => void): () => void {
  const onStorage = (e: StorageEvent) => {
    if (e.key === STORAGE_KEY || e.key === null) callback();
  };
  const onLocalChange = () => callback();

  window.addEventListener("storage", onStorage);
  window.addEventListener(CHANGE_EVENT, onLocalChange);
  return () => {
    window.removeEventListener("storage", onStorage);
    window.removeEventListener(CHANGE_EVENT, onLocalChange);
  };
}

function writePrefs(next: ReaderPrefs) {
  const serialized = JSON.stringify(next);
  cachedRaw = serialized;
  cachedParsed = next;
  document.documentElement.dataset.readerScale = next.scale;
  document.documentElement.dataset.readerFont = next.font;
  document.documentElement.dataset.readerMeasure = next.measure;
  try {
    window.localStorage.setItem(STORAGE_KEY, serialized);
  } catch {
    // Ignore storage quota or private browsing errors
  }
  window.dispatchEvent(new Event(CHANGE_EVENT));
}

export function useReaderPrefs() {
  const prefs = useSyncExternalStore(subscribePrefs, getClientSnapshot, getServerSnapshot);

  const setScale = useCallback((scale: ReaderScale) => {
    const prev = getClientSnapshot();
    writePrefs({ ...prev, scale });
  }, []);

  const setFont = useCallback((font: ReaderFont) => {
    const prev = getClientSnapshot();
    writePrefs({ ...prev, font });
  }, []);

  const setMeasure = useCallback((measure: ReaderMeasure) => {
    const prev = getClientSnapshot();
    writePrefs({ ...prev, measure });
  }, []);

  const toggleFocusMode = useCallback(() => {
    const prev = getClientSnapshot();
    writePrefs({ ...prev, focusMode: !prev.focusMode });
  }, []);

  const toggleWrapCode = useCallback(() => {
    const prev = getClientSnapshot();
    writePrefs({ ...prev, wrapCode: !prev.wrapCode });
  }, []);

  return {
    prefs,
    setScale,
    setFont,
    setMeasure,
    toggleFocusMode,
    toggleWrapCode,
  };
}
