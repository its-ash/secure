"use client";

import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useSyncExternalStore,
  type ReactNode,
} from "react";

const STORAGE_KEY = "sec-mastery-v1";
const CHANGE_EVENT = "sec-mastery-progress-change";

interface ProgressState {
  masteredIds: number[];
  bookmarkedIds: number[];
  checkedSteps: Record<string, boolean>;
}

const EMPTY_STATE: ProgressState = {
  masteredIds: [],
  bookmarkedIds: [],
  checkedSteps: {},
};

let cachedRaw: string | null = null;
let cachedParsed: ProgressState = EMPTY_STATE;

function parseStoredProgress(raw: string | null): ProgressState {
  if (!raw) return EMPTY_STATE;
  try {
    const parsed = JSON.parse(raw) as Partial<ProgressState>;
    const masteredIds = Array.isArray(parsed.masteredIds)
      ? parsed.masteredIds.filter(
          (n): n is number => typeof n === "number" && Number.isInteger(n) && n >= 1 && n <= 121,
        )
      : [];
    const bookmarkedIds = Array.isArray(parsed.bookmarkedIds)
      ? parsed.bookmarkedIds.filter(
          (n): n is number => typeof n === "number" && Number.isInteger(n) && n >= 1 && n <= 121,
        )
      : [];
    const checkedSteps: Record<string, boolean> = {};
    if (
      parsed.checkedSteps &&
      typeof parsed.checkedSteps === "object" &&
      !Array.isArray(parsed.checkedSteps)
    ) {
      for (const [key, val] of Object.entries(parsed.checkedSteps)) {
        if (/^\d+-\d+$/.test(key) && typeof val === "boolean") {
          checkedSteps[key] = val;
        }
      }
    }
    return {
      masteredIds: Array.from(new Set(masteredIds)),
      bookmarkedIds: Array.from(new Set(bookmarkedIds)),
      checkedSteps,
    };
  } catch {
    return EMPTY_STATE;
  }
}

function getClientSnapshot(): ProgressState {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (raw !== cachedRaw) {
      cachedRaw = raw;
      cachedParsed = parseStoredProgress(raw);
    }
    return cachedParsed;
  } catch {
    return EMPTY_STATE;
  }
}

function getServerSnapshot(): ProgressState {
  return EMPTY_STATE;
}

function subscribeProgress(callback: () => void): () => void {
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

function writeProgress(next: ProgressState) {
  const serialized = JSON.stringify(next);
  cachedRaw = serialized;
  cachedParsed = next;
  try {
    window.localStorage.setItem(STORAGE_KEY, serialized);
  } catch {
    // Ignore storage quota or private browsing errors
  }
  window.dispatchEvent(new Event(CHANGE_EVENT));
}

function subscribeHydration(): () => void {
  return () => {};
}

interface ProgressContextValue {
  hydrated: boolean;
  masteredIds: number[];
  bookmarkedIds: number[];
  checkedSteps: Record<string, boolean>;
  isMastered: (id: number) => boolean;
  isBookmarked: (id: number) => boolean;
  isStepChecked: (techId: number, stepIdx: number) => boolean;
  toggleMastered: (id: number) => void;
  toggleBookmarked: (id: number) => void;
  toggleStep: (techId: number, stepIdx: number) => void;
  resetProgress: () => void;
}

const ProgressContext = createContext<ProgressContextValue | null>(null);

export function ProgressProvider({ children }: { children: ReactNode }) {
  const state = useSyncExternalStore(
    subscribeProgress,
    getClientSnapshot,
    getServerSnapshot,
  );
  const hydrated = useSyncExternalStore(
    subscribeHydration,
    () => true,
    () => false,
  );

  const toggleMastered = useCallback((id: number) => {
    const prev = getClientSnapshot();
    const exists = prev.masteredIds.includes(id);
    writeProgress({
      ...prev,
      masteredIds: exists
        ? prev.masteredIds.filter((item) => item !== id)
        : [...prev.masteredIds, id],
    });
  }, []);

  const toggleBookmarked = useCallback((id: number) => {
    const prev = getClientSnapshot();
    const exists = prev.bookmarkedIds.includes(id);
    writeProgress({
      ...prev,
      bookmarkedIds: exists
        ? prev.bookmarkedIds.filter((item) => item !== id)
        : [...prev.bookmarkedIds, id],
    });
  }, []);

  const toggleStep = useCallback((techId: number, stepIdx: number) => {
    const prev = getClientSnapshot();
    const key = `${techId}-${stepIdx}`;
    writeProgress({
      ...prev,
      checkedSteps: {
        ...prev.checkedSteps,
        [key]: !prev.checkedSteps[key],
      },
    });
  }, []);

  const resetProgress = useCallback(() => {
    cachedRaw = null;
    cachedParsed = EMPTY_STATE;
    try {
      window.localStorage.removeItem(STORAGE_KEY);
    } catch {
      // Ignore storage errors
    }
    window.dispatchEvent(new Event(CHANGE_EVENT));
  }, []);

  const value = useMemo<ProgressContextValue>(() => {
    const masteredSet = new Set(state.masteredIds);
    const bookmarkedSet = new Set(state.bookmarkedIds);
    return {
      hydrated,
      masteredIds: state.masteredIds,
      bookmarkedIds: state.bookmarkedIds,
      checkedSteps: state.checkedSteps,
      isMastered: (id: number) => masteredSet.has(id),
      isBookmarked: (id: number) => bookmarkedSet.has(id),
      isStepChecked: (techId: number, stepIdx: number) =>
        Boolean(state.checkedSteps[`${techId}-${stepIdx}`]),
      toggleMastered,
      toggleBookmarked,
      toggleStep,
      resetProgress,
    };
  }, [hydrated, state, toggleMastered, toggleBookmarked, toggleStep, resetProgress]);

  return <ProgressContext.Provider value={value}>{children}</ProgressContext.Provider>;
}

export function useProgress() {
  const ctx = useContext(ProgressContext);
  if (!ctx) {
    throw new Error("useProgress must be used inside ProgressProvider");
  }
  return ctx;
}
