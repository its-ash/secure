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

/**
 * Structural check only: the catalog size arrives as a prop, so the provider
 * filters persisted ids against the real technique count during render instead
 * of a module-level constant that could drift from the curriculum.
 */
const isTechniqueId = (n: unknown): n is number =>
  typeof n === "number" && Number.isInteger(n) && n >= 1;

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
      ? parsed.masteredIds.filter(isTechniqueId)
      : [];
    const bookmarkedIds = Array.isArray(parsed.bookmarkedIds)
      ? parsed.bookmarkedIds.filter(isTechniqueId)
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

export function ProgressProvider({
  children,
  totalTechniques,
}: {
  children: ReactNode;
  totalTechniques: number;
}) {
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
    // Drop ids that no longer exist in the catalog (for example after a
    // curriculum change) so a stale localStorage entry cannot inflate progress.
    const withinCatalog = (id: number) => id <= totalTechniques;
    const masteredIds = state.masteredIds.filter(withinCatalog);
    const bookmarkedIds = state.bookmarkedIds.filter(withinCatalog);
    const masteredSet = new Set(masteredIds);
    const bookmarkedSet = new Set(bookmarkedIds);
    return {
      hydrated,
      masteredIds,
      bookmarkedIds,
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
  }, [
    hydrated,
    state,
    totalTechniques,
    toggleMastered,
    toggleBookmarked,
    toggleStep,
    resetProgress,
  ]);

  return <ProgressContext.Provider value={value}>{children}</ProgressContext.Provider>;
}

export function useProgress() {
  const ctx = useContext(ProgressContext);
  if (!ctx) {
    throw new Error("useProgress must be used inside ProgressProvider");
  }
  return ctx;
}
