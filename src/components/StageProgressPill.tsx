"use client";

import { useProgress } from "@/lib/progress";

function ProgressMeter({
  completed,
  total,
  className,
  showPct = false,
}: {
  completed: number;
  total: number;
  className: string;
  showPct?: boolean;
}) {
  const pct = total > 0 ? Math.round((completed / total) * 100) : 0;
  return (
    <div className="flex items-center gap-2.5 text-xs font-semibold text-foreground">
      <div
        className={`meter ${className}`}
        role="progressbar"
        aria-valuemin={0}
        aria-valuemax={total}
        aria-valuenow={completed}
        aria-label={`${completed} of ${total} mastered`}
      >
        <span style={{ width: `${pct}%` }} />
      </div>
      <span className="min-w-[3rem] text-right font-mono tabular-nums">
        {completed}/{total}
        {showPct && <span className="ml-1.5 text-muted-foreground">({pct}%)</span>}
      </span>
    </div>
  );
}

export function StageProgressPill({ startId, endId }: { startId: number; endId: number }) {
  const { hydrated, masteredIds } = useProgress();
  const total = endId - startId + 1;
  const completed = hydrated ? masteredIds.filter((id) => id >= startId && id <= endId).length : 0;
  return <ProgressMeter completed={completed} total={total} className="w-20" />;
}

export function PhaseProgressPill({ ranges }: { ranges: Array<[number, number]> }) {
  const { hydrated, masteredIds } = useProgress();
  const total = ranges.reduce((acc, [s, e]) => acc + (e - s + 1), 0);
  const completed = hydrated
    ? masteredIds.filter((id) => ranges.some(([s, e]) => id >= s && id <= e)).length
    : 0;
  return <ProgressMeter completed={completed} total={total} className="w-28" showPct />;
}
