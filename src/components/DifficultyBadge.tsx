import type { Difficulty } from "@/types/curriculum";

const LEVELS: Record<Difficulty, number> = {
  Foundation: 1,
  Intermediate: 2,
  Advanced: 3,
  Expert: 4,
};

export function DifficultyBadge({ difficulty }: { difficulty: Difficulty }) {
  const level = LEVELS[difficulty];
  return (
    <span className="badge badge-neutral" title={`Difficulty: ${difficulty}`}>
      <span className="inline-flex items-end gap-[2px]" aria-hidden="true">
        {[1, 2, 3, 4].map((step) => (
          <span
            key={step}
            className={`w-[3px] rounded-xs ${
              step <= level ? "bg-foreground" : "bg-border-subtle"
            }`}
            style={{ height: `${4 + step * 2}px` }}
          />
        ))}
      </span>
      <span>{difficulty}</span>
    </span>
  );
}
