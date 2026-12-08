import { ArrowLeftRight, ShieldCheck, Swords } from "lucide-react";
import type { TechniqueType } from "@/types/curriculum";

const TYPE_CONFIG: Record<TechniqueType, { label: string; tone: string; Icon: typeof Swords }> = {
  Offensive: { label: "Offensive", tone: "tone-offensive", Icon: Swords },
  Defensive: { label: "Defensive", tone: "tone-defensive", Icon: ShieldCheck },
  Both: { label: "Dual-use", tone: "tone-both", Icon: ArrowLeftRight },
};

export function TypeBadge({ type }: { type: TechniqueType }) {
  const { label, tone, Icon } = TYPE_CONFIG[type];
  return (
    <span className={`badge ${tone}`}>
      <Icon className="size-3 shrink-0" aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}
