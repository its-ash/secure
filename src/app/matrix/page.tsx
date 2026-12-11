import type { Metadata } from "next";
import Link from "next/link";
import { ArrowUpRight } from "lucide-react";
import { getCatalogItems, TOTAL_TECHNIQUES } from "@/data/curriculum";
import { MatrixExplorer } from "@/components/MatrixExplorer";
import { RoleGuideCards } from "@/components/RoleGuideCards";

export const metadata: Metadata = {
  title: "Framework & Dual-Use Matrix",
  description:
    `Explore all ${TOTAL_TECHNIQUES} cybersecurity techniques grouped by Offensive, Defensive, and Dual-Use roles and filtered across OWASP, MITRE, NIST, and CISA baselines.`,
};

export default function MatrixPage() {
  const items = getCatalogItems();

  return (
    <div className="w-full">
      <header className="relative overflow-hidden border-b border-border-subtle bg-canvas">
        <div className="grid-fade pointer-events-none absolute inset-0" aria-hidden="true" />
        <div className="relative mx-auto max-w-7xl space-y-4 px-4 py-12 sm:px-6 sm:py-14 lg:px-8">
          <div className="flex flex-wrap items-center gap-2">
            <span className="tag-flat">
              <span className="size-2 rounded-full bg-live" aria-hidden="true" />
              matrix
            </span>
            <span className="badge badge-neutral">offensive · defensive · dual-use</span>
          </div>
          <h1 className="editorial-caps text-4xl text-cream sm:text-5xl">
            standards <span className="text-accent">&amp;</span> roles
          </h1>
          <p className="max-w-[60ch] text-base leading-relaxed text-pretty text-muted-foreground">
            Compare offensive testing, defensive controls, and dual-use auditing side by side,
            filtered by the framework you care about.
          </p>
        </div>
      </header>

      <div className="mx-auto max-w-7xl space-y-14 px-4 py-10 sm:px-6 sm:py-14 lg:px-8">
        <MatrixExplorer items={items} />

        <RoleGuideCards />

        <section
          aria-labelledby="matrix-next-heading"
          className="grid grid-cols-1 gap-4 md:grid-cols-2"
        >
          <h2 id="matrix-next-heading" className="sr-only">
            Where to go next
          </h2>
          <Link
            href="/stages/#stage-playbook-index"
            className="card card-link flex flex-col gap-2 p-5"
          >
            <span className="badge tone-defensive font-mono uppercase">implement · prevent · detect</span>
            <span className="display-heading text-xl text-cream">
              the engineering work behind each stage
            </span>
            <span className="text-sm leading-relaxed text-muted-foreground">
              Per-stage controls to build, the structural fix that removes the weakness class, the
              telemetry that proves it works, and one caveat plus one edge case per domain.
            </span>
            <span className="mt-1 inline-flex items-center gap-1 font-mono text-[11px] font-bold uppercase underline decoration-[1.5px] underline-offset-2 text-accent">
              open the stage index
              <ArrowUpRight className="size-3" aria-hidden="true" />
            </span>
          </Link>
          <Link href="/cases/" className="card card-link flex flex-col gap-2 p-5">
            <span className="badge tone-accent font-mono uppercase">case library</span>
            <span className="display-heading text-xl text-cream">
              what happens when the control is missing
            </span>
            <span className="text-sm leading-relaxed text-muted-foreground">
              Documented incidents with the missing control named, the root cause, and the playbook
              that closes the gap, mapped to the stage that teaches it.
            </span>
            <span className="mt-1 inline-flex items-center gap-1 font-mono text-[11px] font-bold uppercase underline decoration-[1.5px] underline-offset-2 text-accent">
              browse cases
              <ArrowUpRight className="size-3" aria-hidden="true" />
            </span>
          </Link>
        </section>
      </div>
    </div>
  );
}
