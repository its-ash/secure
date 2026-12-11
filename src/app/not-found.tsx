import Link from "next/link";
import { ArrowLeft, ArrowUpRight } from "lucide-react";
import { TOTAL_TECHNIQUES } from "@/data/curriculum";

export default function NotFound() {
  return (
    <div className="mx-auto flex max-w-lg flex-col items-center px-4 py-20 text-center">
      <div className="card w-full space-y-5 bg-surface p-8 font-mono sm:p-10">
        <span className="tag-flat tabular-nums">
          <span className="text-offensive">err</span> 404
        </span>
        <h1 className="display-heading text-3xl text-cream">
          <span className="text-accent">sec@lab</span>:
          <span className="text-cyan">~</span>$ cd <span className="text-offensive">{decodeURIComponent(
            typeof window !== "undefined" ? window.location.pathname : "",
          )}</span>
          <span className="cursor-blink" aria-hidden="true" />
        </h1>
        <p className="text-sm leading-relaxed text-pretty text-muted-foreground">
          command not found: this path does not exist in the {TOTAL_TECHNIQUES}-playbook security
          notebook.
        </p>
        <div className="flex flex-wrap justify-center gap-3 pt-2">
          <Link href="/" className="btn btn-primary">
            <ArrowLeft className="size-4" aria-hidden="true" />
            <span>cd back to index</span>
          </Link>
          <Link href="/stages/" className="btn btn-secondary">
            <span>ls stage list</span>
            <ArrowUpRight className="size-4" aria-hidden="true" />
          </Link>
        </div>
      </div>
    </div>
  );
}
