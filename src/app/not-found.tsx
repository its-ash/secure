import Link from "next/link";
import { ArrowLeft, ArrowUpRight } from "lucide-react";
import { TOTAL_TECHNIQUES } from "@/data/curriculum";

export default function NotFound() {
  return (
    <div className="mx-auto flex max-w-lg flex-col items-center px-4 py-20 text-center">
      <div className="card w-full space-y-5 bg-surface p-8 sm:p-10">
        <span className="tag-flat tabular-nums">error 404</span>
        <h1 className="editorial-caps text-3xl text-foreground">Page not found</h1>
        <p className="text-sm leading-relaxed text-pretty text-muted-foreground">
          This path does not exist in the {TOTAL_TECHNIQUES}-playbook security notebook.
        </p>
        <div className="flex flex-wrap justify-center gap-3 pt-2">
          <Link href="/" className="btn btn-primary">
            <ArrowLeft className="size-4" aria-hidden="true" />
            <span>Back to index</span>
          </Link>
          <Link href="/stages/" className="btn btn-secondary">
            <span>Browse stages</span>
            <ArrowUpRight className="size-4" aria-hidden="true" />
          </Link>
        </div>
      </div>
    </div>
  );
}
