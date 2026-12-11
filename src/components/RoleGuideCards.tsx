import { ROLE_GUIDE } from "@/data/learning";
import { ProseText } from "@/components/ProseText";

/**
 * Explains the Offensive / Defensive / Both labels used across the catalog so a
 * reader can pick the entry that matches what they are trying to do today.
 */
export function RoleGuideCards() {
  return (
    <section aria-labelledby="role-guide-heading" className="space-y-5">
      <div className="max-w-[68ch] space-y-2">
        <h2 id="role-guide-heading" className="display-heading text-3xl text-foreground sm:text-4xl">
          Reading the role labels
        </h2>
        <p className="text-sm leading-relaxed font-medium text-pretty text-muted-foreground sm:text-base">
          Every technique is labelled by the job it does, not by how dangerous it sounds. Use the
          label to decide whether you are proving exposure, removing a class of weakness, or
          building the detection that catches both.
        </p>
      </div>

      <dl className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {ROLE_GUIDE.map((role) => (
          <div key={role.role} className="card flex flex-col gap-3 bg-surface p-5">
            <dt className="flex items-center gap-2">
              <span className={`badge ${role.tone} font-mono`}>{role.role}</span>
            </dt>
            <dd className="space-y-3">
              <p className="text-sm leading-relaxed text-foreground">
                <ProseText text={role.meaning} />
              </p>
              <div className="rounded-control border border-border-strong bg-canvas px-3.5 py-2.5">
                <p className="font-mono text-[11px] font-bold tracking-wider text-muted-foreground uppercase">
                  Use it for
                </p>
                <p className="mt-1 text-sm leading-relaxed text-foreground">
                  <ProseText text={role.useItFor} />
                </p>
              </div>
              <div className="rounded-control border border-border-subtle bg-code px-3.5 py-2.5">
                <p className="font-mono text-[11px] font-bold tracking-wider text-accent uppercase">
                  Example (small &amp; tricky)
                </p>
                <p className="mt-1 text-xs leading-relaxed text-cream">
                  <ProseText text={role.example} />
                </p>
              </div>
            </dd>
          </div>
        ))}
      </dl>
    </section>
  );
}
