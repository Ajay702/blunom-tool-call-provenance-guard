import type { ReactNode } from "react";

export function Section({ id, step, title, lead, children }: { id: string; step: string; title: string; lead?: ReactNode; children: ReactNode }) {
  return (
    <section id={id} className="border-t border-line py-14">
      <div className="mb-7 max-w-[760px]">
        <p className="mb-1 font-mono text-xs text-faint">{step}</p>
        <h2 className="text-[22px] font-semibold leading-snug tracking-[-0.01em]">{title}</h2>
        {lead && <p className="mt-2 text-[15px] text-muted">{lead}</p>}
      </div>
      {children}
    </section>
  );
}
