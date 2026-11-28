/**
 * v0.3 item 60 (owner decisions, 2026-11-28; prototype W801): a risk word set
 * by the kind of change, three plain facts, and a "check it on your computer"
 * warning that is never folded away.
 */
import { ShieldAlert } from "lucide-react";

import type { Tone } from "@/components/console/simple";
import { cn } from "@/lib/utils";

export type Risk = "low" | "medium" | "high";

const riskText: Record<Risk, string> = { low: "Low", medium: "Medium", high: "High" };
const riskTone: Record<Risk, Tone> = { low: "ok", medium: "warn", high: "err" };

export const riskAnswerTone = (risk: Risk): Tone => riskTone[risk];

export function RiskWord({ risk }: { risk: Risk }) {
  return (
    <span
      className={cn(
        "inline-flex w-fit shrink-0 items-center whitespace-nowrap rounded-full border px-2 py-0.5 text-xs font-medium",
        risk === "low" && "border-success/35 bg-success-surface text-success",
        risk === "medium" && "border-warning/35 bg-warning-surface text-warning",
        risk === "high" && "border-destructive/35 bg-error-surface text-destructive",
      )}
    >
      {riskText[risk]} risk
    </span>
  );
}

/** Risk and why, who is affected, and what happens if it fails. */
export function PlanFacts({
  risk,
  riskWhy,
  everyone,
  target,
  ifFails,
}: {
  risk: Risk;
  riskWhy: string;
  everyone: boolean;
  target: string;
  ifFails: string;
}) {
  return (
    <dl className="grid grid-cols-1 gap-4 rounded-panel border border-border bg-surface p-5 sm:grid-cols-3">
      <div>
        <dt className="text-xs font-medium text-muted-foreground">Risk</dt>
        <dd className="mt-1 flex flex-col gap-1 text-sm">
          <RiskWord risk={risk} />
          <span className="text-muted-foreground">{riskWhy}</span>
        </dd>
      </div>
      <div>
        <dt className="text-xs font-medium text-muted-foreground">Who is affected</dt>
        <dd
          className={cn(
            "mt-1 text-sm",
            everyone ? "font-medium text-destructive" : "text-foreground",
          )}
        >
          {everyone ? "All websites on this server" : `Only ${target}`}
        </dd>
      </div>
      <div>
        <dt className="text-xs font-medium text-muted-foreground">If it fails</dt>
        <dd className="mt-1 text-sm text-foreground">{ifFails}</dd>
      </div>
    </dl>
  );
}

/** Owner decision 3: shown above the signing commands, never folded. */
export function CheckBeforeSigning() {
  return (
    <p className="flex items-start gap-2 rounded-control border border-warning/35 bg-warning-surface px-3 py-2 text-sm text-foreground">
      <ShieldAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-warning" />
      <span>
        Check the exact plan on your computer before you sign. Don't sign based on this page or an
        AI agent's summary.
      </span>
    </p>
  );
}
