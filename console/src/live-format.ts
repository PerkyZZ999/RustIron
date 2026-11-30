// W856 (item 83): times and marks, and the outcome words and rows that the sites and operations views share.
import {
  CircleAlert,
  CircleCheck,
  CircleMinus,
  CircleX,
  LoaderCircle,
  RotateCcw,
  type LucideIcon,
} from "lucide-react";
import type { Mark, OperationRow } from "./fixture";
import { type Field, type Observation, type Readoption, evidenceFields } from "./live-model";
import { type ObservedSite } from "./live-sites";

const month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

export function utc(seconds: number) {
  const date = new Date(seconds * 1000);
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${date.getUTCDate()} ${month[date.getUTCMonth()]}, ${pad(date.getUTCHours())}:${pad(date.getUTCMinutes())}`;
}

export function duration(start: number, end: number | null) {
  if (end === null) return "—";
  const total = Math.max(0, end - start);
  return total < 60 ? `${total} s` : `${Math.floor(total / 60)} m ${total % 60} s`;
}

export function mark(field: Field | undefined): Mark {
  if (field?.status === "pass") return "pass";
  if (field?.status === "fail") return "fail";
  if (field?.status === "unknown") return "unknown";
  return "not_run";
}

/** The newest finished probe's fields; a running or fieldless probe proves nothing. */
export function latestMarks(observation: Observation, siteId: string): Mark[] {
  const probe = observation.probes
    .filter((item) => item.site_id === siteId && item.fields && Object.keys(item.fields).length)
    .at(-1);
  return evidenceFields.map(([key]) => mark(probe?.fields?.[key]));
}

export type Outcome = { outcome: string; kind: OperationRow["kind"]; icon: LucideIcon };

/** Every state the observation types declare; `satisfies` below makes a new one need a row. */
type ObservedState =
  | ObservedSite["state"]
  | Observation["captures"][number]["state"]
  | Observation["probes"][number]["state"]
  | Readoption["state"];

/** Journal operation states. `operations[].state` stays a string: unknown ones render as-is. */
type JournalOperationState =
  | "intent"
  | "needs_attention"
  | "compensating"
  | "failed_compensated"
  | "untouched";

const outcomes: Readonly<Record<string, Outcome>> = {
  succeeded: { outcome: "Succeeded", kind: "ok", icon: CircleCheck },
  passed: { outcome: "Succeeded", kind: "ok", icon: CircleCheck },
  running: { outcome: "Running", kind: "info", icon: LoaderCircle },
  intent: { outcome: "Running", kind: "info", icon: LoaderCircle },
  needs_attention: { outcome: "Needs attention", kind: "err", icon: CircleAlert },
  cleanup_incomplete: { outcome: "Needs attention", kind: "err", icon: CircleAlert },
  compensating: { outcome: "Needs attention", kind: "err", icon: CircleAlert },
  // W751 (QA-20): rolled back, not a success, so not a check mark.
  failed_compensated: { outcome: "Failed, compensated", kind: "warn", icon: RotateCcw },
  failed: { outcome: "Failed · no snapshot", kind: "err", icon: CircleX },
  quarantined: { outcome: "Failed · partial effects", kind: "err", icon: CircleX },
  untouched: { outcome: "Failed · untouched", kind: "muted", icon: CircleMinus },
  adopted: { outcome: "Succeeded", kind: "ok", icon: CircleCheck },
  verifying: { outcome: "Running", kind: "info", icon: LoaderCircle },
  refused: { outcome: "Failed · refused", kind: "err", icon: CircleX },
} satisfies Record<ObservedState | JournalOperationState, Outcome>;

export const operationActions: Record<Observation["operations"][number]["kind"], string> = {
  config_activate: "Config activation",
  site_eject: "Site eject",
  page_cache_opt_in: "Page cache opt-in",
  page_cache_opt_out: "Page cache opt-out",
  site_import: "Site import",
  import_scrub: "Import scrub",
  site_clone: "Staging clone",
  clone_scrub: "Clone scrub",
  dns_zone_import: "DNS zone import",
  dns_change: "DNS change",
  site_credential_rotate: "Credential rotation",
  app_provision: "App provision",
  app_deploy: "App deploy",
  app_lifecycle: "App lifecycle",
};

/** A failed capture with an unclaimed snapshot is not "no snapshot": one exists, unclaimed. */
export function captureFailure(item: Observation["captures"][number]): string {
  return item.unclaimed_snapshot_id ? "Failed · unclaimed snapshot" : "Failed · no snapshot";
}

export function operationResources(item: Observation["operations"][number]): string {
  if (item.kind === "page_cache_opt_in" || item.kind === "page_cache_opt_out") {
    return `${item.site_id ?? "site not recorded"} · global OLS`;
  }
  return item.site_id ? `${item.site_id} · global OLS` : "global OLS";
}

export function readoptionRow(item: Readoption, requester: string): OperationRow {
  const known = outcome(item.state);
  return {
    id: item.operation_id,
    action: item.form === "site" ? "Site re-adoption" : "Generation re-adoption",
    ...known,
    outcome:
      item.state === "refused" && item.refusal ? `Failed · refused ${item.refusal}` : known.outcome,
    resources: item.form === "site" ? (item.site_id ?? "site not recorded") : "global OLS",
    requester,
    started: "—",
    duration: "—",
    linked: true,
  };
}

export function outcome(state: string, failed = "Failed · no snapshot"): Outcome {
  const known = outcomes[state] ?? { outcome: state, kind: "muted", icon: CircleMinus };
  return state === "failed" ? { ...known, outcome: failed } : known;
}
