// W856 (item 83): the Operations rows and one operation's recorded evidence: captures, probes, readoptions, and provisions.
import { type LucideIcon } from "lucide-react";
import type { Mark, OperationRow } from "./fixture";
import { signedRequester } from "./signed";
import { type Field, type Observation, type Readoption, evidenceFields } from "./live-model";
import {
  captureFailure,
  duration,
  mark,
  operationActions,
  operationResources,
  outcome,
  readoptionRow,
  utc,
} from "./live-format";
import { failedStepLabel, stoppedAt } from "./live-sites";

/** Timed rows (captures, probes) newest first, then untimed rows newest recorded first. */
export function liveOperations(observation: Observation): OperationRow[] {
  // W429: from each operation's recorded signed plan; never a fixed label.
  const requesterOf = (id: string) => {
    const named = signedRequester(observation, id);
    return named ? `${named} (signed plan)` : "Not in this observation";
  };
  const timed = [
    ...observation.captures.map((item) => ({
      at: item.started_at,
      row: {
        id: item.operation_id,
        action: "Backup capture",
        ...outcome(item.state, captureFailure(item)),
        resources: item.site_id,
        requester: requesterOf(item.operation_id),
        started: utc(item.started_at),
        duration: duration(item.started_at, item.finished_at),
        linked: true,
      },
    })),
    ...observation.probes.map((item) => ({
      at: item.started_at,
      row: {
        id: item.operation_id,
        action: "Restore probe",
        ...outcome(item.state, "Failed · probe did not pass"),
        resources: `${item.site_id} · sandbox`,
        requester: requesterOf(item.operation_id),
        started: utc(item.started_at),
        duration: duration(item.started_at, item.finished_at),
        linked: true,
      },
    })),
  ].sort((a, b) => b.at - a.at);
  const readoptions = observation.readoptions ?? [];
  const readoptionIds = new Set(readoptions.map((item) => item.operation_id));
  const untimed: OperationRow[] = [
    // An adopted site's provision row shares its re-adoption's id; the re-adoption row tells it.
    ...observation.sites
      .filter((site) => !readoptionIds.has(site.operation_id))
      .map((site) => ({
        id: site.operation_id,
        action: site.state === "adopted" ? "Site re-adoption" : "Site provision",
        ...outcome(site.state),
        resources: site.site_id,
        requester: requesterOf(site.operation_id),
        started: "—",
        duration: "—",
        linked: true,
      })),
    ...observation.operations.map((item) => ({
      id: item.operation_id,
      action: operationActions[item.kind] ?? "Config activation",
      ...outcome(item.state),
      resources: operationResources(item),
      requester: requesterOf(item.operation_id),
      started: "—",
      duration: "—",
      linked: true,
    })),
    ...readoptions.map((item) => readoptionRow(item, requesterOf(item.operation_id))),
  ].reverse();
  return [...timed.map((item) => item.row), ...untimed];
}

export type LiveOperation = {
  id: string;
  title: string;
  outcome: string;
  kind: OperationRow["kind"];
  icon: LucideIcon;
  timing: string;
  siteId: string | null;
  hostname: string | null;
  marks: Mark[] | null;
  facts: { label: string; value: string }[];
  observed: string[];
  unknown: string[];
  /** W379: a stake that must stay visible above the record (an unclaimed snapshot, an uncertain capture). */
  notice: string | null;
};

const omittedFromObservation = [
  "The detached signature and any approval review are not in this observation",
  "Step-by-step executor timeline is not in this observation",
];

export function hostnameOf(observation: Observation, siteId: string | null): string | null {
  if (!siteId) return null;
  return observation.sites.find((site) => site.site_id === siteId)?.hostname ?? null;
}

function snapshotShort(id: string | null | undefined): string | null {
  return id ? id.slice(0, 8) : null;
}

function timedCaption(startedAt: number, finishedAt: number | null): string {
  const start = `${utc(startedAt)} UTC`;
  return finishedAt === null
    ? `Started ${start} · not finished`
    : `Started ${start} · ${duration(startedAt, finishedAt)}`;
}

type JournalExtras = {
  siteId: string | null;
  timing: string;
  marks: Mark[] | null;
  extraFacts: LiveOperation["facts"];
  observed: string[];
  unknown: string[];
  notice?: string;
};

function noTimes(): Pick<JournalExtras, "timing" | "unknown"> {
  return {
    timing: "Times not in this observation",
    unknown: ["Started and finished times are not in this observation"],
  };
}

function recordedEvidence(
  fields: Record<string, Field> | null | undefined,
  noun: "capture" | "restore",
) {
  const marks =
    fields && Object.keys(fields).length > 0
      ? evidenceFields.map(([key]) => mark(fields[key]))
      : null;
  return {
    marks,
    line: marks
      ? `Seven-field ${noun} evidence is recorded`
      : `Seven-field ${noun} evidence is not in this observation`,
  };
}

function sharedObservedAt(fields: Record<string, Field> | null | undefined): number | null {
  const times = Object.values(fields ?? {}).map((field) => field.observed_at);
  const first = times[0];
  if (typeof first !== "number" || !Number.isInteger(first) || first < 0) return null;
  return times.every((time) => time === first) ? first : null;
}

function refsAreEmpty(fields: Record<string, Field> | null | undefined): boolean {
  const entries = Object.values(fields ?? {});
  return (
    entries.length > 0 &&
    entries.every((field) => Array.isArray(field.evidence_refs) && field.evidence_refs.length === 0)
  );
}

function evidenceRecord(fields: Record<string, Field> | null | undefined): {
  facts: LiveOperation["facts"];
  unknown: string[];
} {
  const observedAt = sharedObservedAt(fields);
  return {
    facts:
      observedAt === null ? [] : [{ label: "Evidence recorded", value: `${utc(observedAt)} UTC` }],
    unknown: refsAreEmpty(fields) ? ["No evidence refs are recorded for these fields"] : [],
  };
}

function captureRetentionFact(
  days: number | null | undefined,
): { label: string; value: string } | null {
  if (days === undefined) return null;
  if (typeof days !== "number" || !Number.isInteger(days) || days < 1 || days > 3650) {
    return { label: "Retention", value: "Not recorded on this capture" };
  }
  return { label: "Retention", value: `${days} days recorded on this capture` };
}

function captureExtentFact(
  files: number | null | undefined,
  bytes: number | null | undefined,
): { label: string; value: string } | null {
  if (files === undefined && bytes === undefined) return null;
  if (
    typeof files !== "number" ||
    typeof bytes !== "number" ||
    !Number.isInteger(files) ||
    !Number.isInteger(bytes) ||
    files < 0 ||
    bytes < 0
  ) {
    return { label: "Snapshot size", value: "Not recorded on this capture" };
  }
  return { label: "Snapshot size", value: `${files} files, ${bytes} bytes` };
}

function captureManifestFact(manifest: unknown): { label: string; value: string } {
  const label = "Artifact manifest";
  const missing = {
    label,
    value: "Not recorded (captured before schema 10 or the listing was refused)",
  };
  if (typeof manifest !== "object" || manifest === null) return missing;
  const m = manifest as Record<string, unknown>;
  const count = (value: unknown): value is number =>
    typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
  if (
    typeof m.sha256 !== "string" ||
    !/^[0-9a-f]{64}$/.test(m.sha256) ||
    !count(m.entries) ||
    !count(m.regular_bytes) ||
    typeof m.truncated !== "boolean"
  ) {
    return missing;
  }
  const head = m.truncated ? "Recorded (truncated at a bound)" : "Recorded";
  return {
    label,
    value: `${head}: sha256 ${m.sha256.slice(0, 12)}, ${m.entries} entries, ${m.regular_bytes} bytes`,
  };
}

const consistencyReasons: Record<string, string> = {
  database_changed: "the database changed during the capture window",
  marker_unavailable: "a marker could not be read",
  freeze_not_held: "the freeze was not proved to hold",
  not_checked: "no marker check is recorded",
};

/** W379: the D-021 marker label, stated as recorded; never an application freeze. */
export function consistencyText(
  value: Observation["captures"][number]["consistency"],
): string | null {
  if (value === undefined) return null;
  if (value === null) return "Not recorded for this capture";
  if (value.label === "matched") {
    return "Matched: the database marker read before the dump equals the one after the snapshot check";
  }
  if (value.label === "unmatched") {
    const why = value.reason ? (consistencyReasons[value.reason] ?? value.reason) : null;
    return why ? `Unmatched: ${why}` : "Unmatched";
  }
  return "Recorded label is not recognised; not shown";
}

/** W391: a stored refusal code, shown only when it has the bounded shape. */
function refusalCode(value: string | null | undefined): string | null {
  return typeof value === "string" && /^[A-Z0-9_]{1,64}$/.test(value) ? value : null;
}

const dayText = (days: number) => `${days} ${days === 1 ? "day" : "days"}`;

/**
 * W391: the per-version retention evidence of a succeeded capture, as the
 * lock reader read it back. `null` when the observation predates the field.
 */
export function captureRetentionEvidence(
  item: Observation["captures"][number],
): { facts: LiveOperation["facts"]; observed: string[]; unknown: string[] } | null {
  if (item.state !== "succeeded" || item.retention === undefined) return null;
  const r = item.retention;
  const whole = (value: unknown, min: number): value is number =>
    typeof value === "number" && Number.isSafeInteger(value) && value >= min;
  if (
    r === null ||
    r.status !== "recorded" ||
    !whole(r.before_days, 1) ||
    !whole(r.after_days, 1) ||
    !whole(r.objects, 1) ||
    !whole(r.earliest_retain_until, 0) ||
    !whole(r.latest_retain_until, r.earliest_retain_until)
  ) {
    return {
      facts: [{ label: "Retention evidence", value: "Not recorded on this capture" }],
      observed: [],
      unknown: [
        "Per-object retention was checked, but the journal holds no per-version record for this capture (recorded before schema 18)",
      ],
    };
  }
  const versions = r.objects === 1 ? "1 object version" : `${r.objects} object versions`;
  const range =
    r.earliest_retain_until === r.latest_retain_until
      ? `${utc(r.earliest_retain_until)} UTC`
      : `${utc(r.earliest_retain_until)} to ${utc(r.latest_retain_until)} UTC`;
  return {
    facts: [
      { label: "Retention evidence", value: `${versions} read back, COMPLIANCE` },
      { label: "Retained until", value: range },
      {
        label: "Bucket lock",
        value: `COMPLIANCE ${dayText(r.before_days)} before, ${dayText(r.after_days)} after`,
      },
    ],
    observed: [
      `The lock postcheck read back ${versions} with COMPLIANCE retention; the receipt lists each version`,
    ],
    unknown: [
      "Retention after the postcheck is not observed; packs reused from earlier captures keep only their own capture's retention",
    ],
  };
}

type OutcomeLines = {
  facts: LiveOperation["facts"];
  observed: string[];
  unknown: string[];
  notice?: string;
};

/** W391: a failed capture states its stored refusal code, or that none is stored. */
function refusedCaptureLines(item: Observation["captures"][number]): OutcomeLines {
  const code = refusalCode(item.refusal);
  if (code) {
    return {
      facts: [{ label: "Refusal code", value: code }],
      observed: [`Refused with ${code} before the snapshot step; no snapshot was written`],
      unknown: ["No snapshot id is recorded"],
    };
  }
  return {
    facts: [{ label: "Refusal code", value: "Not recorded in the journal" }],
    observed: [],
    unknown: [
      "No snapshot id is recorded",
      "This capture's refusal code is not in the journal (recorded before schema 18); the CLI reply and the system journal carry it",
    ],
  };
}

/** A succeeded capture: its D-021 label and, from W391, its retention evidence. */
function succeededCaptureLines(item: Observation["captures"][number]): OutcomeLines {
  const consistency = consistencyText(item.consistency);
  const retention = captureRetentionEvidence(item);
  return {
    facts: [
      ...(consistency ? [{ label: "Consistency label", value: consistency }] : []),
      ...(retention?.facts ?? []),
    ],
    observed: retention?.observed ?? [],
    unknown: [
      ...(item.snapshot_id ? [] : ["No snapshot id is recorded"]),
      ...(retention?.unknown ?? []),
    ],
  };
}

/** W379: what the journal says about a capture's outcome, beyond its state word. */
function captureOutcomeLines(item: Observation["captures"][number]): {
  facts: LiveOperation["facts"];
  observed: string[];
  unknown: string[];
  notice?: string;
} {
  const unclaimed = item.unclaimed_snapshot_id ?? null;
  if (item.state === "running") {
    return {
      facts: [],
      observed: [],
      unknown: [
        "No snapshot id is recorded yet",
        "Outcome not recorded yet: a tagged snapshot may or may not exist until the capture finishes or an operator settles it",
      ],
      notice:
        "Outcome uncertain. This capture is still running in the journal; no snapshot is claimed until it finishes or an operator settles it.",
    };
  }
  if (item.state === "failed" && unclaimed) {
    return {
      notice: `Snapshot ${unclaimed.slice(0, 8)} is not a backup of record. An operator settled this capture after an uncertain outcome; the snapshot is kept only as evidence and is not checked, retained or listed as a recovery point.`,
      facts: [
        {
          label: "Unclaimed snapshot",
          value: `${unclaimed.slice(0, 8)} · not a backup of record`,
        },
      ],
      observed: [
        `An operator settled this capture after an uncertain outcome. Snapshot ${unclaimed.slice(0, 8)} carries its tag and is kept only as evidence`,
      ],
      unknown: [
        "No snapshot id is recorded",
        "The unclaimed snapshot's completeness, restic check, retention and manifest are not recorded",
      ],
    };
  }
  if (item.state === "failed") return refusedCaptureLines(item);
  return succeededCaptureLines(item);
}

function captureExtras(item: Observation["captures"][number]): JournalExtras {
  const snapshot = snapshotShort(item.snapshot_id);
  const evidence = recordedEvidence(item.fields, "capture");
  const record = evidenceRecord(item.fields);
  const outcomeLines = captureOutcomeLines(item);
  return {
    notice: outcomeLines.notice,
    siteId: item.site_id,
    timing: timedCaption(item.started_at, item.finished_at),
    marks: evidence.marks,
    extraFacts: [
      { label: "Journal state", value: item.state },
      { label: "Snapshot", value: snapshot ?? "None recorded" },
      ...outcomeLines.facts,
      ...[captureRetentionFact(item.retention_days)].filter((fact) => fact !== null),
      ...[captureExtentFact(item.snapshot_files, item.snapshot_bytes)].filter(
        (fact) => fact !== null,
      ),
      captureManifestFact(item.manifest),
      ...record.facts,
    ],
    observed: [
      ...(snapshot
        ? [`Backup capture ${item.state}`, `Snapshot ${snapshot} is recorded`]
        : [`Backup capture ${item.state}`]),
      ...outcomeLines.observed,
      ...(evidence.marks ? [evidence.line] : []),
    ],
    unknown: [
      ...outcomeLines.unknown,
      ...(evidence.marks ? [] : [evidence.line]),
      ...record.unknown,
    ],
  };
}

function probeExtras(item: Observation["probes"][number]): JournalExtras {
  const snapshot = snapshotShort(item.snapshot_id);
  const evidence = recordedEvidence(item.fields, "restore");
  const record = evidenceRecord(item.fields);
  const refusal = item.refusal ?? null;
  return {
    siteId: item.site_id,
    timing: timedCaption(item.started_at, item.finished_at),
    marks: evidence.marks,
    extraFacts: [
      { label: "Journal state", value: item.state },
      ...(snapshot ? [{ label: "Snapshot", value: snapshot }] : []),
      ...(refusal ? [{ label: "Refusal code", value: refusal }] : []),
      ...record.facts,
    ],
    observed: [
      `Restore probe ${item.state}`,
      ...(refusal ? [`Refused with ${refusal} before any sandbox; no check is claimed`] : []),
      ...(evidence.marks ? [evidence.line] : []),
    ],
    unknown: [...(evidence.marks ? [] : [evidence.line]), ...record.unknown],
  };
}

function readoptionExtras(item: Readoption): JournalExtras {
  return {
    siteId: item.site_id,
    ...noTimes(),
    marks: null,
    extraFacts: [
      { label: "Journal state", value: item.state },
      { label: "Form", value: item.form },
      { label: "Previous epoch", value: item.previous_epoch },
      { label: "Evidence", value: `sha256 ${item.evidence_sha256.slice(0, 12)}` },
      ...(item.refusal ? [{ label: "Refusal code", value: item.refusal }] : []),
      ...(item.rule ? [{ label: "First failed rule", value: item.rule }] : []),
    ],
    observed: [
      item.state === "adopted"
        ? "Re-adoption adopted: the executor verified the named facts; Rustiron did not create this resource"
        : `Re-adoption ${item.state}`,
    ],
  };
}

function provisionExtras(item: Observation["sites"][number]): JournalExtras {
  const stopped = failedStepLabel(item);
  return {
    siteId: item.site_id,
    ...noTimes(),
    marks: null,
    extraFacts: [
      { label: "Journal state", value: item.state },
      { label: "Steps", value: `${item.steps_done} of ${item.steps_recorded}` },
      ...(stopped ? [{ label: "Stopped at", value: stopped }] : []),
      { label: "Ejected", value: item.ejected ? "Yes" : "No" },
    ],
    observed: [
      stoppedAt(item) ??
        `Site provision ${item.state} · ${item.steps_done} of ${item.steps_recorded} steps`,
    ],
  };
}

function recordedExtras(item: Observation["operations"][number], action: string): JournalExtras {
  return {
    siteId: item.site_id,
    ...noTimes(),
    marks: null,
    extraFacts: [
      { label: "Journal state", value: item.state },
      { label: "Kind", value: item.kind },
      { label: "Resource", value: item.resource_id },
      { label: "Effect attempted", value: item.effect_attempted ? "Yes" : "No" },
    ],
    observed: [`${action} ${item.state}`],
  };
}

function requesterLabel(observation: Observation, id: string): string {
  const named = signedRequester(observation, id);
  return named ? `${named} (signed plan)` : "Not in this observation";
}

function findOperationMatch(
  observation: Observation,
  id: string,
): { row: OperationRow; extras: JournalExtras } | null {
  const capture = observation.captures.find((item) => item.operation_id === id);
  if (capture) {
    return {
      row: {
        id: capture.operation_id,
        action: "Backup capture",
        ...outcome(capture.state, captureFailure(capture)),
        resources: capture.site_id,
        requester: requesterLabel(observation, id),
        started: utc(capture.started_at),
        duration: duration(capture.started_at, capture.finished_at),
        linked: true,
      },
      extras: captureExtras(capture),
    };
  }
  const probe = observation.probes.find((item) => item.operation_id === id);
  if (probe) {
    return {
      row: {
        id: probe.operation_id,
        action: "Restore probe",
        ...outcome(probe.state, "Failed · probe did not pass"),
        resources: `${probe.site_id} · sandbox`,
        requester: requesterLabel(observation, id),
        started: utc(probe.started_at),
        duration: duration(probe.started_at, probe.finished_at),
        linked: true,
      },
      extras: probeExtras(probe),
    };
  }
  const readoption = observation.readoptions?.find((item) => item.operation_id === id);
  if (readoption) {
    return {
      row: readoptionRow(readoption, requesterLabel(observation, id)),
      extras: readoptionExtras(readoption),
    };
  }
  const provision = observation.sites.find((item) => item.operation_id === id);
  if (provision) {
    return {
      row: {
        id: provision.operation_id,
        action: provision.state === "adopted" ? "Site re-adoption" : "Site provision",
        ...outcome(provision.state),
        resources: provision.site_id,
        requester: requesterLabel(observation, id),
        started: "—",
        duration: "—",
        linked: true,
      },
      extras: provisionExtras(provision),
    };
  }
  const recorded = observation.operations.find((item) => item.operation_id === id);
  if (recorded) {
    const action = operationActions[recorded.kind] ?? "Config activation";
    return {
      row: {
        id: recorded.operation_id,
        action,
        ...outcome(recorded.state),
        resources: operationResources(recorded),
        requester: requesterLabel(observation, id),
        started: "—",
        duration: "—",
        linked: true,
      },
      extras: recordedExtras(recorded, action),
    };
  }
  return null;
}

/** Journal facts for one operation id. Null when that id is not in the observation. */
export function liveOperation(observation: Observation, id: string): LiveOperation | null {
  const match = findOperationMatch(observation, id);
  if (!match) return null;
  const { row, extras } = match;
  const hostname = hostnameOf(observation, extras.siteId);
  return {
    id: row.id,
    title: `${row.action} · ${hostname ?? extras.siteId ?? row.resources}`,
    outcome: row.outcome,
    kind: row.kind,
    icon: row.icon,
    timing: extras.timing,
    siteId: extras.siteId,
    hostname,
    marks: extras.marks,
    facts: [
      { label: "Action", value: row.action },
      { label: "Requester", value: row.requester },
      { label: "Resources", value: row.resources },
      ...extras.extraFacts,
    ],
    observed: extras.observed,
    unknown: [...omittedFromObservation, ...extras.unknown],
    notice: extras.notice ?? null,
  };
}
