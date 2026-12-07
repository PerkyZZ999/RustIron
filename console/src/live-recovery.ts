// W856 (item 83): receipts, capture exposure, the recovery rows, and site snapshots.
import type { Mark, RecoveryRow, RecoveryState, SiteSnapshot } from "./fixture";
import { type Observation, evidenceFields } from "./live-model";
import { duration, mark, utc } from "./live-format";
import { hostnameOf } from "./live-operations";

export type LiveReceipt = {
  id: string;
  siteId: string;
  hostname: string | null;
  snapshotId: string;
  stateLabel: string;
  stateKind: "ok" | "err" | "unknown";
  timing: string;
  fields: { name: string; mark: Mark; scope: string | null }[];
  /** W379: why an independent copy is not confirmed, when it is not. */
  independence: string | null;
};

/** D-026 defers independent and off-site copies; a probe of the enrolled store never claims one. */
const D026_NOTE =
  "Independent copy is not confirmed. D-026 defers independent and off-site copies until after v1.0, so this probe restored from the enrolled store only. A passed probe is not an independent recovery.";

/** A probe is a receipt only when the journal stored its seven fields. */
export function liveReceipt(observation: Observation, id: string): LiveReceipt | null {
  const probe = observation.probes.find((item) => item.operation_id === id);
  if (!probe?.fields || Object.keys(probe.fields).length === 0) return null;
  const state = restoreState(probe.state);
  return {
    id: probe.operation_id,
    siteId: probe.site_id,
    hostname: hostnameOf(observation, probe.site_id),
    snapshotId: probe.snapshot_id,
    stateLabel: state.label,
    stateKind: state.kind === "notrun" ? "unknown" : state.kind,
    timing: probe.finished_at
      ? `${utc(probe.started_at)} – ${utc(probe.finished_at)} UTC`
      : `${utc(probe.started_at)} UTC · still running`,
    fields: evidenceFields.map(([key, name]) => ({
      name,
      mark: mark(probe.fields?.[key]),
      scope: probe.fields?.[key]?.scope ?? null,
    })),
    independence: mark(probe.fields?.independent_copy_confirmed) === "pass" ? null : D026_NOTE,
  };
}

const RPO_TARGET_SECONDS = 86_400;

function ageSpan(seconds: number): string {
  if (seconds < 60) return `${seconds} s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)} m`;
  if (seconds < RPO_TARGET_SECONDS) {
    return `${Math.floor(seconds / 3600)} h ${Math.floor((seconds % 3600) / 60)} m`;
  }
  return `${Math.floor(seconds / RPO_TARGET_SECONDS)} d ${Math.floor((seconds % RPO_TARGET_SECONDS) / 3600)} h`;
}

function newestSucceededCapture(observation: Observation, siteId: string) {
  return observation.captures
    .filter(
      (item) =>
        item.site_id === siteId &&
        item.state === "succeeded" &&
        item.finished_at !== null &&
        item.snapshot_id !== null,
    )
    .reduce<(typeof observation.captures)[number] | null>((best, item) => {
      if (best === null || (item.finished_at ?? -1) >= (best.finished_at ?? -1)) return item;
      return best;
    }, null);
}

export type CaptureExposure = {
  siteId: string;
  seconds: number | null;
  withinTarget: boolean | null;
  text: string;
};

function exposureFromCapture(
  siteId: string,
  journalLastTime: number,
  capture: Observation["captures"][number] | undefined,
): CaptureExposure {
  if (capture?.finished_at == null) {
    return {
      siteId,
      seconds: null,
      withinTarget: null,
      text: "No succeeded capture is recorded. The data-loss window is unmeasured.",
    };
  }
  const age = journalLastTime - capture.finished_at;
  if (!Number.isInteger(age) || age < 0) {
    return {
      siteId,
      seconds: null,
      withinTarget: null,
      text: "Journal last time is before this capture finished. Age is not computed.",
    };
  }
  const withinTarget = age <= RPO_TARGET_SECONDS;
  const relation = withinTarget ? "within" : "past";
  return {
    siteId,
    seconds: age,
    withinTarget,
    text: `Newest succeeded capture is ${ageSpan(age)} before the journal's last time, ${relation} the 24 h D-010 target. This is the local gap, not an independent-copy RPO.`,
  };
}

/** Age of the newest succeeded capture against the journal clock. Not an independent-copy RPO. */
export function liveCaptureExposure(observation: Observation, siteId: string): CaptureExposure {
  return exposureFromCapture(
    siteId,
    observation.journal_last_time,
    newestSucceededCapture(observation, siteId) ?? undefined,
  );
}

const restoreState = (state: Observation["probes"][number]["state"]): RecoveryState =>
  state === "passed"
    ? { label: "Passed", kind: "ok" }
    : state === "running"
      ? { label: "Running", kind: "unknown" }
      : { label: state === "failed" ? "Failed" : "Cleanup incomplete", kind: "err" };

function hasProbeFields(probe: Observation["probes"][number]): boolean {
  return Boolean(probe.fields && Object.keys(probe.fields).length > 0);
}

/** W366: an unclaimed snapshot is named so it is never mistaken for a backup of record. */
function unclaimedNote(unclaimed: number): string {
  if (unclaimed === 0) return "No snapshot";
  return `No snapshot of record · ${unclaimed} unclaimed, not a backup of record`;
}

type CaptureItem = Observation["captures"][number];
type ProbeItem = Observation["probes"][number];

function isSucceededSnapshot(item: CaptureItem): item is CaptureItem & { finished_at: number } {
  return item.state === "succeeded" && item.finished_at !== null && item.snapshot_id !== null;
}

function recordSucceededCapture(newestSucceeded: Map<string, CaptureItem>, item: CaptureItem) {
  if (!isSucceededSnapshot(item)) return;
  const prev = newestSucceeded.get(item.site_id);
  if (!prev || item.finished_at >= (prev.finished_at ?? -1)) {
    newestSucceeded.set(item.site_id, item);
  }
}

function indexRecoveryCaptures(captures: Observation["captures"]) {
  const latestSnapshot = new Map<string, CaptureItem>();
  const newestSucceeded = new Map<string, CaptureItem>();
  const unclaimedCount = new Map<string, number>();
  for (const item of captures) {
    if (item.snapshot_id) latestSnapshot.set(item.site_id, item);
    if (item.state === "failed" && item.unclaimed_snapshot_id) {
      unclaimedCount.set(item.site_id, (unclaimedCount.get(item.site_id) ?? 0) + 1);
    }
    recordSucceededCapture(newestSucceeded, item);
  }
  return { latestSnapshot, newestSucceeded, unclaimedCount };
}

function indexRecoveryProbes(probes: Observation["probes"]) {
  const latestProbe = new Map<string, ProbeItem>();
  const latestFielded = new Map<string, ProbeItem>();
  for (const item of probes) {
    latestProbe.set(item.site_id, item);
    if (hasProbeFields(item)) latestFielded.set(item.site_id, item);
  }
  return { latestProbe, latestFielded };
}

function formatRestoreState(
  probe: ProbeItem | undefined,
  hasSnapshot: boolean,
): RecoveryState | null {
  if (probe) {
    const state = restoreState(probe.state);
    return { ...state, label: `${state.label} · ${utc(probe.started_at)}` };
  }
  return hasSnapshot ? { label: "Never", kind: "notrun" } : null;
}

export function liveRecovery(observation: Observation): RecoveryRow[] {
  const { latestSnapshot, newestSucceeded, unclaimedCount } = indexRecoveryCaptures(
    observation.captures,
  );
  const { latestProbe, latestFielded } = indexRecoveryProbes(observation.probes);
  return observation.sites.map((site) => {
    const snapshot = latestSnapshot.get(site.site_id);
    const hasSnapshot = snapshot !== undefined;
    return {
      siteId: site.site_id,
      snapshot: snapshot
        ? `${snapshot.snapshot_id?.slice(0, 8)} · ${utc(snapshot.started_at)}`
        : null,
      snapshotNote: hasSnapshot ? undefined : unclaimedNote(unclaimedCount.get(site.site_id) ?? 0),
      restore: formatRestoreState(latestProbe.get(site.site_id), hasSnapshot),
      copy: hasSnapshot ? { label: "Not independent (lab store)", kind: "err" } : null,
      exposure: exposureFromCapture(
        site.site_id,
        observation.journal_last_time,
        newestSucceeded.get(site.site_id),
      ).text,
      receipt: latestFielded.get(site.site_id)?.operation_id ?? null,
    };
  });
}

function indexSnapshotProbes(probes: Observation["probes"]) {
  const latest = new Map<string, Observation["probes"][number]>();
  const fielded = new Map<string, Observation["probes"][number]>();
  for (const item of probes) {
    const key = `${item.site_id}\0${item.snapshot_id}`;
    latest.set(key, item);
    if (hasProbeFields(item)) fielded.set(key, item);
  }
  return { latest, fielded };
}

export function liveSiteSnapshots(observation: Observation): Record<string, SiteSnapshot[]> {
  const repository = `${observation.host.backup_destination ?? "lab_pc_store"} · not independent`;
  const capturesBySite = new Map<string, Observation["captures"][number][]>();
  for (const item of observation.captures) {
    if (!item.snapshot_id) continue;
    const list = capturesBySite.get(item.site_id);
    if (list) list.push(item);
    else capturesBySite.set(item.site_id, [item]);
  }
  const { latest: latestProbeMap, fielded: fieldedProbeMap } = indexSnapshotProbes(
    observation.probes,
  );
  const result: Record<string, SiteSnapshot[]> = {};
  for (const site of observation.sites) {
    const captures = (capturesBySite.get(site.site_id) ?? []).slice().reverse();
    result[site.site_id] = captures.map((capture) => {
      const fullId = capture.snapshot_id as string;
      const key = `${site.site_id}\0${fullId}`;
      const latestProbe = latestProbeMap.get(key);
      const probeWithFields = fieldedProbeMap.get(key);
      const marks: Mark[] = probeWithFields
        ? evidenceFields.map(([fieldKey]) => mark(probeWithFields.fields?.[fieldKey]))
        : ["pass", "pass", "not_run", "not_run", "not_run", "not_run", "unknown"];
      const restore: RecoveryState = latestProbe
        ? {
            ...restoreState(latestProbe.state),
            label: `${restoreState(latestProbe.state).label} · ${utc(latestProbe.started_at)}`,
          }
        : { label: "Not run", kind: "notrun" };
      return {
        id: fullId.slice(0, 8),
        artifactId: fullId,
        note: `Files + DB · ${capture.operation_id} (${duration(capture.started_at, capture.finished_at)})`,
        captured: utc(capture.started_at),
        repository,
        size: "—",
        marks,
        restore,
      };
    });
  }
  return result;
}

export type LiveSnapshot = {
  id: string;
  shortId: string;
  siteId: string;
  hostname: string | null;
  operationId: string;
  stateLabel: string;
  timing: string;
  repository: string;
  receiptId: string | null;
  marks: Mark[] | null;
  restoreLabel: string;
};

/** A snapshot page shows one capture. A short id matches only when it is unique. */
export function liveSnapshot(observation: Observation, id: string): LiveSnapshot | null {
  const matches = observation.captures.filter(
    (item) => item.snapshot_id === id || item.snapshot_id?.startsWith(id) === true,
  );
  const capture =
    matches.find((item) => item.snapshot_id === id) ?? (matches.length === 1 ? matches[0] : null);
  if (!capture?.snapshot_id) return null;
  const fullId = capture.snapshot_id;
  const probes = observation.probes.filter((item) => item.snapshot_id === fullId);
  const fielded = probes
    .filter((item) => item.fields && Object.keys(item.fields).length > 0)
    .at(-1);
  const latest = probes.at(-1);
  return {
    id: fullId,
    shortId: fullId.slice(0, 8),
    siteId: capture.site_id,
    hostname: hostnameOf(observation, capture.site_id),
    operationId: capture.operation_id,
    stateLabel: capture.state,
    timing: capture.finished_at
      ? `${utc(capture.started_at)} – ${utc(capture.finished_at)} UTC`
      : `${utc(capture.started_at)} UTC · still running`,
    repository: `${observation.host.backup_destination ?? "lab_pc_store"} · not independent`,
    receiptId: fielded?.operation_id ?? null,
    marks: fielded ? evidenceFields.map(([key]) => mark(fielded.fields?.[key])) : null,
    restoreLabel: latest ? restoreState(latest.state).label : "Not run",
  };
}
