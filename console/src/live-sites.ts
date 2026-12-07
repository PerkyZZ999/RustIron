// W856 (item 83): the Sites view rows from the observation: status, quotas, page cache, adoption, journal, and HTTP facts.
import type { Mark, Site, SiteJournal } from "./fixture";
import {
  type Observation,
  type Readoption,
  type RecordedQuota,
  evidenceFields,
} from "./live-model";
import { captureFailure, mark, outcome, utc } from "./live-format";

export type ObservedSite = Observation["sites"][number];

type SiteIndexes = {
  latestCapture: Map<string, Observation["captures"][number]>;
  latestProbe: Map<string, Observation["probes"][number]>;
  latestFieldedProbe: Map<string, Observation["probes"][number]>;
  latestPageCacheOp: Map<string, Observation["operations"][number]>;
  adoption: Map<string, Readoption>;
};

function indexProbes(probes: Observation["probes"]) {
  const latestProbe = new Map<string, Observation["probes"][number]>();
  const latestFieldedProbe = new Map<string, Observation["probes"][number]>();
  for (const item of probes) {
    latestProbe.set(item.site_id, item);
    if (item.fields && Object.keys(item.fields).length > 0) {
      latestFieldedProbe.set(item.site_id, item);
    }
  }
  return { latestProbe, latestFieldedProbe };
}

function indexPageCacheOps(operations: Observation["operations"]) {
  const map = new Map<string, Observation["operations"][number]>();
  for (const item of operations) {
    if (item.site_id && (item.kind === "page_cache_opt_in" || item.kind === "page_cache_opt_out")) {
      map.set(item.site_id, item);
    }
  }
  return map;
}

function indexSiteAdoptions(readoptions: Readoption[] | undefined) {
  const map = new Map<string, Readoption>();
  for (const item of readoptions ?? []) {
    if (
      item.form === "site" &&
      item.site_id &&
      item.state === "adopted" &&
      !map.has(item.site_id)
    ) {
      map.set(item.site_id, item);
    }
  }
  return map;
}

function buildSiteIndexes(observation: Observation): SiteIndexes {
  const latestCapture = new Map<string, Observation["captures"][number]>();
  for (const item of observation.captures) latestCapture.set(item.site_id, item);
  return {
    latestCapture,
    ...indexProbes(observation.probes),
    latestPageCacheOp: indexPageCacheOps(observation.operations),
    adoption: indexSiteAdoptions(observation.readoptions),
  };
}

/** The newest capture or probe for a site, else its provision. */
function lastActivity(indexes: SiteIndexes, site: ObservedSite): [string, string, string] {
  const capture = indexes.latestCapture.get(site.site_id);
  const probe = indexes.latestProbe.get(site.site_id);
  const newest = [
    // W382: the outcome words of the operations page, so a settled capture
    // names its unclaimed snapshot here too.
    capture && {
      name: "Backup capture",
      state: outcome(capture.state, captureFailure(capture)).outcome,
      at: capture.started_at,
      id: capture.operation_id,
    },
    probe && {
      name: "Restore probe",
      state: outcome(probe.state, "Failed · probe did not pass").outcome,
      at: probe.started_at,
      id: probe.operation_id,
    },
  ]
    .filter((item) => item !== undefined)
    .sort((a, b) => b.at - a.at)[0];
  if (newest) return [newest.name, `${newest.state} · ${utc(newest.at)} UTC`, newest.id];
  if (site.state === "adopted") {
    return ["Site re-adoption", "adopted · not created by Rustiron", site.operation_id];
  }
  return [
    "Site provision",
    stoppedAt(site) ?? `${site.state} · ${site.steps_done} of ${site.steps_recorded} steps`,
    site.operation_id,
  ];
}

const FAILED_STEPS: Record<string, string> = {
  account: "account",
  directories: "directories",
  labels: "labels",
  database: "database",
  credentials: "credentials",
  recipe: "recipe",
  phpunits: "PHP units",
  verify: "verify",
};

export function failedStepLabel(site: ObservedSite): string | null {
  if (site.state !== "quarantined" || !site.failed_step) return null;
  return FAILED_STEPS[site.failed_step] ?? null;
}

export function stoppedAt(site: ObservedSite): string | null {
  const label = failedStepLabel(site);
  if (!label) return null;
  return `${site.state} · stopped at ${label}`;
}

function quarantinedResources(site: ObservedSite): string {
  const account = site.host_account;
  const directory = site.host_directory;
  if (account === "absent" && directory === "absent") return "No account or directory";
  if (account === "present" && directory === "present") return "Account and directory present";
  if (account === "absent") return "No account";
  if (directory === "absent") return "No directory";
  if (account === "present") return "Account present";
  if (directory === "present") return "Directory present";
  return "Resources not observed";
}

function siteStatus(site: ObservedSite): Pick<Site, "serving" | "servingKind" | "ownership"> {
  if (site.ejected) return { serving: "Ejected", servingKind: "muted", ownership: "Ejected" };
  if (site.state === "quarantined") {
    return { serving: "Quarantined", servingKind: "err", ownership: quarantinedResources(site) };
  }
  if (site.state === "adopted") {
    return { serving: "Not observed", servingKind: "unknown", ownership: "Adopted" };
  }
  return { serving: "Not observed", servingKind: "unknown", ownership: "Created" };
}

const decimal = new Intl.NumberFormat("en", { maximumFractionDigits: 1 });
const integer = new Intl.NumberFormat("en");

function kibText(value: number): string {
  if (value >= 1_048_576) return `${decimal.format(value / 1_048_576)} GiB`;
  if (value >= 1024) return `${decimal.format(value / 1024)} MiB`;
  return `${integer.format(value)} KiB`;
}

const quotaSources: Record<NonNullable<RecordedQuota["source"]>, string> = {
  policy: "enrolled policy",
  plan: "signed site plan",
  readoption: "verified by re-adoption",
};

const MALFORMED_QUOTA = "Recorded limits are malformed; not shown";

const quotaStates: Record<Exclude<RecordedQuota["state"], "enforced">, string> = {
  malformed: MALFORMED_QUOTA,
  not_enforced: "Not enforced (the enrolled policy sets no quota)",
  not_recorded: "Not recorded (provisioned before per-site quotas)",
  not_attempted: "Not recorded (the directories step never began)",
};

function positive(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function enforcedQuotaText(quota: RecordedQuota): string {
  const { block_hard_kib: block, inode_hard: inodes, source } = quota;
  if (!positive(block) || !positive(inodes)) return MALFORMED_QUOTA;
  const from = source ? ` · ${quotaSources[source] ?? source}` : "";
  return `${kibText(block)}, ${integer.format(inodes)} inodes${from}`;
}

/** W379: the quota the journal recorded. Usage is a live read the observation does not make. */
export function quotaLimitText(quota: RecordedQuota | undefined): string {
  if (quota === undefined) return "Not in this observation";
  if (quota.state === "enforced") return enforcedQuotaText(quota);
  return quotaStates[quota.state] ?? MALFORMED_QUOTA;
}

const quotaUsageText =
  "Not in this observation. The site export (export SITE) reads live usage with repquota.";

function pageCacheText(indexes: SiteIndexes, site: ObservedSite): string {
  const latest = indexes.latestPageCacheOp.get(site.site_id);
  const pending =
    latest && latest.state !== "succeeded"
      ? ` · latest change ${latest.operation_id} is ${latest.state}`
      : "";
  if (site.page_cache === undefined) return "Not in this observation";
  if (site.page_cache === "opted_in") return `Opted in${pending}`;
  // W395: the cache-on recipe (D-044).
  if (site.page_cache === "cache_on")
    return `Opted in · page cache on for anonymous visitors${pending}`;
  if (site.page_cache === "opted_out") return `Opted out${pending}`;
  return `Not opted in (no change recorded)${pending}`;
}

function siteAdoption(indexes: SiteIndexes, site: ObservedSite): SiteJournal["adoption"] {
  if (site.state !== "adopted") return null;
  const record = indexes.adoption.get(site.site_id);
  if (!record) return null;
  return {
    operationId: record.operation_id,
    previousEpoch: record.previous_epoch,
    evidence: `sha256 ${record.evidence_sha256.slice(0, 12)}`,
  };
}

function siteJournal(indexes: SiteIndexes, site: ObservedSite): SiteJournal {
  return {
    pageCache: pageCacheText(indexes, site),
    quotaLimit: quotaLimitText(site.quota),
    quotaUsage: quotaUsageText,
    adoption: siteAdoption(indexes, site),
  };
}

function marksFromProbe(probe: Observation["probes"][number] | undefined): Mark[] {
  return evidenceFields.map(([key]) => mark(probe?.fields?.[key]));
}

export function liveSites(observation: Observation): Site[] {
  const indexes = buildSiteIndexes(observation);
  return observation.sites.map((site) => {
    const [operation, operationDetail, operationId] = lastActivity(indexes, site);
    return {
      id: site.site_id,
      domain: site.hostname,
      ...siteStatus(site),
      runtime: "Not observed",
      operation,
      operationDetail,
      operationHref: `/operations/${operationId}`,
      marks: marksFromProbe(indexes.latestFieldedProbe.get(site.site_id)),
      ...httpFact(site),
      journal: siteJournal(indexes, site),
    };
  });
}

function httpFact(site: ObservedSite): Pick<Site, "http" | "httpKind"> {
  if (typeof site.http_status !== "number") return { http: "Not observed", httpKind: "muted" };
  const http = String(site.http_status);
  if (site.http_status === 200) return { http, httpKind: "ok" };
  if (site.state === "succeeded" && !site.ejected) return { http, httpKind: "warn" };
  return { http, httpKind: "muted" };
}
