// W890 (item 129): split from platform-data.ts. Live domains, apps, migrations, and support components.
import type { Site } from "./fixture";
import type { Machine, Observation } from "./live";
import {
  type AppRecord,
  type AppReleaseRecord,
  type DomainRecord,
  type MigrationRecord,
  type SupportComponent,
} from "./platform-types";
import { fixtureSupportComponents } from "./platform-fixtures";

// W635 (H-17): never fabricate valid TLS certificates when journal summaries do not observe certs.
export function liveDomains(sites: Site[], observation: Observation): DomainRecord[] {
  const byId = new Map(observation.sites.map((s) => [s.site_id, s]));
  return sites.map((site) => {
    const raw = byId.get(site.id);
    const ejected = raw?.ejected ?? false;
    return {
      hostname: site.domain,
      serves: ejected ? "Site · ejected" : site.runtime,
      siteHref: `/sites/${site.id}`,
      siteId: site.id,
      certificate: "not_issued",
      certificateLabel: ejected ? "Operator managed" : "Not observed in journal",
      notAfter: "Not in journal summary",
      renewedBy: ejected ? "operator" : "—",
      issuer: "See host certificate observation",
      chainDigest: "—",
      renewUntil: "—",
      lastResult: site.operationDetail || site.operation,
      dnsZone: "Host-enrolled DNS (unobserved in summary)",
      dnsMode: "Read-only observation",
    };
  });
}

type StackLookup = { value: string | null; explicitNull: boolean };

type OptionalStackKey = "nodejs" | "bun" | "powerdns" | "caddy" | "postgresql";

const OPTIONAL_STACK_KEYS: Record<string, OptionalStackKey> = {
  "comp-node": "nodejs",
  "comp-bun": "bun",
  "comp-pdns": "powerdns",
  "comp-caddy": "caddy",
  "comp-pg": "postgresql",
};

function optionalStackKey(stack: Machine["stack"], key: OptionalStackKey): StackLookup {
  if (!stack || !(key in stack)) return { value: null, explicitNull: false };
  const val = stack[key] ?? null;
  return { value: val, explicitNull: val === null };
}

function fixedStackValue(id: string, machine: Machine): string | null {
  const s = machine.stack;
  switch (id) {
    case "comp-os":
      return machine.os.version;
    case "comp-ols":
      return s ? s.openlitespeed : null;
    case "comp-mariadb":
      return s ? s.mariadb : null;
    case "comp-php":
      return s && s.php.length > 0 ? s.php.join(", ") : null;
    default:
      return null;
  }
}

function observedStackVersion(id: string, machine: Machine): StackLookup {
  const optKey = OPTIONAL_STACK_KEYS[id];
  if (optKey) return optionalStackKey(machine.stack, optKey);
  return { value: fixedStackValue(id, machine), explicitNull: false };
}

function parseDottedVersion(raw: string): number[] | null {
  const first = raw.split(",")[0]?.trim() ?? "";
  if (!/^[0-9]+(?:\.[0-9]+)*$/.test(first)) return null;
  return first.split(".").map(Number);
}

function isBelowMinimum(observed: string, minimum: string): boolean {
  const obs = parseDottedVersion(observed);
  const min = parseDottedVersion(minimum);
  if (!obs || !min) return false;
  const len = Math.max(obs.length, min.length);
  for (let i = 0; i < len; i += 1) {
    const a = obs[i] ?? 0;
    const b = min[i] ?? 0;
    if (a !== b) return a < b;
  }
  return false;
}

type ObservedSite = Observation["sites"][number];

function appKindForSite(
  site: ObservedSite,
  runtimeProfile: AppRecord["runtimeProfile"],
  topology: AppRecord["topology"],
): AppRecord["kind"] {
  if (site.site_id.includes("emdash") || site.hostname.includes("emdash")) return "EmDash CMS";
  if (topology === "static_spa" || runtimeProfile === "static_v1") return "Static SPA";
  if (topology === "fullstack_split" || topology === "fullstack_dual_ssr") return "Full-stack app";
  return runtimeProfile === "bun_1_v1" ? "Bun app" : "Node.js app";
}

function appServingState(state: ObservedSite["state"]): {
  serving: AppRecord["serving"];
  servingKind: AppRecord["servingKind"];
} {
  if (state === "succeeded" || state === "adopted") {
    return { serving: "Serving", servingKind: "ok" };
  }
  if (state === "quarantined") return { serving: "Degraded", servingKind: "err" };
  return { serving: "Stopped", servingKind: "muted" };
}

function appReleasesForSite(release: string | null | undefined): AppReleaseRecord[] {
  if (!release) return [];
  return [
    {
      releaseId: release,
      version: release,
      state: "active",
      when: "Observed",
      note: "Active release recorded in executor journal.",
    },
  ];
}

function appHealthSummary(status: number | undefined): {
  health: string;
  healthKind: AppRecord["healthKind"];
} {
  if (!status) return { health: "Observed in journal", healthKind: "muted" };
  return { health: `HTTP ${status}`, healthKind: status < 400 ? "ok" : "muted" };
}

function appRuntimeMeta(
  kind: AppRecord["kind"],
  profile: AppRecord["runtimeProfile"],
  database: AppRecord["database"],
) {
  const isEmDash = kind === "EmDash CMS";
  const runtimeLabel =
    profile === "static_v1"
      ? "Static SPA (no daemon)"
      : profile === "bun_1_v1"
        ? "Bun 1.4 (bun_1_v1)"
        : "Node.js 22 (node_22_v1)";
  const backupLabel =
    database === "postgresql_18"
      ? "PostgreSQL 18 pg_dump + encrypted site backup"
      : database === "mariadb"
        ? "MariaDB logical dump + encrypted site backup"
        : isEmDash
          ? "SQLite WAL online backup"
          : "Encrypted site backup";
  return {
    runtime: runtimeLabel,
    websocketPrefix: isEmDash ? "/_emdash/api/content/" : null,
    sqliteBackup: backupLabel,
  };
}

function parseLiveTopology(raw: string | null | undefined): AppRecord["topology"] {
  if (raw === "static_spa" || raw === "fullstack_split" || raw === "fullstack_dual_ssr") {
    return raw;
  }
  return "backend_api";
}

function parseLiveDatabase(
  raw: string | null | undefined,
  isEmDash: boolean,
): AppRecord["database"] {
  if (raw === "none" || raw === "sqlite" || raw === "mariadb" || raw === "postgresql_18") {
    return raw;
  }
  return isEmDash ? "sqlite" : "none";
}

function parseLiveRuntime(raw: string | null | undefined): AppRecord["runtimeProfile"] {
  if (raw === "static_v1" || raw === "bun_1_v1") return raw;
  return "node_22_v1";
}

function liveAppUnit(siteId: string, profile: AppRecord["runtimeProfile"]): string {
  return profile === "static_v1" ? "Static (served by Caddy)" : `rustiron-app@${siteId}.service`;
}

function toLiveAppRecord(site: ObservedSite): AppRecord {
  const runtimeProfile = parseLiveRuntime(site.app_runtime);
  const topology = parseLiveTopology(site.app_topology);
  const kind = appKindForSite(site, runtimeProfile, topology);
  const database = parseLiveDatabase(site.app_database, kind === "EmDash CMS");
  const ingress: AppRecord["ingress"] =
    site.app_ingress === "caddy" ? "Caddy (HTTP/3)" : "OpenLiteSpeed";
  const { serving, servingKind } = appServingState(site.state);
  const { health, healthKind } = appHealthSummary(site.http_status);
  const meta = appRuntimeMeta(kind, runtimeProfile, database);
  return {
    id: site.site_id,
    siteId: site.site_id,
    hostname: site.hostname,
    kind,
    runtime: meta.runtime,
    runtimeProfile,
    ingress,
    topology,
    database,
    serving,
    servingKind,
    health,
    healthKind,
    healthPath: runtimeProfile === "static_v1" ? "/" : "/healthz",
    port: site.proxy_ports?.[0] ?? 0,
    websocketPrefix: meta.websocketPrefix,
    account: `rs_${site.site_id}`,
    unit: liveAppUnit(site.site_id, runtimeProfile),
    workerUnit: null,
    limits: "Enrolled systemd cgroup limits",
    envKeys: [],
    sqliteBackup: meta.sqliteBackup,
    currentRelease: site.app_active_release ?? "Not deployed",
    failedReleaseNote: site.failed_step ? `Last failed step: ${site.failed_step}` : null,
    releases: appReleasesForSite(site.app_active_release),
  };
}

export function liveApps(observation: Observation): AppRecord[] {
  return observation.sites.filter((site) => Boolean(site.app_runtime)).map(toLiveAppRecord);
}

const migrationOpKinds = new Set(["site_import", "import_scrub", "site_clone", "clone_scrub"]);

function migrationImportState(state: string): "ok" | "fail" | "unknown" {
  if (state === "succeeded") return "ok";
  if (state === "failed" || state === "needs_attention") return "fail";
  return "unknown";
}

function mapLiveMigrationOp(
  op: Observation["operations"][number],
  siteById: ReadonlyMap<string, ObservedSite>,
): MigrationRecord {
  const targetId = op.site_id ?? op.resource_id;
  const site = op.site_id ? siteById.get(op.site_id) : undefined;
  const importState = migrationImportState(op.state);
  return {
    id: op.operation_id,
    kind: "CyberPanel WordPress",
    source: `${op.kind} (${targetId})`,
    targetHostname: site?.hostname ?? targetId,
    dryRunState: importState === "fail" ? "fail" : "ok",
    dryRunLabel: op.kind,
    importState,
    importLabel: op.state,
    scrubLabel: op.kind === "import_scrub" ? "Scrubbed" : "Check host journal",
    recorded: "Observed",
    refusals: [],
    facts: [{ name: `Journal operation ${op.operation_id}`, source: "observed" }],
    note: `Recorded in host journal for ${targetId}. Inspect full steps on /operations/${op.operation_id}.`,
  };
}

/** Derives real migration/import/clone/EmDash records from a live host observation without mock rows. */
export function liveMigrations(observation: Observation): MigrationRecord[] {
  const siteById = new Map(observation.sites.map((s) => [s.site_id, s]));
  const opRows = observation.operations
    .filter((op) => migrationOpKinds.has(op.kind))
    .map((op) => mapLiveMigrationOp(op, siteById));
  const emdashRows: MigrationRecord[] = liveApps(observation)
    .filter((app) => app.kind === "EmDash CMS")
    .map((app) => ({
      id: `emdash_${app.siteId}`,
      kind: "WordPress → EmDash CMS",
      source: `Observed EmDash site (${app.account})`,
      targetHostname: app.hostname,
      dryRunState: "ok",
      dryRunLabel: app.currentRelease,
      importState: app.servingKind === "ok" ? "ok" : app.servingKind === "err" ? "fail" : "unknown",
      importLabel: app.serving,
      scrubLabel: "Live EmDash workload",
      recorded: "Observed",
      refusals: [],
      facts: [
        { name: `Runtime ${app.runtimeProfile}`, source: "observed" },
        { name: `Active release ${app.currentRelease}`, source: "observed" },
      ],
      note: "Observed EmDash 1.6.0 workload on this host. For a new WXR plan, run rustiron-host wordpress-to-emdash plan offline on the workstation.",
    }));
  return [...emdashRows, ...opRows];
}

function formatObservedComponent(item: SupportComponent, observed: string): SupportComponent {
  if (isBelowMinimum(observed, item.minimumPatch)) {
    return { ...item, observed, state: "warn", stateLabel: "Update recommended" };
  }
  const state = item.state === "warn" ? "warn" : "supported";
  const stateLabel = item.state === "warn" ? item.stateLabel : "Supported";
  return { ...item, observed, state, stateLabel };
}

function resolveSupportComponent(
  item: SupportComponent,
  machine: Machine | null,
  isLive: boolean,
): SupportComponent {
  const result = machine
    ? observedStackVersion(item.id, machine)
    : { value: null, explicitNull: false };
  if (result.value) return formatObservedComponent(item, result.value);
  if (!isLive) return item;
  if (item.optional && result.explicitNull) {
    return { ...item, observed: "Not installed", state: "optional", stateLabel: "Optional" };
  }
  return { ...item, observed: "Not observed", state: "unknown", stateLabel: "Not observed" };
}

export function liveSupportComponents(machine: Machine | null, isLive = false): SupportComponent[] {
  if (!isLive && !machine) return fixtureSupportComponents;
  return fixtureSupportComponents.map((item) => resolveSupportComponent(item, machine, isLive));
}
