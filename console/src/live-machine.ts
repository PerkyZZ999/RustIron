// W856 (item 83): the Overview metrics, the host fact texts, resource pressure, and the host history.
import type {
  HostService,
  OperationRow,
  RecoveryRow,
  ServiceState,
  Site,
  SiteSnapshot,
} from "./fixture";
import { type HostSample, type Machine, type Observation } from "./live-model";
import { utc } from "./live-format";
import { failedStepLabel, liveSites } from "./live-sites";
import { liveOperations } from "./live-operations";
import { liveCaptureExposure, liveRecovery, liveSiteSnapshots } from "./live-recovery";

export type OverviewMetrics = {
  cpu: { value: string; unit: string; detail: string; width: string };
  memory: { value: string; unit: string; detail: string; width: string };
  disk: { extra: string; value: string; unit: string; detail: string; width: string };
  uptime: { value: string; unit: string; detail: string; kernel: string };
};

function gib(bytes: number) {
  return `${(bytes / 1073741824).toFixed(1)} GiB`;
}

function usedPercent(total: number | null, available: number | null): number | null {
  if (total === null || available === null || total <= 0) return null;
  return Math.max(0, Math.min(100, Math.round(((total - available) / total) * 100)));
}

function uptimeDisplay(seconds: number | null): { value: string; unit: string } {
  if (seconds === null || seconds < 0) return { value: "—", unit: "" };
  if (seconds >= 86400) return { value: String(Math.floor(seconds / 86400)), unit: " days" };
  if (seconds >= 3600) return { value: String(Math.floor(seconds / 3600)), unit: " hours" };
  return { value: String(Math.max(1, Math.floor(seconds / 60))), unit: " min" };
}

/** The executor's SELinux context, or why it was not read. */
export function executorSelinuxText(value: Machine["executor_selinux"]): string {
  if (!value) return "Executor SELinux context was not read";
  if (!value.readable || !value.context) {
    return "Executor SELinux context is not readable by this observer";
  }
  return `Executor SELinux context ${value.context}`;
}

export function olsMapText(
  map: Machine["ols_map"],
  sites: Observation["sites"] | undefined,
): string | null {
  if (!map) return null;
  if (!map.readable || !map.hosts) return "Active OLS map was not readable";
  const mapped = new Set(map.hosts);
  const omitted = (sites ?? [])
    .filter((site) => site.state === "succeeded" && !site.ejected && !mapped.has(site.hostname))
    .map((site) => site.hostname);
  if (omitted.length === 0)
    return "Succeeded sites in the journal are covered by the active OLS map";
  return `Not in the active OLS map: ${omitted.join(", ")}`;
}

export function failedUnitsText(value: Machine["failed_units"]): string {
  if (!value) return "Failed units were not read";
  if (!value.readable || !value.units) return "Failed units were not readable by this observer";
  if (value.units.length === 0) return "No failed units";
  if (value.truncated) return `${value.units.length} or more units failed`;
  if (value.units.length === 1) return `Failed unit ${value.units[0]}`;
  return `${value.units.length} units failed`;
}

/** Installed OpenLiteSpeed, MariaDB, and PHP versions. Missing pieces stay out. */
export function stackText(stack: Machine["stack"]): string {
  if (!stack) return "Stack versions were not read";
  const parts = [
    stack.openlitespeed ? `OpenLiteSpeed ${stack.openlitespeed}` : null,
    stack.mariadb ? `MariaDB ${stack.mariadb}` : null,
    stack.php.length > 0 ? `PHP ${stack.php.join(", ")}` : null,
  ].filter((part) => part !== null);
  return parts.length > 0 ? parts.join(" · ") : "Stack versions were not read";
}

/** MariaDB ping on the compiled default socket. A response is not a query. */
export function databaseText(database: Machine["database"]): string {
  if (!database) return "MariaDB ping was not run";
  if (database.ping === "responding") {
    return "MariaDB responded on the default socket. This is not a query.";
  }
  if (database.ping === "not_responding") {
    return "MariaDB did not respond on the default socket.";
  }
  return "MariaDB ping was not run";
}

/** Firewalld default zone. Missing means the read was not attempted. */
export function firewallText(firewall: Machine["firewall"]): string {
  if (!firewall) return "Firewall policy was not read";
  if (!firewall.readable || !firewall.state || !firewall.default_zone) {
    return "Firewall policy not readable by this observer";
  }
  const services = firewall.services?.length ? firewall.services.join(", ") : "none listed";
  return `Firewall ${firewall.state} · zone ${firewall.default_zone} · services ${services}`;
}

/** Port 443 listeners. A count is not a certificate expiry. */
export function tlsListenerText(tls: Machine["tls"]): string {
  const count = tls?.listeners_443;
  if (typeof count !== "number" || !Number.isInteger(count) || count < 0) {
    return "TLS listeners not observed. Certificate expiry was not read.";
  }
  if (count === 0) return "No TLS listener on port 443. Certificate expiry was not read.";
  const noun = count === 1 ? "listener" : "listeners";
  return `${count} TLS ${noun} on port 443. Certificate expiry was not read.`;
}

/**
 * W702 (W689 candidate 5): the host-fact lines of the Services screen, in
 * display order. A fact the observer did not report has no line.
 */
export function serviceFactLines(
  machine: Machine | null,
  journalSites: Observation["sites"] | undefined,
): string[] {
  if (!machine) return [];
  return [
    machine.ssh ? sshPolicyText(machine.ssh) : null,
    machine.tls ? tlsListenerText(machine.tls) : null,
    machine.firewall ? firewallText(machine.firewall) : null,
    machine.database ? databaseText(machine.database) : null,
    machine.stack ? stackText(machine.stack) : null,
    machine.executor_selinux ? executorSelinuxText(machine.executor_selinux) : null,
    machine.failed_units ? failedUnitsText(machine.failed_units) : null,
    olsMapText(machine.ols_map, journalSites),
  ].filter((line) => line !== null);
}

/** Effective SSH settings, or an explicit unread result. Missing means the read was not attempted. */
export function sshPolicyText(ssh: Machine["ssh"]): string {
  if (!ssh) return "SSH policy was not read";
  if (!ssh.readable) return "SSH policy not readable by this observer";
  const value = (item: string | null) => item ?? "unobserved";
  return `SSH root login ${value(ssh.permit_root_login)} · password ${value(ssh.password_authentication)} · public key ${value(ssh.pubkey_authentication)} · keyboard-interactive ${value(ssh.kbd_interactive_authentication)}`;
}

function offsetText(microseconds: number | null | undefined): string | null {
  if (typeof microseconds !== "number" || !Number.isInteger(microseconds)) return null;
  if (microseconds === 0) return "offset 0 µs";
  const direction = microseconds < 0 ? "slow" : "fast";
  return `${Math.abs(microseconds)} µs ${direction} of NTP`;
}

/** NTP sync from timedatectl, plus a chrony offset when that read succeeded. */
export function clockSyncText(clock: Machine["clock"] | undefined): string {
  const sync =
    clock?.synchronized === true
      ? "NTP synchronized"
      : clock?.synchronized === false
        ? "NTP not synchronized"
        : "Clock sync not observed";
  const offset = offsetText(clock?.offset_us);
  return offset ? `${sync} · ${offset}` : sync;
}

/** Inode use for one filesystem. Missing or inconsistent counts stay unobserved. */
export function inodeUseText(disk: Machine["disk"]): string | null {
  const total = disk.inode_total;
  const available = disk.inode_available;
  if (typeof total !== "number" || typeof available !== "number") return null;
  if (!Number.isInteger(total) || !Number.isInteger(available)) return null;
  if (total <= 0 || available < 0 || available > total) return null;
  const used = total - available;
  const percent = Math.round((used / total) * 100);
  return `${used} of ${total} inodes in use (${percent}%)`;
}

export type ResourcePressure = { resource: "Memory" | "Disk" | "Inodes"; percent: number };

const PRESSURE_PERCENT = 90;

/** Memory, disk, or inode use at or past 90%. Missing counts are not pressure. */
export function resourcePressure(machine: Machine | undefined): ResourcePressure[] {
  if (!machine) return [];
  const { memory, disk } = machine;
  const readings: [ResourcePressure["resource"], number | null][] = [
    ["Memory", usedPercent(memory.total_bytes, memory.available_bytes)],
    ["Disk", usedPercent(disk.total_bytes, disk.available_bytes)],
    [
      "Inodes",
      inodeUseText(disk)
        ? usedPercent(disk.inode_total ?? null, disk.inode_available ?? null)
        : null,
    ],
  ];
  return readings.flatMap(([resource, percent]) =>
    percent !== null && percent >= PRESSURE_PERCENT ? [{ resource, percent }] : [],
  );
}

function metricValue(percent: number | null) {
  return {
    value: percent === null ? "—" : String(percent),
    unit: percent === null ? "" : "%",
    width: `${percent ?? 0}%`,
  };
}

/** The 5-minute load as a share of the vCPUs, 0 to 100, or `null` unknown. */
function loadPercent(load5: number | null, cpuCount: number | null): number | null {
  if (!cpuCount || cpuCount <= 0 || load5 === null) return null;
  return Math.max(0, Math.min(100, Math.round((load5 / cpuCount) * 100)));
}

/** "X GiB of Y GiB in use", or `null` when either count is missing. */
function bytesInUse(total: number | null, available: number | null): string | null {
  return total !== null && available !== null
    ? `${gib(total - available)} of ${gib(total)} in use`
    : null;
}

export function liveOverviewMetrics(machine: Machine): OverviewMetrics {
  const cpuCount = machine.cpu.count;
  const load5 = machine.cpu.load?.[1] ?? null;
  const cpuPct = loadPercent(load5, cpuCount);
  const memPct = usedPercent(machine.memory.total_bytes, machine.memory.available_bytes);
  const diskPct = usedPercent(machine.disk.total_bytes, machine.disk.available_bytes);
  const up = uptimeDisplay(machine.uptime_seconds);
  const memDetail = bytesInUse(machine.memory.total_bytes, machine.memory.available_bytes) ?? "—";
  const byteDetail = bytesInUse(machine.disk.total_bytes, machine.disk.available_bytes);
  const inodes = inodeUseText(machine.disk);
  const diskDetail = [byteDetail, inodes].filter((part) => part !== null).join(" · ") || "—";
  return {
    cpu: {
      ...metricValue(cpuPct),
      detail: `5-min load ${load5 !== null ? load5.toFixed(2) : "—"} · ${cpuCount ?? "?"} vCPU`,
    },
    memory: { ...metricValue(memPct), detail: memDetail },
    disk: { ...metricValue(diskPct), extra: machine.disk.path, detail: diskDetail },
    uptime: {
      ...up,
      detail: `${machine.os.name ?? "Linux"} ${machine.os.version ?? ""}`.trim(),
      kernel: `Kernel ${machine.os.kernel ?? "unknown"}`,
    },
  };
}

export function isMachine(value: unknown): value is Machine {
  const candidate = value as Partial<Machine> | null;
  return (
    typeof candidate === "object" &&
    candidate !== null &&
    candidate.schema === "rustiron-host-status/1" &&
    Array.isArray(candidate.services) &&
    (candidate.samples === undefined || isHostSamples(candidate.samples))
  );
}

function isNullableNumber(value: unknown): value is number | null {
  return value === null || typeof value === "number";
}

function isHostSample(value: unknown): value is HostSample {
  if (value === null || typeof value !== "object") return false;
  const item = value as Partial<HostSample>;
  return (
    isNullableNumber(item.t) &&
    isNullableNumber(item.cpu) &&
    isNullableNumber(item.mem) &&
    isNullableNumber(item.disk)
  );
}

function isHostSamples(value: unknown): value is HostSample[] {
  return Array.isArray(value) && value.every(isHostSample);
}

export type HostHistory = {
  samples: { t: number; cpu: number | null; mem: number | null; disk: number | null }[];
  from: number;
  to: number;
};

export function liveHostHistory(machine: Machine): HostHistory | null {
  const samples = (machine.samples ?? [])
    .filter((item): item is HostSample & { t: number } => item.t !== null)
    .sort((left, right) => left.t - right.t);
  const first = samples[0];
  const last = samples[samples.length - 1];
  if (samples.length < 2 || first === undefined || last === undefined) return null;
  return { samples, from: first.t, to: last.t };
}

const utcWindow = new Intl.DateTimeFormat("en-GB", {
  timeZone: "UTC",
  dateStyle: "medium",
  timeStyle: "short",
});

export function hostHistoryCaption(history: HostHistory): string {
  return `${history.samples.length} samples · ${utcWindow.format(new Date(history.from * 1000))} to ${utcWindow.format(new Date(history.to * 1000))} UTC`;
}

function serviceState(active: string | null, sub: string | null): ServiceState {
  if (active === "active") return "Running";
  if (active === "failed") return "Failed";
  if (active === "activating" || active === "reloading") return "Starting";
  if (active === "inactive" || active === "deactivating")
    return sub === "dead" ? "Stopped" : "Starting";
  return "Not checked";
}

const roles: Record<string, [string, string]> = {
  "lshttpd.service": ["Web server", "Owned includes"],
  "mariadb.service": ["Database", "Observed only"],
  "rustiron-s02-lab-executor.service": ["Privileged executor", "Rustiron"],
  "logrotate.timer": ["Log rotation", "Observed only"],
};

function serviceWhen(service: Machine["services"][number]): string {
  if (service.unit?.endsWith(".timer") === true) {
    return typeof service.last_trigger === "number"
      ? `Last trigger ${utc(service.last_trigger)} UTC`
      : "No trigger recorded";
  }
  return service.since ? `${utc(service.since)} UTC` : "—";
}

export function liveServices(machine: Machine): HostService[] {
  return machine.services.map((service) => {
    const unit = service.unit ?? "unknown unit";
    const site = /^rustiron-site-php@(.+)\.service$/.exec(unit)?.[1];
    const [role, management] = site
      ? [`PHP for ${site}`, "Rustiron-managed"]
      : (roles[unit] ?? ["Host service", "Observed only"]);
    return {
      name: site ? `PHP pool · ${site}` : (service.label ?? unit),
      unit,
      role,
      state: serviceState(service.active, service.sub),
      since: serviceWhen(service),
      management,
      selinux: Object.hasOwn(service, "selinux_context")
        ? (service.selinux_context ?? null)
        : undefined,
    };
  });
}

export type AttentionItem = { href: string; label: string };

export type LiveAttention = { count: number; items: AttentionItem[] };

function attentionSites(observation: Observation): Site[] {
  return liveSites(observation).filter((site) => site.servingKind === "err");
}

function attentionOperations(observation: Observation): OperationRow[] {
  return liveOperations(observation).filter((row) => row.kind === "err" || row.kind === "warn");
}

function pressureAttention(pressure: ResourcePressure[]): AttentionItem | null {
  const first = pressure[0];
  if (pressure.length === 1 && first) {
    return { href: "/host/metrics", label: `${first.resource} is ${first.percent}% used` };
  }
  if (pressure.length > 1) {
    return { href: "/host/metrics", label: `${pressure.length} resources are past 90% used` };
  }
  return null;
}

function oneNotice(show: boolean, item: AttentionItem): AttentionItem | null {
  return show ? item : null;
}

function mapDrift(
  sites: Observation["sites"],
  labelForOne: (hostname: string) => string,
  labelForMany: (count: number) => string,
): AttentionItem | null {
  const first = sites[0];
  if (!first) return null;
  if (sites.length === 1) {
    return { href: `/sites/${first.site_id}`, label: labelForOne(first.hostname) };
  }
  return { href: "/sites", label: labelForMany(sites.length) };
}

function olsDrift(observation: Observation): { items: AttentionItem[]; count: number } {
  const map = observation.machine?.ols_map;
  if (!map?.readable || !map.hosts) return { items: [], count: 0 };
  const mapped = new Set(map.hosts);
  const omitted = observation.sites.filter(
    (site) => site.state === "succeeded" && !site.ejected && !mapped.has(site.hostname),
  );
  return {
    items: [
      mapDrift(
        omitted,
        (hostname) => `${hostname} is not in the active OLS map`,
        (count) => `${count} succeeded sites are not in the active OLS map`,
      ),
    ].filter((item) => item !== null),
    count: omitted.length,
  };
}

function listedFailedUnits(value: Machine["failed_units"]): string[] {
  return value?.readable ? (value.units ?? []) : [];
}

function failedUnitCount(value: Machine["failed_units"]): number {
  const units = listedFailedUnits(value);
  if (units.length === 0) return 0;
  return value?.truncated ? units.length + 1 : units.length;
}

function failedUnitLabel(value: Machine["failed_units"]): string | null {
  const units = listedFailedUnits(value);
  const first = units[0];
  if (!first) return null;
  if (units.length === 1 && !value?.truncated) return `${first} failed`;
  if (value?.truncated) return `${units.length} or more units failed`;
  return `${units.length} units failed`;
}

function failedUnitNotice(machine: Machine | undefined): {
  item: AttentionItem | null;
  count: number;
} {
  const label = failedUnitLabel(machine?.failed_units);
  if (!label) return { item: null, count: 0 };
  return {
    item: { href: "/host/services", label },
    count: failedUnitCount(machine?.failed_units),
  };
}

function clockSkewNotice(machine: Machine | undefined): AttentionItem | null {
  const offset = machine?.clock?.offset_us;
  if (typeof offset !== "number" || Math.abs(offset) < 1_000_000) return null;
  return { href: "/host/services", label: "Clock offset is at least 1 s" };
}

function groupedExtra(count: number): number {
  return count > 1 ? count - 1 : 0;
}

function phpConfinement(machine: Machine | undefined): {
  item: AttentionItem | null;
  count: number;
} {
  const outside = (machine?.services ?? []).flatMap((service) => {
    const site = /^rustiron-site-php@(.+)\.service$/.exec(service.unit ?? "")?.[1];
    const type = service.selinux_context?.split(":")[2];
    return site && type && type !== "rustiron_php_t" ? [{ site, type }] : [];
  });
  const first = outside[0];
  if (outside.length === 1 && first) {
    return {
      item: {
        href: "/host/services",
        label: `PHP pool ${first.site} SELinux type is ${first.type}`,
      },
      count: 1,
    };
  }
  if (outside.length > 1) {
    return {
      item: {
        href: "/host/services",
        label: `${outside.length} PHP pools are outside rustiron_php_t`,
      },
      count: outside.length,
    };
  }
  return { item: null, count: 0 };
}

function selinuxNotices(machine: Machine | undefined): AttentionItem[] {
  const items: AttentionItem[] = [];
  if (machine?.selinux === "permissive") {
    items.push({ href: "/host/services", label: "SELinux is permissive" });
  }
  const type = machine?.executor_selinux?.context?.split(":")[2];
  if (type === "unconfined_t" || type === "unconfined_service_t") {
    items.push({ href: "/host/services", label: "Executor SELinux type is unconfined" });
  }
  return items;
}

function hostAttention(machine: Machine | undefined): { items: AttentionItem[]; count: number } {
  const php = phpConfinement(machine);
  const failed = failedUnitNotice(machine);
  const pressure = resourcePressure(machine);
  const notices = [
    oneNotice(machine?.ssh?.password_authentication === "yes", {
      href: "/host/services",
      label: "SSH password authentication is enabled",
    }),
    oneNotice(machine?.database?.ping === "not_responding", {
      href: "/host/services",
      label: "MariaDB did not respond",
    }),
    oneNotice(machine?.firewall?.readable === true && machine.firewall.state === "not running", {
      href: "/host/services",
      label: "Firewall is not running",
    }),
    oneNotice(machine?.clock?.synchronized === false, {
      href: "/host/services",
      label: "NTP is not synchronized",
    }),
    clockSkewNotice(machine),
    ...selinuxNotices(machine),
    php.item,
    failed.item,
    pressureAttention(pressure),
  ];
  const items = notices.filter((item) => item !== null);
  const extra =
    groupedExtra(pressure.length) + groupedExtra(php.count) + groupedExtra(failed.count);
  return { items, count: items.length + extra };
}

/** Count and grouped links for the notifications dialog. Never invents fixture shop stories. */
export function liveAttention(observation: Observation): LiveAttention {
  const sites = attentionSites(observation);
  const ops = attentionOperations(observation);
  const items: AttentionItem[] = [];
  const site = sites[0];
  if (sites.length === 1 && site) {
    items.push({ href: `/sites/${site.id}`, label: `${site.serving} site ${site.domain}` });
  } else if (sites.length > 1) {
    items.push({ href: "/sites", label: `${sites.length} sites quarantined or blocked` });
  }
  const row = ops[0];
  if (ops.length === 1 && row) {
    items.push({ href: `/operations/${row.id}`, label: `${row.action} ${row.id}` });
  } else if (ops.length > 1) {
    items.push({ href: "/operations", label: `${ops.length} operations need attention` });
  }
  const stale = observation.sites.filter(
    (candidate) => liveCaptureExposure(observation, candidate.site_id).withinTarget === false,
  );
  const host = hostAttention(observation.machine);
  const drift = olsDrift(observation);
  items.push(...host.items, ...drift.items);
  const staleSite = stale[0];
  if (stale.length === 1 && staleSite) {
    items.push({
      href: `/sites/${staleSite.site_id}/recovery`,
      label: `${staleSite.hostname} is past the 24 h local capture gap`,
    });
  } else if (stale.length > 1) {
    items.push({
      href: "/recovery",
      label: `${stale.length} sites past the 24 h local capture gap`,
    });
  }
  return {
    count: sites.length + ops.length + stale.length + host.count + drift.count,
    items,
  };
}

export type LiveHelpItem = {
  title: string;
  detail: string;
  href: string;
};

export type SearchTarget = { href: string; label: string };

/** Console pages that exist without fixture host stories. */
export const consoleSearchPages: SearchTarget[] = [
  { href: "/", label: "Host overview" },
  { href: "/host/metrics", label: "Host metrics" },
  { href: "/host/services", label: "Services" },
  { href: "/host/diagnoses", label: "Host diagnoses" },
  { href: "/host/updates", label: "Host updates" },
  { href: "/host/alerts", label: "Alerts" },
  { href: "/host/firewall", label: "Firewall" },
  { href: "/host/cron", label: "Cron jobs" },
  { href: "/host/logs", label: "Server logs" },
  { href: "/sites", label: "Websites" },
  { href: "/sites/new", label: "Add website" },
  { href: "/apps", label: "Apps" },
  { href: "/databases", label: "Databases" },
  { href: "/domains", label: "Domains" },
  { href: "/domains/new", label: "Add domain & DNS zone" },
  { href: "/mail", label: "Email" },
  { href: "/migration", label: "Migration" },
  { href: "/operations", label: "Operations" },
  { href: "/recovery", label: "Backups" },
  { href: "/recovery/schedules", label: "Scheduled capture" },
  { href: "/recovery/store", label: "Backup store" },
  { href: "/users", label: "Users & access" },
  { href: "/settings", label: "Settings" },
  { href: "/help", label: "Docs & Knowledge Base" },
  { href: "/states", label: "Shared states" },
];

function siteSearch(sites: Site[]): SearchTarget[] {
  return sites.map((site) => ({ href: `/sites/${site.id}`, label: site.domain }));
}

function operationSearch(rows: OperationRow[]): SearchTarget[] {
  return rows.map((row) => ({ href: `/operations/${row.id}`, label: `${row.action} ${row.id}` }));
}

function recoverySearch(
  rows: RecoveryRow[],
  snapshots: Record<string, SiteSnapshot[]>,
): SearchTarget[] {
  const targets: SearchTarget[] = [];
  for (const row of rows) {
    if (row.receipt) {
      targets.push({ href: `/recovery/evidence/${row.receipt}`, label: `Receipt ${row.receipt}` });
    }
  }
  for (const list of Object.values(snapshots)) {
    for (const snap of list) {
      if (snap.artifactId) {
        targets.push({
          href: `/recovery/artifacts/${snap.artifactId}`,
          label: `Snapshot ${snap.id}`,
        });
      }
    }
  }
  return targets;
}

/** Search hits derived directly from already-computed Console data arrays. */
export function liveSearchTargetsFromData(
  sites: Site[],
  operations: OperationRow[],
  recovery: RecoveryRow[],
  snapshots: Record<string, SiteSnapshot[]>,
): SearchTarget[] {
  return [
    ...consoleSearchPages,
    ...siteSearch(sites),
    ...operationSearch(operations),
    ...recoverySearch(recovery, snapshots),
  ];
}

/** Search hits from this observation. Never lists fixture shop, plans or receipts. */
export function liveSearchTargets(observation: Observation): SearchTarget[] {
  return liveSearchTargetsFromData(
    liveSites(observation),
    liveOperations(observation),
    liveRecovery(observation),
    liveSiteSnapshots(observation),
  );
}

/** Up to two current host facts for Help. Never invents fixture incidents. */
export function liveHelpItems(observation: Observation): LiveHelpItem[] {
  const operations = liveOperations(observation)
    .filter((row) => row.kind === "err" || row.kind === "warn")
    .map((row) => ({
      title: `${row.action} · ${row.outcome}`,
      detail: `${row.id} · ${row.resources}`,
      href: `/operations/${row.id}`,
    }));
  return [...observation.sites.flatMap(siteHelpItems), ...operations].slice(0, 2);
}

/** A quarantined or ejected site's Help items, in that order. */
function siteHelpItems(site: Observation["sites"][number]): LiveHelpItem[] {
  const href = `/sites/${site.site_id}`;
  const stopped = failedStepLabel(site);
  const quarantined = {
    title: `Quarantined site ${site.hostname}`,
    detail: stopped
      ? `${site.site_id} is quarantined. Stopped at ${stopped}.`
      : `${site.site_id} is quarantined. ${site.steps_done} of ${site.steps_recorded} steps are recorded.`,
    href,
  };
  const ejected = {
    title: `Ejected site ${site.hostname}`,
    detail: `${site.site_id} is ejected. Serving data stays on the host.`,
    href,
  };
  return [
    ...(site.state === "quarantined" ? [quarantined] : []),
    ...(site.ejected ? [ejected] : []),
  ];
}
