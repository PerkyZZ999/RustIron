// W890 (item 129): split from platform-data.ts. The platform record types.

export type AppReleaseRecord = {
  releaseId: string;
  version: string;
  state: "active" | "superseded" | "failed_compensated";
  when: string;
  note: string;
  migration?: string;
};

export type AppRecord = {
  id: string;
  siteId: string;
  hostname: string;
  kind: "EmDash CMS" | "Full-stack app" | "Node.js app" | "Bun app" | "Static SPA";
  runtime: string;
  runtimeProfile: "node_22_v1" | "bun_1_v1" | "static_v1";
  ingress: "OpenLiteSpeed" | "Caddy (HTTP/3)";
  topology: "static_spa" | "backend_api" | "fullstack_split" | "fullstack_dual_ssr";
  database: "none" | "sqlite" | "mariadb" | "postgresql_18";
  blueGreen?: { activeSlot: "a" | "b"; standbyPort: number };
  serving: "Serving" | "Degraded" | "Stopped";
  servingKind: "ok" | "err" | "muted";
  health: string;
  healthKind: "ok" | "err" | "muted";
  healthPath: string;
  port: number;
  websocketPrefix: string | null;
  account: string;
  unit: string;
  workerUnit: string | null;
  limits: string;
  envKeys: string[];
  sqliteBackup: string;
  currentRelease: string;
  failedReleaseNote: string | null;
  releases: AppReleaseRecord[];
};

export type DiagnosisFinding = {
  id: string;
  state: "fail" | "unknown" | "warn" | "ok";
  check: string;
  subject: string;
  owner: "rustiron" | "host";
  seen: string;
  reason: string;
  action: string;
  command?: string;
  runbook?: string;
  guideSlug?: string;
};

export type SupportComponent = {
  id: string;
  component: string;
  series: string;
  observed: string;
  minimumPatch: string;
  endOfLife: string;
  state: "supported" | "warn" | "optional" | "unknown";
  stateLabel: string;
  packagePin: string;
  note: string;
  optional?: boolean;
};

export type DomainRecord = {
  hostname: string;
  serves: string;
  siteHref: string | null;
  /** The managed site behind the hostname (the plan's `--site-id`). */
  siteId: string | null;
  certificate: "valid" | "renewal_failed" | "expires_soon" | "not_issued";
  certificateLabel: string;
  notAfter: string;
  renewedBy: "Rustiron" | "operator" | "—";
  issuer: string;
  chainDigest: string;
  renewUntil: string;
  lastResult: string;
  dnsZone: string;
  dnsMode: string;
};

export type MigrationRecord = {
  id: string;
  kind: "CyberPanel WordPress" | "WordPress → EmDash CMS";
  source: string;
  targetHostname: string;
  dryRunState: "ok" | "fail";
  dryRunLabel: string;
  importState: "ok" | "fail" | "unknown";
  importLabel: string;
  scrubLabel: string;
  recorded: string;
  refusals: { code: string; detail: string }[];
  facts: { name: string; source: "observed" | "declared" | "unknown" }[];
  note: string;
};
