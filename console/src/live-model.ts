// W856 (item 83): the observation and machine types the executor sends, and their guards and signer, retention, and package-pin facts.

export type Field = {
  status?: string;
  scope?: string;
  observed_at?: number | null;
  evidence_refs?: string[];
  limitations?: string[];
};

/** Unprivileged host status (`rustiron-control --host-status`). */
export type Machine = {
  schema: "rustiron-host-status/1";
  observed_at: number | null;
  os: { name: string | null; version: string | null; kernel: string | null };
  uptime_seconds: number | null;
  cpu: { count: number | null; load: [number, number, number] | null };
  memory: { total_bytes: number | null; available_bytes: number | null };
  disk: {
    path: string;
    total_bytes: number | null;
    available_bytes: number | null;
    inode_total?: number | null;
    inode_available?: number | null;
  };
  selinux: string | null;
  /** Absent on observations taken before the executor context was read. */
  executor_selinux?: { unit: string; readable: boolean; context: string | null };
  /** Absent on observations taken before NTP sync was read. */
  clock?: { synchronized: boolean | null; offset_us?: number | null };
  /** Absent on observations taken before the SSH read was attempted. */
  ssh?: {
    readable: boolean;
    permit_root_login: string | null;
    password_authentication: string | null;
    pubkey_authentication: string | null;
    kbd_interactive_authentication: string | null;
  };
  /** Absent on observations taken before the port 443 count. */
  tls?: { listeners_443: number | null };
  /** Absent on observations taken before the firewall read was attempted. */
  firewall?: {
    readable: boolean;
    state: string | null;
    default_zone: string | null;
    services: string[] | null;
  };
  /** Absent on observations taken before the MariaDB ping. */
  database?: {
    socket: string;
    ping: "responding" | "not_responding" | "unknown";
    listeners_beyond_loopback?: number | null;
  };
  /** W656 (D-102): optional PostgreSQL 18 probe. */
  postgresql?: {
    installed: boolean;
    ping: "responding" | "not_responding" | "not_installed" | "unknown";
    listeners_beyond_loopback?: number | null;
  };
  /** W656 (D-102): optional confined Caddy edge ingress probe. */
  caddy?: {
    installed: boolean;
    admin_port_listeners?: number | null;
  };
  /** Absent on observations taken before the version read. */
  stack?: {
    openlitespeed: string | null;
    mariadb: string | null;
    php: string[];
    powerdns?: string | null;
    nodejs?: string | null;
    bun?: string | null;
    caddy?: string | null;
    postgresql?: string | null;
  };
  /** Absent on observations taken before failed units were listed. */
  failed_units?: { readable: boolean; units: string[] | null; truncated?: boolean };
  /** Absent on observations taken before the active OLS map was read. */
  ols_map?: { readable: boolean; hosts: string[] | null };
  services: {
    unit: string | null;
    label: string | null;
    active: string | null;
    sub: string | null;
    since: number | null;
    /** Unix seconds. Absent on observations taken before timer triggers were read. */
    last_trigger?: number | null;
    /** MainPID label. Absent on observations taken before unit contexts were read. */
    selinux_context?: string | null;
  }[];
  /** Optional capped samples from rustiron-control --record-samples. */
  samples?: HostSample[];
};

export type HostSample = {
  t: number | null;
  cpu: number | null;
  mem: number | null;
  disk: number | null;
};

export type Observation = {
  schema: "rustiron-lab-observation/1";
  /** Added by the lab bridge when the host status read succeeded. */
  machine?: Machine;
  host: {
    host_id: string;
    host_epoch: string;
    issuer: string;
    signer_policy_epoch: string;
    ols_listener: string | null;
    backup_destination: string | null;
    /** Enrolled day count. Absent on observations taken before it was recorded. */
    backup_retention_days?: number | null;
    /** RPM package pins; null or absent when the observer could not read them. */
    packages?: unknown;
    signer?: unknown;
    /** W392: the host receipt key's public facts. Absent on older observations. */
    receipt_key?: unknown;
    /** W483: whether the installed ssh-keygen has the enrolled digest. Absent on older observations. */
    signature_verifier?: unknown;
  };
  journal_last_time: number;
  sites: {
    site_id: string;
    hostname: string;
    operation_id: string;
    /** `adopted` (W372): a re-adoption verified this site; Rustiron did not create it. */
    state: "running" | "succeeded" | "quarantined" | "adopted";
    steps_done: number;
    steps_recorded: number;
    /** Failed provision step, when the observation records one. */
    failed_step?: string | null;
    /** Whether the derived account exists. Absent when this observation did not check. */
    host_account?: "present" | "absent";
    /** Whether the derived site directory exists. Absent when this observation did not check. */
    host_directory?: "present" | "absent";
    /** Identity-file status from the enrolled listener, when this observation checked. */
    http_status?: number;
    /** D-073 (W487): the site's own PHP health answer. Absent when not asked. */
    php_health?: { status?: number; account_matches?: boolean };
    ejected: boolean;
    /** W379: latest succeeded page-cache change; null when none. Absent on older observations. */
    page_cache?: "opted_in" | "cache_on" | "opted_out" | null;
    /** W379: the quota the journal recorded (W335, W372). Absent on older observations. */
    quota?: RecordedQuota;
    /** W491/D-075: optional alias hostname on static/WP sites. */
    alias_hostname?: string | null;
    /** W597/P27 + W655/D-102: runtime profile for modern apps (node_22_v1, bun_1_v1, static_v1). */
    app_runtime?: string | null;
    /** W597/P27: active release ID for modern apps. */
    app_active_release?: string | null;
    /** W656/D-102: optional schema v2 topology (static_spa, backend_api, fullstack_split, fullstack_dual_ssr). */
    app_topology?: string | null;
    /** W656/D-102: optional schema v2 edge ingress (ols, caddy). */
    app_ingress?: string | null;
    /** W656/D-102: optional schema v2 database engine (none, sqlite, mariadb, postgresql_18). */
    app_database?: string | null;
    /** W572/CP08: loopback ports forwarded by proxy or app sites. */
    proxy_ports?: number[];
  }[];
  operations: {
    operation_id: string;
    /** W379 names page-cache changes; journal v44 adds import, DNS, maintenance, and app verbs. */
    kind:
      | "config_activate"
      | "site_eject"
      | "page_cache_opt_in"
      | "page_cache_opt_out"
      | "site_import"
      | "import_scrub"
      | "site_clone"
      | "clone_scrub"
      | "dns_zone_import"
      | "dns_change"
      | "site_credential_rotate"
      | "app_provision"
      | "app_deploy"
      | "app_lifecycle";
    resource_id: string;
    site_id: string | null;
    state: string;
    effect_attempted: boolean;
  }[];
  captures: {
    operation_id: string;
    site_id: string;
    state: "running" | "succeeded" | "failed";
    snapshot_id: string | null;
    started_at: number;
    finished_at: number | null;
    /** Days copied onto this capture. Absent on observations taken before the copy. */
    retention_days?: number | null;
    /** Files in the restic summary. Absent when not stored. */
    snapshot_files?: number | null;
    /** Bytes in the restic summary. Absent when not stored. */
    snapshot_bytes?: number | null;
    /** Artifact manifest summary (schema 10). Null or absent when not recorded. */
    manifest?: unknown;
    fields?: Record<string, Field> | null;
    /** W379: D-021 marker label of a succeeded capture. Absent on older observations. */
    consistency?: { label: string; reason: string | null } | null;
    /** W379: a settled failed capture's tagged snapshot (W366). Never a backup of record. */
    unclaimed_snapshot_id?: string | null;
    /** W391: per-version retention evidence summary (journal v18). Absent on older observations. */
    retention?: CaptureRetention | null;
    /** W391: the stored refusal code of a refused capture (journal v18). Absent on older observations. */
    refusal?: string | null;
  }[];
  probes: {
    operation_id: string;
    site_id: string;
    snapshot_id: string;
    state: "running" | "passed" | "failed" | "cleanup_incomplete";
    started_at: number;
    finished_at: number | null;
    fields: Record<string, Field> | null;
    /** W379: the stored refusal code of a refused probe. Absent on older observations. */
    refusal?: string | null;
  }[];
  /** W372: re-adoption records. Absent on older observations. */
  readoptions?: Readoption[];
  /** W396 (journal v20): each admission's recorded digests and signed bytes. Absent on older observations. */
  admissions?: unknown;
  /** W396: every stored canonical object once, keyed by its SHA-256. Absent on older observations. */
  signed_objects?: unknown;
  /** W594/D-098: operator-visible authority budget and all-site OLS impact summary. */
  authority_budget?: {
    enrolled: boolean;
    all_site_ols_impact?: string;
    consumed?: {
      recent_admissions?: number;
      recent_ols_reloads?: number;
      served_sites?: number;
      total_admissions?: number;
      total_ols_reloads?: number;
    };
  };
};

/** W391: what the lock reader read back for one succeeded capture. */
export type CaptureRetention = {
  status: "recorded";
  before_days: number;
  after_days: number;
  objects: number;
  earliest_retain_until: number;
  latest_retain_until: number;
};

export type RecordedQuota = {
  state: "enforced" | "not_enforced" | "not_recorded" | "not_attempted" | "malformed";
  source?: "policy" | "plan" | "readoption";
  block_hard_kib?: number;
  inode_hard?: number;
};

export type Readoption = {
  operation_id: string;
  form: "site" | "generation";
  site_id: string | null;
  state: "verifying" | "adopted" | "refused";
  previous_epoch: string;
  evidence_sha256: string;
  refusal: string | null;
  rule: string | null;
};

/** W347: the executor's own refusal, forwarded by the lab bridge instead of an observation. */
export type ExecutorRefusal = {
  schema: "rustiron-executor-refusal/1";
  error: "EXECUTOR_NOT_ENROLLED";
};

export function isExecutorRefusal(value: unknown): value is ExecutorRefusal {
  const candidate = value as Partial<ExecutorRefusal> | null;
  return (
    typeof candidate === "object" &&
    candidate !== null &&
    candidate.schema === "rustiron-executor-refusal/1" &&
    candidate.error === "EXECUTOR_NOT_ENROLLED" &&
    Object.keys(candidate).length === 2
  );
}

/** The seven fields in display order, as the executor's receipt names them. */
export const evidenceFields = [
  ["artifacts_complete", "Artifacts complete"],
  ["repository_integrity_checked", "Repository integrity checked"],
  ["decryption_tested", "Decryption tested"],
  ["application_consistency_assessed", "Application consistency assessed"],
  ["restored_in_isolation", "Restored in isolation"],
  ["health_checks_passed", "Health checks passed"],
  ["independent_copy_confirmed", "Independent copy confirmed"],
] as const;

/** Live settings text. A missing count stays unobserved. The fixture screen has its own sample. */
export function enrolledRetentionText(days: number | null | undefined): string {
  if (typeof days !== "number" || !Number.isInteger(days) || days < 1 || days > 3650) {
    return "Target 30 days (D-010). Not in this observation.";
  }
  return `${days} days enrolled on the backup policy. D-010 target is 30 days. Older captures do not gain this number.`;
}

export type PackagePin = { name: string; version: string | null; signing_key: string | null };

const pinToken = /^[A-Za-z0-9._:+~-]{1,128}$/;

/** Validated package pins, or null when the observation does not carry them. */
export function packagePins(host: Observation["host"] | null | undefined): PackagePin[] | null {
  const value = host?.packages;
  if (!Array.isArray(value) || value.length === 0 || value.length > 32) return null;
  const pins: PackagePin[] = [];
  for (const item of value as Partial<PackagePin>[]) {
    const { name, version, signing_key } = item ?? {};
    if (typeof name !== "string" || !pinToken.test(name)) return null;
    if (version !== null && (typeof version !== "string" || !pinToken.test(version))) return null;
    if (
      signing_key !== null &&
      (typeof signing_key !== "string" || !/^[0-9a-f]{16}$/.test(signing_key))
    )
      return null;
    pins.push({ name, version, signing_key });
  }
  return pins;
}

export type SignerFacts = {
  principal: string;
  namespace: string;
  algorithm: string;
  fingerprint: string;
  revocations_bytes: number;
  revocations_sha256: string;
};

const signerKeys = [
  "algorithm",
  "fingerprint",
  "namespace",
  "principal",
  "revocations_bytes",
  "revocations_sha256",
];

/** W233: validated signer facts, or null when the observation does not carry exactly them. */
export function signerFacts(host: Observation["host"] | null | undefined): SignerFacts | null {
  const value = host?.signer as Partial<SignerFacts> | null | undefined;
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  if (Object.keys(value).sort().join() !== signerKeys.join()) return null;
  const { principal, namespace, algorithm, fingerprint, revocations_bytes, revocations_sha256 } =
    value;
  const id = /^[A-Za-z0-9_.-]{1,64}$/;
  if (typeof principal !== "string" || !id.test(principal)) return null;
  if (typeof namespace !== "string" || !id.test(namespace)) return null;
  if (algorithm !== "ssh-ed25519") return null;
  if (typeof fingerprint !== "string" || !/^SHA256:[A-Za-z0-9+/]{43}$/.test(fingerprint))
    return null;
  if (
    typeof revocations_bytes !== "number" ||
    !Number.isSafeInteger(revocations_bytes) ||
    revocations_bytes < 0
  )
    return null;
  if (typeof revocations_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(revocations_sha256))
    return null;
  return { principal, namespace, algorithm, fingerprint, revocations_bytes, revocations_sha256 };
}

export function isObservation(value: unknown): value is Observation {
  const candidate = value as Partial<Observation> | null;
  return (
    typeof candidate === "object" &&
    candidate !== null &&
    candidate.schema === "rustiron-lab-observation/1" &&
    Array.isArray(candidate.sites) &&
    Array.isArray(candidate.operations) &&
    Array.isArray(candidate.captures) &&
    Array.isArray(candidate.probes)
  );
}
