// W626: Real, functional plan builder, review, blast-radius calculator, and
// offline SSHSIG handoff workflow (replaces static mockup screens on /plans/new
// and /plans/new/review while preserving D-004/D-005/D-098 separate custody).
import { Button } from "@/components/ui/button";
import { useNavigate } from "@tanstack/react-router";
import { Link } from "@/components/console/link";
import { AlertCircle, ArrowLeft, ArrowRight, Check, KeyRound } from "lucide-react";
import {
  createContext,
  type ReactNode,
  useCallback,
  use,
  useEffect,
  useMemo,
  useState,
} from "react";

import {
  type AppRuntimeProfile,
  buildAppDeployCmd,
  buildConfigActivateCmd,
  buildProductBackupCaptureCmd,
  buildProductRestoreProbeCmd,
  buildSiteCredentialRotateCmd,
  buildSiteProvisionCmd,
  type CredentialRotateTarget,
  REVIEW_AND_SIGN_STEPS,
} from "./cli-commands";
import {
  CheckBeforeSigning,
  PlanFacts,
  type Risk,
  RiskWord,
  riskAnswerTone,
} from "@/components/console/plan-parts";
import { AnswerLine, QuietDetails, SimpleHeader } from "@/components/console/simple";
import { hostLabel, useData } from "./data";
import { CopyButton, Crumbs, Glyph, Page, TableScroll } from "./ui";
import { SubmitSignedFilesPanel } from "./write-panel";

type PlanAction = "config" | "backup" | "probe" | "provision" | "credential" | "app";

const planActionList: [PlanAction, string, string][] = [
  ["config", "Config activation", "Apply approved settings to a site’s owned include."],
  ["backup", "Backup capture", "Create an encrypted snapshot with retention lock."],
  ["probe", "Recovery probe", "Test restore in an isolated sandbox and emit a receipt."],
  ["provision", "Site provision", "Create an isolated site account, database, and skeleton."],
  [
    "credential",
    "Credential rotation",
    "Rotate a website's MariaDB password locally with zero downtime.",
  ],
  ["app", "Modern app deploy", "Deploy a prebuilt Node.js 22, Bun 1.4, or EmDash 1.6.0 release."],
];

type PlanDraft = {
  action: PlanAction;
  siteId: string;
  hostname: string;
  phpWorkers: string;
  cacheRecipe: string;
  backupMode: "marker" | "frozen";
  snapshotId: string;
  newSiteId: string;
  newHostname: string;
  quotaMib: string;
  credentialTarget: CredentialRotateTarget;
  appReleaseId: string;
  appRuntime: AppRuntimeProfile;
  appBlueGreen: boolean;
  appMigrating: boolean;
  reason: string;
};

const STORAGE_KEY = "ri-plan-draft-v1";

const defaultDraft: PlanDraft = {
  action: "config",
  siteId: "",
  hostname: "",
  phpWorkers: "4",
  cacheRecipe: "litespeed_cache_793_cache_on_v1",
  backupMode: "marker",
  snapshotId: "",
  newSiteId: "site_new",
  newHostname: "new.example.test",
  quotaMib: "2048",
  credentialTarget: "mariadb_user_password",
  appReleaseId: "rel-20261124-01",
  appRuntime: "node_22_v1",
  appBlueGreen: false,
  appMigrating: false,
  reason: "",
};

function loadDraft(): PlanDraft {
  try {
    const raw = sessionStorage.getItem(STORAGE_KEY);
    if (!raw) return defaultDraft;
    const parsed = JSON.parse(raw) as Partial<PlanDraft>;
    return { ...defaultDraft, ...parsed };
  } catch {
    return defaultDraft;
  }
}

type DraftContextValue = {
  draft: PlanDraft;
  patchDraft: (patch: Partial<PlanDraft>) => void;
  resetDraft: () => void;
};

const DraftContext = createContext<DraftContextValue>({
  draft: defaultDraft,
  patchDraft: () => {},
  resetDraft: () => {},
});

export function PlanDraftProvider({ children }: { children: ReactNode }) {
  const [draft, setDraft] = useState<PlanDraft>(loadDraft);

  // W682: persist after the state commits; a state updater must stay pure.
  useEffect(() => {
    try {
      if (draft === defaultDraft) sessionStorage.removeItem(STORAGE_KEY);
      else sessionStorage.setItem(STORAGE_KEY, JSON.stringify(draft));
    } catch {
      // Keep in-memory state if sessionStorage is unavailable.
    }
  }, [draft]);

  const patchDraft = useCallback((patch: Partial<PlanDraft>) => {
    setDraft((prev) => ({ ...prev, ...patch }));
  }, []);
  const resetDraft = useCallback(() => setDraft(defaultDraft), []);
  const value = useMemo(() => ({ draft, patchDraft, resetDraft }), [draft, patchDraft, resetDraft]);

  return <DraftContext.Provider value={value}>{children}</DraftContext.Provider>;
}

/** W684: consumers read the draft through this hook, not the context object. */
function usePlanDraft(): DraftContextValue {
  return use(DraftContext);
}

type ComputedPlanMeta = {
  verb: string;
  /** Owner decision 4: set by the kind of change, never guessed. */
  risk: Risk;
  riskWhy: string;
  /** One plain sentence: what will change. */
  summary: string;
  title: string;
  targetLabel: string;
  olsReload: boolean;
  downtime: string;
  dataLoss: string;
  rollback: string;
  cliCommand: string;
  changes: [string, string][];
  draftJson: Record<string, unknown>;
};

type PlanMetaInput = {
  draft: PlanDraft;
  safeSite: string;
  safeHost: string;
  hostId: string;
  siteCount: number;
  reason: string | undefined;
};

function configMeta({
  draft,
  safeSite,
  safeHost,
  hostId,
  siteCount,
  reason,
}: PlanMetaInput): ComputedPlanMeta {
  return {
    verb: "config_activate",
    risk: "high",
    riskWhy: "It reloads the web server for every website.",
    // W819 (item 75): a generation serves only the sites it names.
    summary: `Turns on new settings for ${safeHost}, then reloads the web server for every website. The web server then serves only the sites this plan names: a website it leaves out stops being served, so check with your operator first if this server's sites were not set up through RustIron generations.`,
    title: "Config activation",
    targetLabel: safeHost,
    olsReload: true,
    downtime: "Graceful OLS reload across all served sites",
    dataLoss: "None (configuration generation only)",
    rollback: "Automatic restore to predecessor OLS generation if probe fails",
    cliCommand: buildConfigActivateCmd({
      siteId: safeSite,
      hostId,
      note: `Requested PHP workers ${draft.phpWorkers}, cache ${draft.cacheRecipe}`,
    }),
    changes: [
      ["Target site", `${safeHost} (${safeSite})`],
      ["PHP worker limit", draft.phpWorkers],
      ["Page cache recipe", draft.cacheRecipe],
      ["Affected sites", `1 changed · ${siteCount} reloaded & probed`],
    ],
    draftJson: {
      schema_version: 2,
      verb: "config_activate",
      host_id: hostId,
      site_id: safeSite,
      hostname: safeHost,
      php_workers: Number(draft.phpWorkers) || 4,
      page_cache_recipe: draft.cacheRecipe,
      reason,
    },
  };
}

function backupMeta({
  draft,
  safeSite,
  safeHost,
  hostId,
  reason,
}: PlanMetaInput): ComputedPlanMeta {
  const frozen = draft.backupMode === "frozen";
  return {
    verb: "backup_capture",
    risk: "low",
    riskWhy: frozen
      ? "It only reads the website, which pauses for up to 10 seconds."
      : "It only reads the website.",
    summary: `Takes an encrypted backup of ${safeHost} and locks it in the backup store.`,
    title: "Backup capture",
    targetLabel: safeHost,
    olsReload: false,
    downtime: frozen ? "Up to 10 s serving freeze (503)" : "None (online marker check)",
    dataLoss: "None (read-only snapshot upload with COMPLIANCE lock)",
    rollback: "Failed capture leaves unclaimed snapshot; settle with capture-reconcile",
    cliCommand: buildProductBackupCaptureCmd({
      siteId: safeSite,
      consistency: draft.backupMode,
      hostId,
    }),
    changes: [
      ["Target site", `${safeHost} (${safeSite})`],
      ["Consistency mode", frozen ? "Frozen (10 s cap)" : "Online marker check"],
      ["Store retention", "COMPLIANCE Object Lock verified post-upload"],
    ],
    draftJson: {
      schema_version: 1,
      verb: "backup_capture",
      host_id: hostId,
      site_id: safeSite,
      consistency: draft.backupMode,
      reason,
    },
  };
}

function probeMeta({ draft, safeSite, safeHost, hostId, reason }: PlanMetaInput): ComputedPlanMeta {
  return {
    verb: "restore_probe",
    risk: "low",
    riskWhy: "It restores into a separate place, not over the website.",
    summary: `Restores a backup of ${safeHost} into a separate place and checks that it works.`,
    title: "Recovery probe",
    targetLabel: safeHost,
    olsReload: false,
    downtime: "None (isolated sandbox only)",
    dataLoss: "None (never touches live site root or DB)",
    rollback: "Sandbox cleaned automatically; uncertain cleanup uses probe-cleanup",
    cliCommand: buildProductRestoreProbeCmd({
      siteId: safeSite,
      snapshotId: draft.snapshotId,
      hostId,
    }),
    changes: [
      ["Target site", `${safeHost} (${safeSite})`],
      ["Snapshot ID", draft.snapshotId || "Latest recorded capture"],
      ["Evidence emitted", "7 independent recovery fields + signed receipt"],
    ],
    draftJson: {
      schema_version: 1,
      verb: "restore_probe",
      host_id: hostId,
      site_id: safeSite,
      snapshot_id: draft.snapshotId || null,
      reason,
    },
  };
}

function provisionMeta({ draft, hostId, reason }: PlanMetaInput): ComputedPlanMeta {
  const newSite = draft.newSiteId || "sitenew";
  const newHost = draft.newHostname || "new.example.test";
  const quota = draft.quotaMib || "2048";
  return {
    verb: "site_provision",
    risk: "high",
    riskWhy: "It creates a new website and its database.",
    summary: `Creates the website ${newHost} with its own account and database. It is not served until you activate it.`,
    title: "Site provision",
    targetLabel: newHost,
    olsReload: false,
    downtime: "None (site stays unserved until separate config_activate)",
    dataLoss: "None (creates fresh isolated account and DB)",
    rollback: "Failed provision quarantines site without serving; retire via site_retire",
    cliCommand: buildSiteProvisionCmd({
      siteId: newSite,
      hostname: newHost,
      quotaMib: quota,
      hostId,
    }),
    changes: [
      ["New site ID", newSite],
      ["Hostname", newHost],
      ["Install recipe", "WordPress standard install"],
      ["Disk quota", `${quota} MiB`],
    ],
    draftJson: {
      schema_version: 1,
      verb: "site_provision",
      host_id: hostId,
      site_id: newSite,
      hostname: newHost,
      recipe: "wordpress713_install_v1",
      quota_mib: Number(quota) || 2048,
      reason,
    },
  };
}

function credentialMeta({
  draft,
  safeSite,
  safeHost,
  hostId,
  reason,
}: PlanMetaInput): ComputedPlanMeta {
  const isAppTarget = draft.credentialTarget !== "mariadb_user_password";
  return {
    verb: "site_credential_rotate",
    risk: "medium",
    riskWhy: "It changes this website's database password and restarts it briefly.",
    summary: `Changes the database password of ${safeHost}. The new password is made on the server and never shown.`,
    title: "Database credential rotation",
    targetLabel: safeHost,
    olsReload: false,
    downtime: isAppTarget
      ? "Brief per-app systemd restart after atomic private/app.env DATABASE_URL swap"
      : "Brief per-site PHP pool restart only",
    dataLoss: "None (DB password generated locally via getrandom; secret_in_plan: false)",
    rollback: isAppTarget
      ? "1 bounded automatic rollback if private/app.env swap or app restart fails"
      : "1 bounded automatic rollback if db.cnf swap or health probe fails",
    cliCommand: buildSiteCredentialRotateCmd({
      siteId: safeSite,
      hostname: safeHost,
      target: draft.credentialTarget,
      hostId,
    }),
    changes: [
      ["Target site", `${safeHost} (${safeSite})`],
      ["Credential target", draft.credentialTarget],
      ["Secret custody", "Generated on host; never in plan, grant, logs, or browser"],
      ["Verification", "New login ok + old password rejected + service healthy"],
    ],
    draftJson: {
      schema_version: isAppTarget ? 2 : 1,
      verb: "site_credential_rotate",
      host_id: hostId,
      site_id: safeSite,
      hostname: safeHost,
      target: draft.credentialTarget,
      secret_in_plan: false,
      reason,
    },
  };
}

function appMeta({ draft, safeSite, safeHost, hostId, reason }: PlanMetaInput): ComputedPlanMeta {
  const rel = draft.appReleaseId || "rel-01";
  const isV2 = draft.appBlueGreen || draft.appRuntime === "static_v1";
  return {
    verb: "app_deploy",
    risk: "medium",
    riskWhy: "It changes which release of this one app runs.",
    summary: `Deploys release ${rel} of the app ${safeHost}.`,
    title: "Modern app deploy",
    targetLabel: safeHost,
    olsReload: false,
    downtime:
      draft.appRuntime === "static_v1"
        ? "Zero downtime (atomic current symlink switch for static files)"
        : draft.appBlueGreen
          ? "Zero downtime (standby slot health probe + atomic Caddy reload)"
          : "Atomic current symlink switch + systemd unit restart",
    dataLoss: draft.appMigrating
      ? "Requires a verified backup capture within 24 h for DB/SQLite rollback"
      : "None (previous release retained read-only under releases/)",
    rollback:
      "Automatic restore of previous release (and DB/SQLite snapshot) if health probe fails",
    cliCommand: buildAppDeployCmd({
      siteId: safeSite,
      releaseId: rel,
      runtime: draft.appRuntime,
      blueGreenCutover: draft.appBlueGreen,
      migrating: draft.appMigrating,
      hostId,
    }),
    changes: [
      ["Target app", `${safeHost} (${safeSite})`],
      ["Release ID", rel],
      ["Runtime profile", draft.appRuntime],
      ["Cutover mode", draft.appBlueGreen ? "Blue/Green Caddy zero-downtime" : "Standard atomic"],
      [
        "Migration guard",
        draft.appMigrating ? "Requires <= 24 h verified backup capture" : "No schema migration",
      ],
    ],
    draftJson: {
      schema_version: isV2 ? 2 : 1,
      verb: "app_deploy",
      host_id: hostId,
      site_id: safeSite,
      release_id: rel,
      runtime: draft.appRuntime,
      blue_green_cutover: draft.appBlueGreen,
      migrating: draft.appMigrating,
      reason,
    },
  };
}

const metaBuilders: Record<PlanAction, (input: PlanMetaInput) => ComputedPlanMeta> = {
  config: configMeta,
  backup: backupMeta,
  probe: probeMeta,
  provision: provisionMeta,
  credential: credentialMeta,
  app: appMeta,
};

function buildPlanMeta(
  draft: PlanDraft,
  siteId: string,
  hostname: string,
  hostId: string,
  siteCount: number,
): ComputedPlanMeta {
  return metaBuilders[draft.action]({
    draft,
    safeSite: siteId || "site_id",
    safeHost: hostname || "example.test",
    hostId,
    siteCount,
    reason: draft.reason.trim() || undefined,
  });
}

function PlanSteps({ current }: { current: 1 | 2 | 3 }) {
  const items = [
    [1, "Action and inputs"],
    [2, "Review impact and sign"],
    [3, "Track operation"],
  ] as const;
  return (
    <ol className="steps" aria-label="Plan progress">
      {items.map(([number, label]) => {
        const cls = number < current ? "done" : number === current ? "cur" : undefined;
        return (
          <li key={number} className={cls} aria-current={cls === "cur" ? "step" : undefined}>
            <span className="n">{number < current ? <Glyph icon={Check} /> : number}</span>
            {label}
          </li>
        );
      })}
    </ol>
  );
}

function SiteSelect({
  value,
  onChange,
}: {
  value: string;
  onChange: (siteId: string, hostname: string) => void;
}) {
  const { sites } = useData();
  return (
    <div className="form-row">
      <label htmlFor="p-site">Target site</label>
      {sites.length > 0 ? (
        <select
          id="p-site"
          className="input"
          value={value}
          onChange={(e) => {
            const match = sites.find((s) => s.id === e.target.value);
            onChange(e.target.value, match?.domain ?? e.target.value);
          }}
        >
          {sites.map((site) => (
            <option key={site.id} value={site.id}>
              {site.domain} ({site.id})
            </option>
          ))}
        </select>
      ) : (
        <input
          id="p-site"
          className="input mono"
          value={value}
          placeholder="site_id"
          onChange={(e) => onChange(e.target.value, e.target.value)}
        />
      )}
    </div>
  );
}

function validateDraft(draft: PlanDraft): { workersErr: string | null; quotaErr: string | null } {
  let workersErr: string | null = null;
  if (draft.action === "config") {
    const n = Number(draft.phpWorkers);
    if (!Number.isInteger(n) || n < 1 || n > 16) {
      workersErr = "Must be an integer between 1 and 16.";
    }
  }
  let quotaErr: string | null = null;
  if (draft.action === "provision") {
    const q = Number(draft.quotaMib);
    if (!Number.isInteger(q) || q < 256 || q > 65536) {
      quotaErr = "Must be an integer between 256 and 65536 MiB.";
    }
  }
  return { workersErr, quotaErr };
}

function FieldError({ id, msg }: { id: string; msg: string | null }) {
  if (!msg) return null;
  return (
    <span id={id} className="err-msg" role="alert">
      <Glyph icon={AlertCircle} />
      {msg}
    </span>
  );
}

function ConfigActionFields({
  draft,
  patch,
  workersErr,
}: {
  draft: PlanDraft;
  patch: (p: Partial<PlanDraft>) => void;
  workersErr: string | null;
}) {
  return (
    <>
      <div className="form-row">
        <label htmlFor="p-workers">PHP worker limit (1–16)</label>
        <input
          id="p-workers"
          className="input tnum"
          type="number"
          min={1}
          max={16}
          aria-invalid={workersErr ? "true" : "false"}
          aria-describedby={workersErr ? "p-workers-err" : undefined}
          value={draft.phpWorkers}
          onChange={(e) => patch({ phpWorkers: e.target.value })}
        />
        <FieldError id="p-workers-err" msg={workersErr} />
      </div>
      <div className="form-row">
        <label htmlFor="p-cache">Page cache recipe</label>
        <select
          id="p-cache"
          className="input"
          value={draft.cacheRecipe}
          onChange={(e) => patch({ cacheRecipe: e.target.value })}
        >
          <option value="litespeed_cache_793_cache_on_v1">
            litespeed_cache_793_cache_on_v1 (cache on)
          </option>
          <option value="none">None (opt out)</option>
        </select>
      </div>
    </>
  );
}

function ProvisionActionFields({
  draft,
  patch,
  quotaErr,
}: {
  draft: PlanDraft;
  patch: (p: Partial<PlanDraft>) => void;
  quotaErr: string | null;
}) {
  return (
    <>
      <div className="form-row">
        <label htmlFor="p-new-id">New site ID</label>
        <input
          id="p-new-id"
          className="input mono"
          value={draft.newSiteId}
          onChange={(e) => patch({ newSiteId: e.target.value })}
        />
      </div>
      <div className="form-row">
        <label htmlFor="p-new-host">Hostname</label>
        <input
          id="p-new-host"
          className="input mono"
          value={draft.newHostname}
          onChange={(e) => patch({ newHostname: e.target.value })}
        />
      </div>
      <div className="form-row">
        <label htmlFor="p-quota">Disk quota (MiB)</label>
        <input
          id="p-quota"
          className="input tnum"
          type="number"
          min={256}
          max={65536}
          aria-invalid={quotaErr ? "true" : "false"}
          aria-describedby={quotaErr ? "p-quota-err" : undefined}
          value={draft.quotaMib}
          onChange={(e) => patch({ quotaMib: e.target.value })}
        />
        <FieldError id="p-quota-err" msg={quotaErr} />
      </div>
    </>
  );
}

function AppActionFields({
  draft,
  patch,
}: {
  draft: PlanDraft;
  patch: (p: Partial<PlanDraft>) => void;
}) {
  return (
    <>
      <div className="form-row">
        <label htmlFor="p-rel">Release ID</label>
        <input
          id="p-rel"
          className="input mono"
          value={draft.appReleaseId}
          onChange={(e) => patch({ appReleaseId: e.target.value })}
        />
      </div>
      <div className="form-row">
        <label htmlFor="p-rt">Runtime profile</label>
        <select
          id="p-rt"
          className="input"
          value={draft.appRuntime}
          onChange={(e) => patch({ appRuntime: e.target.value as AppRuntimeProfile })}
        >
          <option value="bun_1_v1">bun_1_v1 (Bun 1.4)</option>
          <option value="node_22_v1">node_22_v1 (Node.js 22 LTS / EmDash 1.6.0)</option>
          <option value="static_v1">static_v1 (Static SPA — no daemon)</option>
        </select>
      </div>
      {draft.appRuntime !== "static_v1" ? (
        <div className="form-row">
          <label htmlFor="p-bg">Cutover strategy</label>
          <select
            id="p-bg"
            className="input"
            value={draft.appBlueGreen ? "blue-green" : "standard"}
            onChange={(e) => patch({ appBlueGreen: e.target.value === "blue-green" })}
          >
            <option value="standard">Standard atomic release switch</option>
            <option value="blue-green">Zero-downtime Blue/Green Caddy cutover</option>
          </select>
        </div>
      ) : null}
      <div className="form-row">
        <label htmlFor="p-mig">Database / SQLite migration</label>
        <select
          id="p-mig"
          className="input"
          value={draft.appMigrating ? "yes" : "no"}
          onChange={(e) => patch({ appMigrating: e.target.value === "yes" })}
        >
          <option value="no">No migration script</option>
          <option value="yes">Includes migration (requires &lt;= 24 h verified backup)</option>
        </select>
      </div>
    </>
  );
}

function ActionInputs({
  draft,
  siteId,
  patch,
  workersErr,
  quotaErr,
}: {
  draft: PlanDraft;
  siteId: string;
  patch: (p: Partial<PlanDraft>) => void;
  workersErr: string | null;
  quotaErr: string | null;
}) {
  return (
    <section className="panel" aria-labelledby="in-t">
      <div className="panel-head">
        <h2 id="in-t">Bounded inputs</h2>
        <span className="meta">Closed grammar · no raw directives or shell</span>
      </div>
      <div className="form-grid">
        {draft.action !== "provision" ? (
          <SiteSelect
            value={siteId}
            onChange={(id, host) => patch({ siteId: id, hostname: host })}
          />
        ) : null}

        {draft.action === "config" ? (
          <ConfigActionFields draft={draft} patch={patch} workersErr={workersErr} />
        ) : null}

        {draft.action === "backup" ? (
          <div className="form-row">
            <label htmlFor="p-consistency">Capture consistency</label>
            <select
              id="p-consistency"
              className="input"
              value={draft.backupMode}
              onChange={(e) => patch({ backupMode: e.target.value as "marker" | "frozen" })}
            >
              <option value="marker">Online marker check (zero downtime)</option>
              <option value="frozen">Opt-in serving freeze (max 10 s 503)</option>
            </select>
          </div>
        ) : null}

        {draft.action === "probe" ? (
          <div className="form-row">
            <label htmlFor="p-snap">Snapshot ID (optional — defaults to latest)</label>
            <input
              id="p-snap"
              className="input mono"
              value={draft.snapshotId}
              placeholder="snap_..."
              onChange={(e) => patch({ snapshotId: e.target.value })}
            />
          </div>
        ) : null}

        {draft.action === "provision" ? (
          <ProvisionActionFields draft={draft} patch={patch} quotaErr={quotaErr} />
        ) : null}

        {draft.action === "credential" ? (
          <div className="form-row">
            <label htmlFor="p-cred-target">Credential target</label>
            <select
              id="p-cred-target"
              className="input"
              value={draft.credentialTarget}
              onChange={(e) =>
                patch({ credentialTarget: e.target.value as CredentialRotateTarget })
              }
            >
              <option value="mariadb_user_password">WordPress MariaDB (db.cnf + PHP pool)</option>
              <option value="app_postgresql_18_password">
                Modern App PostgreSQL 18 (DATABASE_URL in app.env)
              </option>
              <option value="app_mariadb_password">
                Modern App MariaDB (DATABASE_URL in app.env)
              </option>
            </select>
          </div>
        ) : null}

        {draft.action === "app" ? <AppActionFields draft={draft} patch={patch} /> : null}

        <div className="form-row" style={{ gridColumn: "1 / -1" }}>
          <label htmlFor="p-reason">Operator note (optional, stored in audit intent)</label>
          <input
            id="p-reason"
            className="input"
            value={draft.reason}
            placeholder="Why this change is needed"
            onChange={(e) => patch({ reason: e.target.value })}
          />
        </div>
      </div>
    </section>
  );
}

const actionRisk: Record<PlanAction, Risk> = {
  config: "high",
  backup: "low",
  probe: "low",
  provision: "high",
  credential: "medium",
  app: "medium",
};

/** Resolves the draft against the current data, shared by both plan pages. */
function usePlanMeta() {
  const data = useData();
  const plan = usePlanDraft();
  const { draft } = plan;
  const firstSite = data.sites[0];
  const siteId = draft.siteId || firstSite?.id || "";
  const hostname =
    data.sites.find((s) => s.id === siteId)?.domain || draft.hostname || firstSite?.domain || "";
  const hostId = hostLabel(data.source);
  const meta = useMemo(
    () => buildPlanMeta(draft, siteId, hostname, hostId, data.sites.length),
    [draft, siteId, hostname, hostId, data.sites.length],
  );
  return { ...plan, meta, siteId, hostname, hostId };
}

function MetaFacts({ meta }: { meta: ComputedPlanMeta }) {
  return (
    <PlanFacts
      risk={meta.risk}
      riskWhy={meta.riskWhy}
      everyone={meta.olsReload}
      target={meta.targetLabel}
      ifFails={meta.rollback}
    />
  );
}

export function PlanNew() {
  const { draft, patchDraft, meta, siteId, hostname } = usePlanMeta();
  const { workersErr, quotaErr } = validateDraft(draft);
  const hasValidationError = Boolean(workersErr || quotaErr);

  return (
    <Page live>
      <Crumbs items={[{ href: "/operations", label: "Operations" }, { label: "New plan" }]} />
      <SimpleHeader
        title="New plan"
        answer={
          <AnswerLine tone="ok">
            Choose what to change. You check and sign every plan on your own computer before
            anything happens.
          </AnswerLine>
        }
      />
      <PlanSteps current={1} />
      <div className="grid g-main-side">
        <div className="stack">
          <fieldset className="panel">
            <div className="panel-head">
              <legend>
                <h2>What to change</h2>
              </legend>
            </div>
            <div className="grid g2 tight">
              {planActionList.map(([id, title, detail]) => (
                <label
                  key={id}
                  className={draft.action === id ? "radio-card selected" : "radio-card"}
                >
                  <input
                    type="radio"
                    name="plan-action"
                    className="sr-only"
                    value={id}
                    checked={draft.action === id}
                    onChange={() => patchDraft({ action: id })}
                  />
                  <span className="rc-dot" aria-hidden="true" />
                  <strong>{title}</strong>
                  <span className="cap">{detail}</span>
                  <RiskWord risk={actionRisk[id]} />
                </label>
              ))}
            </div>
          </fieldset>
          <ActionInputs
            draft={draft}
            siteId={siteId}
            patch={patchDraft}
            workersErr={workersErr}
            quotaErr={quotaErr}
          />
          <div className="row end">
            <Link className="btn" to="/operations">
              Cancel
            </Link>
            {hasValidationError ? (
              <Button variant="default" disabled>
                Continue to review
              </Button>
            ) : (
              <Link
                className="btn primary"
                to="/plans/new/review"
                onClick={() => patchDraft({ siteId, hostname })}
              >
                Continue to review
                <Glyph icon={ArrowRight} />
              </Link>
            )}
          </div>
          <Link className="radio-card" to="/plans/submit">
            <strong>Already signed a plan?</strong>
            <span className="cap">Submit plan.json, grant.json, and your signature</span>
          </Link>
        </div>
        <aside className="stack">
          <section className="panel">
            <div className="panel-head">
              <h2>What this plan does</h2>
            </div>
            <p className="muted" style={{ marginBottom: 12 }}>
              {meta.summary}
            </p>
            <MetaFacts meta={meta} />
          </section>
        </aside>
      </div>
    </Page>
  );
}

export function PlanReview() {
  const navigate = useNavigate();
  const { resetDraft, meta, hostId } = usePlanMeta();
  const signCmd = `${meta.cliCommand}\n${REVIEW_AND_SIGN_STEPS}`;

  return (
    <Page live>
      <Crumbs
        items={[
          { href: "/operations", label: "Operations" },
          { href: "/plans/new", label: "New plan" },
          { label: "Review & sign" },
        ]}
      />
      <SimpleHeader
        title={`${meta.title}: ${meta.targetLabel}`}
        answer={<AnswerLine tone={riskAnswerTone(meta.risk)}>{meta.summary}</AnswerLine>}
      />
      <PlanSteps current={2} />
      <div className="stack" style={{ maxWidth: 880 }}>
        <MetaFacts meta={meta} />
        <section className="panel" aria-labelledby="sign-title">
          <div className="panel-head">
            <div className="row" style={{ gap: 8 }}>
              <Glyph icon={KeyRound} />
              <h2 id="sign-title">Check it, then sign on your computer</h2>
            </div>
            <CopyButton text={signCmd} label="Copy the plan and signing commands" />
          </div>
          <CheckBeforeSigning />
          <p className="muted" style={{ margin: "12px 0 8px" }}>
            Run these on the computer that holds your signing key (server{" "}
            <span className="mono">{hostId}</span>), then submit the signed files below:
          </p>
          <pre className="code signed-bytes">{signCmd}</pre>
          <p className="cap" style={{ marginTop: 8 }}>
            The Console never holds or creates a signing key.
          </p>
        </section>
        <SubmitSignedFilesPanel />
        <QuietDetails
          title="Details"
          summary={`${meta.changes.length} settings · downtime and data · the draft plan`}
        >
          <div className="stack">
            <TableScroll label="Planned settings">
              <table className="data">
                <thead>
                  <tr>
                    <th scope="col">Setting</th>
                    <th scope="col">Value</th>
                  </tr>
                </thead>
                <tbody>
                  {meta.changes.map(([field, val]) => (
                    <tr key={field}>
                      <td>{field}</td>
                      <td className="mono">{val}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableScroll>
            <dl className="kv">
              <dt>Action</dt>
              <dd className="mono">{meta.verb}</dd>
              <dt>Downtime</dt>
              <dd>{meta.downtime}</dd>
              <dt>Data</dt>
              <dd>{meta.dataLoss}</dd>
              <dt>Uncertain outcome</dt>
              <dd>Never retried on its own; a blocked resource needs an explicit reconcile.</dd>
            </dl>
            <pre className="code signed-bytes">{JSON.stringify(meta.draftJson, null, 2)}</pre>
          </div>
        </QuietDetails>
        <div className="row" style={{ gap: 8 }}>
          <Link className="btn" to="/plans/new">
            <Glyph icon={ArrowLeft} />
            Edit inputs
          </Link>
          <Button
            variant="destructive"
            onClick={() => {
              resetDraft();
              void navigate({ to: "/plans/new" });
            }}
          >
            Discard draft
          </Button>
        </div>
      </div>
    </Page>
  );
}
