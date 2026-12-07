// W890 (item 129): split from plan-workflow.tsx. The plan facts each action computes.
import { useMemo } from "react";
import {
  buildAppDeployCmd,
  buildConfigActivateCmd,
  buildProductBackupCaptureCmd,
  servedSiteIds,
  buildProductRestoreProbeCmd,
  buildSiteCredentialRotateCmd,
  buildSiteProvisionCmd,
} from "./cli-commands";
import { PlanFacts, type Risk } from "@/components/console/plan-parts";
import { hostLabel, useData } from "./data";
import { type PlanAction, type PlanDraft, usePlanDraft } from "./plan-draft";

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
  servedIds: string[];
  reason: string | undefined;
};

function configMeta({
  draft,
  safeSite,
  safeHost,
  hostId,
  siteCount,
  servedIds,
  reason,
}: PlanMetaInput): ComputedPlanMeta {
  const served = servedSiteIds([...servedIds, safeSite]);
  const cacheWords = { keep: "Unchanged", on: "Turned on", off: "Turned off" }[draft.pageCache];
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
      siteIds: served,
      hostId,
      pageCache: { siteId: safeSite, change: draft.pageCache },
    }),
    changes: [
      ["Target site", `${safeHost} (${safeSite})`],
      ["Page cache", cacheWords],
      ["Served sites", served.join(", ")],
      ["Affected sites", `1 changed · ${siteCount} reloaded & probed`],
    ],
    draftJson: {
      verb: "config_activate",
      host_id: hostId,
      site_ids: served,
      page_cache:
        draft.pageCache === "keep" ? undefined : { site_id: safeSite, change: draft.pageCache },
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
  servedIds: string[],
): ComputedPlanMeta {
  return metaBuilders[draft.action]({
    draft,
    safeSite: siteId || "site_id",
    safeHost: hostname || "example.test",
    hostId,
    siteCount,
    servedIds,
    reason: draft.reason.trim() || undefined,
  });
}

/** Item 181: the sites a new generation keeps serving: all but ejected and quarantined ones. */
export function servingSiteIds(sites: { id: string; servingKind: string }[]): string[] {
  return sites.filter((s) => s.servingKind !== "err" && s.servingKind !== "muted").map((s) => s.id);
}

export const actionRisk: Record<PlanAction, Risk> = {
  config: "high",
  backup: "low",
  probe: "low",
  provision: "high",
  credential: "medium",
  app: "medium",
};

/** Resolves the draft against the current data, shared by both plan pages. */
export function usePlanMeta() {
  const data = useData();
  const plan = usePlanDraft();
  const { draft } = plan;
  const firstSite = data.sites[0];
  const siteId = draft.siteId || firstSite?.id || "";
  const hostname =
    data.sites.find((s) => s.id === siteId)?.domain || draft.hostname || firstSite?.domain || "";
  const hostId = hostLabel(data.source);
  const servedIds = useMemo(() => servingSiteIds(data.sites), [data.sites]);
  const meta = useMemo(
    () => buildPlanMeta(draft, siteId, hostname, hostId, data.sites.length, servedIds),
    [draft, siteId, hostname, hostId, data.sites.length, servedIds],
  );
  return { ...plan, meta, siteId, hostname, hostId };
}

export function MetaFacts({ meta }: { meta: ComputedPlanMeta }) {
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
