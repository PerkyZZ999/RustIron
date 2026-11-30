// W890 (item 129): split from plan-workflow.tsx. The draft's form fields.
import { AlertCircle, Check } from "lucide-react";
import { type AppRuntimeProfile, type CredentialRotateTarget } from "./cli-commands";
import { useData } from "./data";
import { Glyph } from "./ui";
import { type PlanDraft } from "./plan-draft";

export function PlanSteps({ current }: { current: 1 | 2 | 3 }) {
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

export function validateDraft(draft: PlanDraft): {
  workersErr: string | null;
  quotaErr: string | null;
} {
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

export function ActionInputs({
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
