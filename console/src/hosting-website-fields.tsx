// W857 (item 83): the Create Website field groups for apps, runtimes, and the summary aside.
import { Download, Globe, Layers } from "lucide-react";
import {
  type AppDatabaseEngine,
  type AppIngressEngine,
  type AppTopologyKind,
} from "./cli-commands";
import { CopyButton, Glyph } from "./ui";
import {
  APP_PRESETS,
  InlineErr,
  SignCommandPanel,
  type WebsiteErrors,
  type WebsiteFormState,
  downloadTextFile,
  websiteKinds,
} from "./hosting-website-model";

/** W897 (item 133): the app's loopback port field, with its inline error. */
function PortField({
  label,
  form,
  errs,
  patch,
}: {
  label: string;
  form: WebsiteFormState;
  errs: WebsiteErrors;
  patch: (p: Partial<WebsiteFormState>) => void;
}) {
  return (
    <div className="form-row">
      <label htmlFor="ws-port">{label}</label>
      <input
        id="ws-port"
        className="input tnum"
        type="number"
        min={1024}
        max={65535}
        value={form.port}
        aria-invalid={errs.portErr ? "true" : "false"}
        aria-describedby={errs.portErr ? "ws-port-err" : undefined}
        onChange={(e) => patch({ port: e.target.value })}
      />
      <InlineErr id="ws-port-err" message={errs.portErr} />
    </div>
  );
}

function AppPresetStrip({ patch }: { patch: (p: Partial<WebsiteFormState>) => void }) {
  return (
    <div className="form-row" style={{ gridColumn: "1 / -1" }}>
      <span className="cap">Quick-fill preset (matches packaging/rustiron-app-pack.py)</span>
      <div className="row" style={{ gap: 6, flexWrap: "wrap", marginTop: 4 }}>
        {APP_PRESETS.map((preset) => (
          <button
            key={preset.id}
            type="button"
            className="btn quiet sm"
            onClick={() => patch(preset.patch)}
          >
            {preset.label}
          </button>
        ))}
      </div>
    </div>
  );
}

function AppDualSsrFields({
  form,
  useBg,
  patch,
}: {
  form: WebsiteFormState;
  useBg: boolean;
  patch: (p: Partial<WebsiteFormState>) => void;
}) {
  return (
    <>
      <div className="form-row">
        <label htmlFor="ws-frt">Frontend SSR runtime</label>
        <select
          id="ws-frt"
          className="input"
          value={form.frontendRuntime}
          onChange={(e) => patch({ frontendRuntime: e.target.value as "node_22_v1" | "bun_1_v1" })}
        >
          <option value="bun_1_v1">Bun 1.4</option>
          <option value="node_22_v1">Node.js 22 LTS</option>
        </select>
      </div>
      <div className="form-row">
        <label htmlFor="ws-fentry">Frontend SSR entrypoint</label>
        <input
          id="ws-fentry"
          className="input mono"
          value={form.frontendEntrypoint}
          onChange={(e) => patch({ frontendEntrypoint: e.target.value })}
        />
      </div>
      <div className="form-row">
        <label htmlFor="ws-fport">Frontend SSR port (Slot A)</label>
        <input
          id="ws-fport"
          className="input tnum"
          type="number"
          min={1024}
          max={65535}
          value={form.frontendPort}
          onChange={(e) => patch({ frontendPort: e.target.value })}
        />
      </div>
      {useBg ? (
        <div className="form-row">
          <label htmlFor="ws-fstandby">Frontend standby port (Slot B)</label>
          <input
            id="ws-fstandby"
            className="input tnum"
            type="number"
            min={1024}
            max={65535}
            value={form.frontendStandbyPort}
            onChange={(e) => patch({ frontendStandbyPort: e.target.value })}
          />
        </div>
      ) : null}
    </>
  );
}

function AppBackendFields({
  form,
  errs,
  patch,
}: {
  form: WebsiteFormState;
  errs: WebsiteErrors;
  patch: (p: Partial<WebsiteFormState>) => void;
}) {
  const isCaddy = form.ingress === "caddy";
  const runtimeVal = form.runtime === "static_v1" ? "bun_1_v1" : form.runtime;
  return (
    <>
      <div className="form-row">
        <label htmlFor="ws-runtime">Backend runtime</label>
        <select
          id="ws-runtime"
          className="input"
          value={runtimeVal}
          onChange={(e) => patch({ runtime: e.target.value as "node_22_v1" | "bun_1_v1" })}
        >
          <option value="bun_1_v1">Bun 1.4 (bun_1_v1)</option>
          <option value="node_22_v1">Node.js 22 LTS (node_22_v1)</option>
        </select>
      </div>
      <div className="form-row">
        <label htmlFor="ws-database">Database engine</label>
        <select
          id="ws-database"
          className="input"
          value={form.database}
          onChange={(e) => patch({ database: e.target.value as AppDatabaseEngine })}
        >
          <option value="postgresql_18">PostgreSQL 18 (18.7+, SCRAM-SHA-256)</option>
          <option value="mariadb">MariaDB 10.11 (local 127.0.0.1:3306)</option>
          <option value="sqlite">SQLite (WAL mode in site data/)</option>
          <option value="none">None (stateless / external API)</option>
        </select>
      </div>
      <div className="form-row">
        <label htmlFor="ws-entry">Backend entrypoint</label>
        <input
          id="ws-entry"
          className="input mono"
          value={form.entrypoint}
          onChange={(e) => patch({ entrypoint: e.target.value })}
        />
      </div>
      <PortField label="Backend loopback port (Slot A)" form={form} errs={errs} patch={patch} />
      {isCaddy && form.blueGreen ? (
        <div className="form-row">
          <label htmlFor="ws-standby">Backend standby port (Slot B)</label>
          <input
            id="ws-standby"
            className="input tnum"
            type="number"
            min={1024}
            max={65535}
            value={form.standbyPort}
            onChange={(e) => patch({ standbyPort: e.target.value })}
          />
        </div>
      ) : null}
      <div className="form-row">
        <label htmlFor="ws-routes">API route prefix(es)</label>
        <input
          id="ws-routes"
          className="input mono"
          value={form.routePrefix}
          placeholder="/api/"
          onChange={(e) => patch({ routePrefix: e.target.value })}
        />
      </div>
      <div className="form-row">
        <label htmlFor="ws-ws">WebSocket prefix (optional)</label>
        <input
          id="ws-ws"
          className="input mono"
          value={form.websocketPrefix}
          placeholder="/ws/"
          onChange={(e) => patch({ websocketPrefix: e.target.value })}
        />
      </div>
      {isCaddy ? (
        <div className="form-row">
          <label htmlFor="ws-sse">SSE prefix (optional, unbuffered)</label>
          <input
            id="ws-sse"
            className="input mono"
            value={form.ssePrefix}
            placeholder="/events/"
            onChange={(e) => patch({ ssePrefix: e.target.value })}
          />
        </div>
      ) : null}
      <div className="form-row">
        <label htmlFor="ws-health">Health check path</label>
        <input
          id="ws-health"
          className="input mono"
          value={form.healthPath}
          onChange={(e) => patch({ healthPath: e.target.value })}
        />
      </div>
    </>
  );
}

function AppOptionCheckboxes({
  form,
  patch,
}: {
  form: WebsiteFormState;
  patch: (p: Partial<WebsiteFormState>) => void;
}) {
  if (form.ingress !== "caddy") return null;
  const isStatic = form.topology === "static_spa";
  const isSplit = form.topology === "fullstack_split";
  return (
    <div className="form-row" style={{ gridColumn: "1 / -1" }}>
      <div className="row" style={{ gap: 16, flexWrap: "wrap" }}>
        {!isStatic ? (
          <label className="row" style={{ gap: 6, cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={form.blueGreen}
              onChange={(e) => patch({ blueGreen: e.target.checked })}
            />
            <span>Zero-downtime blue/green cutover</span>
          </label>
        ) : null}
        {isStatic || isSplit ? (
          <label className="row" style={{ gap: 6, cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={form.spaFallback}
              onChange={(e) => patch({ spaFallback: e.target.checked })}
            />
            <span>SPA index.html fallback</span>
          </label>
        ) : null}
        {isSplit ? (
          <label className="row" style={{ gap: 6, cursor: "pointer" }}>
            <input
              type="checkbox"
              checked={form.stripApiPrefix}
              onChange={(e) => patch({ stripApiPrefix: e.target.checked })}
            />
            <span>Strip API prefix before upstream</span>
          </label>
        ) : null}
      </div>
    </div>
  );
}

function topologyPatch(form: WebsiteFormState, next: AppTopologyKind): Partial<WebsiteFormState> {
  if (next === "static_spa") {
    return {
      topology: next,
      ingress: "caddy",
      runtime: "static_v1",
      database: "none",
      blueGreen: false,
      spaFallback: true,
      frontendDir: form.frontendDir || "dist",
      healthPath: "/",
    };
  }
  const forceCaddy = next !== "backend_api";
  return {
    topology: next,
    runtime: form.runtime === "static_v1" ? "bun_1_v1" : form.runtime,
    ingress: forceCaddy ? "caddy" : form.ingress,
    routePrefix: next === "backend_api" ? "/" : "/api/",
    healthPath: next === "backend_api" ? "/healthz" : "/api/health",
  };
}

function AppFullstackFields({
  form,
  errs,
  patch,
}: {
  form: WebsiteFormState;
  errs: WebsiteErrors;
  patch: (p: Partial<WebsiteFormState>) => void;
}) {
  const isStatic = form.topology === "static_spa";
  const hasFrontendDir = isStatic || form.topology === "fullstack_split";
  return (
    <>
      <AppPresetStrip patch={patch} />
      <div className="form-row">
        <label htmlFor="ws-topology">App topology</label>
        <select
          id="ws-topology"
          className="input"
          value={form.topology}
          onChange={(e) => patch(topologyPatch(form, e.target.value as AppTopologyKind))}
        >
          <option value="fullstack_split">Full-stack split (Static SPA + API backend)</option>
          <option value="backend_api">Backend / Full-stack SSR single process</option>
          <option value="fullstack_dual_ssr">Full-stack dual SSR (SSR web + API backend)</option>
          <option value="static_spa">Static SPA (zero daemon, Caddy file server)</option>
        </select>
      </div>
      <div className="form-row">
        <label htmlFor="ws-ingress">Edge ingress</label>
        <select
          id="ws-ingress"
          className="input"
          value={form.ingress}
          disabled={form.topology !== "backend_api"}
          onChange={(e) => patch({ ingress: e.target.value as AppIngressEngine })}
        >
          <option value="caddy">Caddy (HTTP/3, zero-downtime, SPA fallback)</option>
          <option value="ols">OpenLiteSpeed (legacy v1 proxy)</option>
        </select>
      </div>
      {hasFrontendDir ? (
        <div className="form-row">
          <label htmlFor="ws-fdir">Static frontend directory (in bundle)</label>
          <input
            id="ws-fdir"
            className="input mono"
            value={form.frontendDir}
            placeholder="web"
            onChange={(e) => patch({ frontendDir: e.target.value })}
          />
        </div>
      ) : null}
      {form.topology === "fullstack_dual_ssr" ? (
        <AppDualSsrFields
          form={form}
          useBg={form.ingress === "caddy" && form.blueGreen}
          patch={patch}
        />
      ) : null}
      {!isStatic ? <AppBackendFields form={form} errs={errs} patch={patch} /> : null}
      <AppOptionCheckboxes form={form} patch={patch} />
    </>
  );
}

export function WebsiteRuntimeFields({
  form,
  errs,
  patch,
}: {
  form: WebsiteFormState;
  errs: WebsiteErrors;
  patch: (p: Partial<WebsiteFormState>) => void;
}) {
  if (form.kind === "wordpress") {
    return (
      <div className="form-row">
        <label htmlFor="ws-quota">Disk quota (MiB)</label>
        <input
          id="ws-quota"
          className="input tnum"
          type="number"
          min={256}
          max={65536}
          value={form.quotaMib}
          aria-invalid={errs.quotaErr ? "true" : "false"}
          aria-describedby={errs.quotaErr ? "ws-quota-err" : undefined}
          onChange={(e) => patch({ quotaMib: e.target.value })}
        />
        <InlineErr id="ws-quota-err" message={errs.quotaErr} />
      </div>
    );
  }
  if (form.kind === "app") {
    return <AppFullstackFields form={form} errs={errs} patch={patch} />;
  }
  return (
    <>
      <PortField label="Local loopback port (1024–65535)" form={form} errs={errs} patch={patch} />
      {form.kind !== "proxy" ? (
        <div className="form-row">
          <label htmlFor="ws-health">Health check path</label>
          <input
            id="ws-health"
            className="input mono"
            value={form.healthPath}
            onChange={(e) => patch({ healthPath: e.target.value })}
          />
        </div>
      ) : null}
    </>
  );
}

function runtimeSummaryText(form: WebsiteFormState): string {
  if (form.kind === "wordpress") return `MariaDB + LSPHP 8.4 · ${form.quotaMib} MiB quota`;
  if (form.kind !== "app") return `Loopback 127.0.0.1:${form.port} behind OpenLiteSpeed`;
  const edge = form.ingress === "caddy" ? "Caddy HTTP/3" : "OpenLiteSpeed";
  if (form.topology === "static_spa") return `Static SPA (${form.frontendDir || "dist"}) · ${edge}`;
  const dbMap: Record<AppDatabaseEngine, string> = {
    none: "No DB",
    sqlite: "SQLite WAL",
    mariadb: "MariaDB",
    postgresql_18: "PostgreSQL 18",
  };
  const bg = form.ingress === "caddy" && form.blueGreen ? ` · blue/green :${form.standbyPort}` : "";
  return `${form.topology} · ${edge} · ${dbMap[form.database]}${bg}`;
}

function summaryIngressNote(form: WebsiteFormState): string {
  if (form.kind === "app" && form.ingress === "caddy") {
    return "Confined Caddy reloads atomically without touching OpenLiteSpeed or WordPress pools.";
  }
  return "New sites stay unserved until you activate ingress configuration and issue an SSL certificate.";
}

export function WebsiteSummaryAside({
  form,
  valid,
  signCmd,
  packCmd,
  draftPayload,
}: {
  form: WebsiteFormState;
  valid: boolean;
  signCmd: string;
  packCmd: string | null;
  draftPayload: string;
}) {
  const kindTitle = websiteKinds.find(([id]) => id === form.kind)?.[1] ?? form.kind;
  const hostDisplay = form.hostname.trim() || "—";
  const accountId = form.siteId.trim() || "site";

  return (
    <aside className="stack">
      <section className="panel">
        <div className="panel-head">
          <h2>Provision summary</h2>
          <span className={valid ? "pill ok" : "pill warn"}>
            {valid ? "Ready to sign" : "Check inputs"}
          </span>
        </div>
        <ul className="list">
          <li>
            <Glyph icon={Globe} className="list-muted" />
            <span className="grow">
              <span className="t mono">{hostDisplay}</span>
              <span className="s">Account: rs_{accountId}</span>
            </span>
          </li>
          <li>
            <Glyph icon={Layers} className="list-muted" />
            <span className="grow">
              <span className="t">{kindTitle}</span>
              <span className="s">{runtimeSummaryText(form)}</span>
            </span>
          </li>
        </ul>
        <p className="cap" style={{ marginTop: 10 }}>
          {summaryIngressNote(form)}
        </p>
      </section>

      <SignCommandPanel
        title="Create & sign command"
        copyLabel="Copy create website commands"
        valid={valid}
        text={signCmd}
        extra={
          <button
            type="button"
            className="btn quiet sm"
            onClick={() =>
              downloadTextFile(
                `${accountId}-draft.json`,
                draftPayload,
                "application/json;charset=utf-8",
              )
            }
          >
            <Glyph icon={Download} />
            JSON
          </button>
        }
      />

      {packCmd && valid ? (
        <section className="panel">
          <div className="panel-head">
            <h2>Off-host release pack command</h2>
            <CopyButton text={packCmd} label="Copy app pack command" />
          </div>
          <p className="cap" style={{ marginBottom: 8 }}>
            Build locally or in CI, then pack a deterministic tarball with SHA-256 manifest before
            running <span className="mono">app-deploy</span>.
          </p>
          <pre className="code signed-bytes">{packCmd}</pre>
        </section>
      ) : null}
    </aside>
  );
}
