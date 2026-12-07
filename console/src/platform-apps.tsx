// W858 (item 83): the Apps list, an app's inspector, and the app detail tabs.
import { useFillKnown } from "./known-facts";
import { APP_TABS, type AppTab } from "./app-tabs";
import { Link } from "@/components/console/link";
import {
  ArrowLeft,
  CircleCheck,
  CircleMinus,
  CircleX,
  KeyRound,
  Layers,
  Server,
  ShieldCheck,
} from "lucide-react";
import { useState } from "react";
import { SimpleHeader } from "@/components/console/simple";
import { isRealHost, useData } from "./data";
import { type AppRecord, fixtureApps, liveApps } from "./platform-data";
import { InspectorPanel, useDrawerSelection } from "./inspector";
import {
  type BulkAction,
  BulkBar,
  PageCheck,
  RowCheck,
  type Selection,
  useSelection,
} from "@/components/console/bulk";
import {
  buildAppDeployCmd,
  buildAppLifecycleCmd,
  buildAppPackCmd,
  shellQuote,
  buildAppProvisionCmd,
} from "./cli-commands";
import {
  FilterChips,
  ListArea,
  ListControls,
  ListToolbar,
  matches,
  rowClass,
  rowLinkClass,
  SMALL_LIST,
  usePaged,
} from "@/components/console/list";
import { Crumbs, EmptyState, Glyph, Page, DataTable } from "./ui";
import { AppsAnswer } from "./platform-host";

function releasePillClass(state: AppRecord["releases"][number]["state"]) {
  if (state === "active") return "pill ok";
  if (state === "failed_compensated") return "pill err";
  return "pill";
}

function servingIcon(kind: AppRecord["servingKind"]) {
  if (kind === "ok") return CircleCheck;
  if (kind === "err") return CircleX;
  return CircleMinus;
}

type AppSort = "attention" | "name" | "kind";
/** A static app has no unit to restart, so it is never chosen for bulk restart. */
const restartable = (app: AppRecord) => app.runtimeProfile !== "static_v1";
const appHealthy = (app: AppRecord) => app.servingKind === "ok" && app.healthKind === "ok";
const appSorters: Record<AppSort, (a: AppRecord, b: AppRecord) => number> = {
  attention: (a, b) =>
    Number(appHealthy(a)) - Number(appHealthy(b)) || a.hostname.localeCompare(b.hostname),
  name: (a, b) => a.hostname.localeCompare(b.hostname),
  kind: (a, b) => a.kind.localeCompare(b.kind) || a.hostname.localeCompare(b.hostname),
};

/** Restart several apps: one signed `app-lifecycle` plan per app (item 64). */
const appBulkActions: BulkAction[] = [
  {
    label: "Restart",
    question: (n) => `Restart ${n} ${n === 1 ? "app" : "apps"}?`,
    command: (siteId) => buildAppLifecycleCmd({ siteId, action: "restart" }),
  },
];

const dbEngineLabels: Record<AppRecord["database"], string> = {
  none: "None",
  sqlite: "SQLite (WAL)",
  mariadb: "MariaDB 10.11",
  postgresql_18: "PostgreSQL 18",
};

function appFilterMatch(app: AppRecord, filter: "all" | "attention" | "running"): boolean {
  if (filter === "all") return true;
  return filter === "attention" ? !appHealthy(app) : appHealthy(app);
}

/** The app's one word: Running, or what is wrong. */
function appWord(app: AppRecord): { word: string; tone: string } {
  if (appHealthy(app)) return { word: "Running", tone: "ok" };
  if (app.servingKind === "ok") return { word: app.health, tone: app.healthKind };
  return { word: app.serving, tone: app.servingKind };
}

function AppRow({
  app,
  selection,
  open,
  onInspect,
}: {
  app: AppRecord;
  selection: Selection | null;
  open: boolean;
  onInspect: () => void;
}) {
  const word = appWord(app);
  return (
    <li className={rowClass}>
      {selection && restartable(app) ? (
        <RowCheck selection={selection} id={app.siteId} label={app.hostname} />
      ) : selection ? (
        <span className="size-8 shrink-0" />
      ) : null}
      <div className="min-w-0 flex-1">
        <Link
          className={rowLinkClass}
          to="/apps/$appId"
          params={{ appId: app.id }}
          translate="no"
          data-morph={`/apps/${app.id}`}
        >
          {app.hostname}
        </Link>
        <p className="truncate text-sm text-muted-foreground">
          {app.kind} · release <span className="mono">{app.currentRelease}</span>
        </p>
      </div>
      <span className="flex justify-end sm:w-44">
        <span className={`pill ${word.tone}`}>
          <Glyph icon={servingIcon(appHealthy(app) ? "ok" : app.servingKind)} />
          {word.word}
        </span>
      </span>
      <button
        type="button"
        className="btn quiet sm relative z-10"
        aria-expanded={open}
        aria-label={`${open ? "Close" : "Inspect"} ${app.hostname}`}
        onClick={onInspect}
      >
        {open ? "Close" : "Inspect"}
      </button>
    </li>
  );
}

function AppList({
  apps,
  selectedId,
  onSelect,
}: {
  apps: AppRecord[];
  selectedId: string | null;
  onSelect: (id: string) => void;
}) {
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<"all" | "attention" | "running">("all");
  const [sort, setSort] = useState<AppSort>("attention");
  const selection = useSelection();
  const attention = apps.filter((app) => !appHealthy(app)).length;
  const visible = apps
    .filter((app) => matches(query, app.hostname, app.kind))
    .filter((app) => appFilterMatch(app, filter))
    .sort(appSorters[sort]);
  const paged = usePaged(visible, `${query}|${filter}|${sort}|${apps.length}`);
  const bulk = apps.filter(restartable).length > 1;
  return (
    <div className="flex flex-col gap-4">
      {apps.length <= SMALL_LIST ? null : (
        <ListToolbar
          filters={
            <FilterChips
              label="Show"
              value={filter}
              onChange={setFilter}
              options={[
                { value: "all", label: "All", count: apps.length },
                { value: "attention", label: "Needs a look", count: attention },
                { value: "running", label: "Running", count: apps.length - attention },
              ]}
            />
          }
        >
          <ListControls
            count={apps.length}
            searchLabel="Find an app"
            query={query}
            onQuery={setQuery}
            sort={sort}
            onSort={setSort}
            sorts={[
              { value: "attention", label: "Needs a look first" },
              { value: "name", label: "Name A–Z" },
              { value: "kind", label: "Kind of app" },
            ]}
          />
        </ListToolbar>
      )}
      <ListArea
        label="Apps"
        noun="apps"
        total={apps.length}
        paged={paged}
        onReset={() => {
          setQuery("");
          setFilter("all");
        }}
        top={
          bulk ? (
            <PageCheck
              selection={selection}
              pageCount={paged.pageCount}
              pageIds={paged.rows.filter(restartable).map((app) => app.siteId)}
              noun="apps"
            />
          ) : null
        }
        bottom={
          <BulkBar
            selection={selection}
            matchingIds={visible.filter(restartable).map((app) => app.siteId)}
            nameOf={(id) => apps.find((app) => app.siteId === id)?.hostname ?? id}
            noun="apps"
            one="app"
            actions={appBulkActions}
          />
        }
      >
        {paged.rows.map((app) => (
          <AppRow
            key={app.id}
            app={app}
            selection={bulk ? selection : null}
            open={selectedId === app.id}
            onInspect={() => onSelect(app.id)}
          />
        ))}
      </ListArea>
    </div>
  );
}

function AppInspector({ selected, onClose }: { selected: AppRecord; onClose: () => void }) {
  return (
    <InspectorPanel
      ariaLabel="App details"
      title={selected.hostname}
      subtitle={`${selected.runtimeProfile} · ${selected.account}`}
      monoTitle
      closeLabel="Close app details"
      onClose={onClose}
    >
      {selected.failedReleaseNote ? (
        <div className="attention err" role="status">
          <Glyph icon={CircleX} />
          <div className="att-body">
            <strong>Automatic rollback preserved serving.</strong> {selected.failedReleaseNote}
          </div>
        </div>
      ) : null}
      <dl className="kv">
        <dt>Runtime</dt>
        <dd>{selected.runtime}</dd>
        <dt>Edge ingress</dt>
        <dd>
          {selected.ingress} · <span className="mono">{selected.topology}</span>
        </dd>
        <dt>Database</dt>
        <dd>{dbEngineLabels[selected.database]}</dd>
        {selected.blueGreen ? (
          <>
            <dt>Blue/Green slot</dt>
            <dd className="mono">
              active slot {selected.blueGreen.activeSlot.toUpperCase()} · standby 127.0.0.1:
              {selected.blueGreen.standbyPort}
            </dd>
          </>
        ) : null}
        <dt>Systemd unit</dt>
        <dd className="mono">{selected.unit}</dd>
        <dt>Worker unit</dt>
        <dd className="mono">{selected.workerUnit ?? "None"}</dd>
        <dt>WebSocket</dt>
        <dd className="mono">{selected.websocketPrefix ?? "Disabled"}</dd>
        <dt>Limits</dt>
        <dd>{selected.limits}</dd>
        <dt>Secrets (0400)</dt>
        <dd>
          {selected.envKeys.length} declared key names ({selected.envKeys.join(", ") || "none"});
          values never enter plans or browser
        </dd>
        <dt>App backup</dt>
        <dd>{selected.sqliteBackup}</dd>
      </dl>
      <div className="insp-actions">
        <Link className="btn sm" to="/apps/$appId" params={{ appId: selected.id }}>
          Open app record
        </Link>
        <Link className="btn quiet sm" to="/recovery">
          Recovery evidence
        </Link>
      </div>
    </InspectorPanel>
  );
}

export function AppsPage() {
  const data = useData();
  const isLive = isRealHost(data.source);
  const observedApps = data.observation ? liveApps(data.observation) : [];
  const allApps: AppRecord[] = isLive ? observedApps : fixtureApps;
  const apps = allApps;
  const [selectedId, setSelectedId] = useDrawerSelection<string>();
  const selected = apps.find((a) => a.id === selectedId) ?? null;
  const fill = useFillKnown();

  return (
    <Page live>
      <Crumbs items={[{ href: "/", label: "Overview" }, { label: "Apps" }]} />
      <div className="page-head">
        <SimpleHeader
          title="Apps"
          answer={<AppsAnswer apps={allApps} loading={data.source.kind === "loading"} />}
        />
        <Link className="btn primary sm" to="/sites/new">
          Deploy app
        </Link>
      </div>
      {isLive && allApps.length === 0 ? (
        <EmptyState
          icon={Layers}
          title="No modern apps deployed on this host yet"
          description="Live mode never shows mock apps. Provision a Node.js 22, Bun 1.4, or EmDash 1.6.0 app with a signed plan and it will appear here automatically."
          command={fill(
            buildAppProvisionCmd({
              siteId: "app1",
              hostname: "app.example.test",
              runtime: "node_22_v1",
              port: 3210,
            }),
          )}
          action={
            <>
              <Link className="btn primary sm" to="/plans/new">
                Create app plan
              </Link>
              <Link
                className="btn quiet sm"
                to="/help/$slug"
                params={{ slug: "modern-apps-and-emdash" }}
              >
                Apps &amp; EmDash guide
              </Link>
            </>
          }
        />
      ) : (
        <>
          <AppList
            apps={apps}
            selectedId={selected?.id ?? null}
            onSelect={(id) => setSelectedId((cur) => (cur === id ? null : id))}
          />
          {selected ? (
            <AppInspector selected={selected} onClose={() => setSelectedId(null)} />
          ) : null}
        </>
      )}
    </Page>
  );
}

function AppOverviewTab({ app }: { app: AppRecord }) {
  return (
    <>
      <section className="grid g4" aria-label="App summary">
        <article className="panel metric">
          <div className="m-head">
            <Glyph icon={ShieldCheck} /> Health
          </div>
          <div className="m-val" style={{ fontSize: 22 }}>
            {app.health}
          </div>
          <div className="m-detail mono">
            127.0.0.1:{app.port}
            {app.healthPath}
          </div>
        </article>
        <article className="panel metric">
          <div className="m-head">
            <Glyph icon={Layers} /> Active release
          </div>
          <div className="m-val mono" style={{ fontSize: 20 }}>
            {app.currentRelease}
          </div>
          <div className="m-detail">Read-only tree under releases/</div>
        </article>
        <article className="panel metric">
          <div className="m-head">
            <Glyph icon={Server} /> Isolation
          </div>
          <div className="m-val" style={{ fontSize: 20 }}>
            {app.account}
          </div>
          <div className="m-detail">{app.limits}</div>
        </article>
        <article className="panel metric">
          <div className="m-head">
            <Glyph icon={KeyRound} /> Scoped secrets
          </div>
          <div className="m-val" style={{ fontSize: 22 }}>
            {app.envKeys.length} keys
          </div>
          <div className="m-detail">0400 private/app.env · values never shown</div>
        </article>
      </section>
      <section className="grid g2">
        <article className="panel">
          <div className="panel-head">
            <h2>Runtime, ingress &amp; database</h2>
          </div>
          <dl className="kv">
            <dt>Profile</dt>
            <dd className="mono">
              {app.runtimeProfile} · {app.topology}
            </dd>
            <dt>Edge ingress</dt>
            <dd>{app.ingress}</dd>
            <dt>Database engine</dt>
            <dd>{dbEngineLabels[app.database]}</dd>
            <dt>Unit</dt>
            <dd className="mono">{app.unit}</dd>
            <dt>Companion worker</dt>
            <dd className="mono">{app.workerUnit ?? "None"}</dd>
            <dt>Proxy target</dt>
            <dd className="mono">
              {app.port > 0 ? `http://127.0.0.1:${app.port}` : "Static root served by Caddy"}
              {app.blueGreen
                ? ` (slot ${app.blueGreen.activeSlot.toUpperCase()} · standby :${app.blueGreen.standbyPort})`
                : ""}
            </dd>
            <dt>WebSocket prefix</dt>
            <dd className="mono">{app.websocketPrefix ?? "Disabled"}</dd>
            <dt>Backup status</dt>
            <dd>{app.sqliteBackup}</dd>
          </dl>
        </article>
        <article className="panel">
          <div className="panel-head">
            <h2>Recent releases</h2>
          </div>
          <ul className="list">
            {app.releases.map((rel) => (
              <li key={rel.releaseId}>
                <span className="grow">
                  <span className="t mono">{rel.releaseId}</span>
                  <span className="s">
                    {rel.version} · {rel.when}
                  </span>
                </span>
                <span className={releasePillClass(rel.state)}>{rel.state}</span>
              </li>
            ))}
          </ul>
        </article>
      </section>
    </>
  );
}

function AppDeploymentsTab({ app }: { app: AppRecord }) {
  return (
    <div className="panel flush">
      <DataTable
        label="App release history"
        columns={["Release ID", "Version", "Migration", "State", "When", "Outcome"]}
      >
        {app.releases.map((rel) => (
          <tr key={rel.releaseId}>
            <td className="mono">{rel.releaseId}</td>
            <td>{rel.version}</td>
            <td className="mono">{rel.migration ?? "—"}</td>
            <td>
              <span className={releasePillClass(rel.state)}>{rel.state}</span>
            </td>
            <td>{rel.when}</td>
            <td>{rel.note}</td>
          </tr>
        ))}
      </DataTable>
    </div>
  );
}

function AppConfigTab({ app }: { app: AppRecord }) {
  const fill = useFillKnown();
  const releaseId = "<release_id>";
  const packCommand = buildAppPackCmd({
    siteId: app.siteId,
    releaseId,
    topology: app.topology,
    runtime: app.runtimeProfile,
    database: app.database,
    healthPath: app.healthPath,
    entrypoint: "<backend_entrypoint>",
    frontendRuntime: "<frontend_runtime>",
    frontendEntrypoint: "<frontend_entrypoint>",
    blueGreen: Boolean(app.blueGreen),
  });
  return (
    <section className="grid g2">
      <article className="panel">
        <div className="panel-head">
          <h2>Declared environment key names</h2>
        </div>
        <p className="muted" style={{ marginBottom: 12 }}>
          Only key names are signed in plans. Secret values live strictly in{" "}
          <span className="mono">/srv/sites/{app.account}/private/app.env</span> (mode 0400, loaded
          in-process) and are never readable by the console or coordinator.
        </p>
        <ul className="list">
          {app.envKeys.map((key) => (
            <li key={key}>
              <span className="mono grow">{key}</span>
              <span className="owner-badge host">0400 value hidden</span>
            </li>
          ))}
        </ul>
      </article>
      <article className="panel">
        <div className="panel-head">
          <h2>CLI deploy and lifecycle workflow</h2>
        </div>
        <pre className="code signed-bytes" translate="no">
          {fill(
            app.kind === "EmDash CMS"
              ? `# Choose a new release ID and package the EmDash release off-host
target/product-staging/release/rustiron-host emdash-recipe package-release --src ./app --out ./out --release-id ${shellQuote(releaseId)} --entrypoint dist/server/entry.mjs
# Draft a deployment plan with the digests, file count, and total bytes from release-meta.json
# For an upgrade that runs a migration, follow the EmDash upgrade runbook
${buildAppDeployCmd({
  siteId: app.siteId,
  releaseId,
  runtime: app.runtimeProfile,
  healthPath: app.healthPath,
})}`
              : `# Fill in the placeholders and pack the release off-host
${packCommand}
# Use deploy_plan_command from release-meta.json and set the plan validity window`,
          )}
        </pre>
      </article>
    </section>
  );
}

const appTabLabels: Record<AppTab, string> = {
  overview: "Overview",
  deployments: "Deployments",
  config: "Configuration & secrets",
};

/** W684: the tab lives in the URL (`?tab=`), like the other section navs, so it survives reload. */
export function AppDetailPage({ appId, tab }: { appId: string; tab: AppTab }) {
  const data = useData();
  const isLive = isRealHost(data.source);
  const observedApps = data.observation ? liveApps(data.observation) : [];
  const app = isLive
    ? (observedApps.find((item) => item.id === appId) ?? null)
    : (fixtureApps.find((item) => item.id === appId) ?? null);
  if (!app) {
    return (
      <Page live>
        <Crumbs
          items={[
            { href: "/", label: "Overview" },
            { href: "/apps", label: "Apps" },
            { label: appId },
          ]}
        />
        <div className="page-head">
          <div>
            <h1 className="mono">{appId}</h1>
            <p className="sub">
              This app ID is not present in the {isLive ? "live host observation" : "sample data"}.
            </p>
          </div>
          <Link className="btn sm" to="/apps">
            <Glyph icon={ArrowLeft} />
            All apps
          </Link>
        </div>
        <EmptyState
          icon={Layers}
          title="App not found on this host"
          description="Live mode never substitutes mock app records. Provision the app or check the site ID on the Apps page."
          action={
            <Link className="btn primary sm" to="/plans/new">
              Create app plan
            </Link>
          }
        />
      </Page>
    );
  }

  return (
    <Page live>
      <Crumbs
        items={[
          { href: "/", label: "Overview" },
          { href: "/apps", label: "Apps" },
          { label: app.hostname },
        ]}
      />
      <div className="page-head">
        <div>
          <div className="row" style={{ gap: 10 }}>
            <h1 className="mono" data-morph={`/apps/${app.id}`}>
              {app.hostname}
            </h1>
            <span className={`pill ${app.servingKind}`}>{app.serving}</span>
            <span className="rm-tag">{app.kind}</span>
          </div>
          <p className="sub">
            {app.runtime} · current release <span className="mono">{app.currentRelease}</span> ·
            read-only inspection. Changes require a signed offline plan (
            <span className="mono">rustiron plan create app-deploy</span>).
          </p>
        </div>
        <Link className="btn sm" to="/apps">
          <Glyph icon={ArrowLeft} />
          All apps
        </Link>
      </div>

      <nav className="host-tabs" aria-label="App sections">
        {APP_TABS.map((key) => (
          <Link
            key={key}
            to="/apps/$appId"
            params={{ appId }}
            search={key === "overview" ? {} : { tab: key }}
            aria-current={tab === key ? "page" : undefined}
          >
            {appTabLabels[key]}
          </Link>
        ))}
      </nav>

      {tab === "overview" ? <AppOverviewTab app={app} /> : null}
      {tab === "deployments" ? <AppDeploymentsTab app={app} /> : null}
      {tab === "config" ? <AppConfigTab app={app} /> : null}
    </Page>
  );
}
