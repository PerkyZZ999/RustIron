// W890 (item 129): split from host-pages.tsx. Host services.
import { AnswerLine, QuietDetails, SimpleHeader, type Tone } from "@/components/console/simple";
import { Link } from "@/components/console/link";
import {
  CircleCheck,
  CircleDashed,
  CircleMinus,
  CircleX,
  ClockAlert,
  RefreshCw,
  Search,
  Server,
} from "lucide-react";
import { useState } from "react";
import { hostLabel, useData } from "./data";
import { InspectorPanel, useDrawerSelection } from "./inspector";
import { serviceFactLines } from "./live";
import { type HostService, type ServiceState } from "./fixture";
import { Crumbs, Glyph, Page, TableScroll } from "./ui";
import { SourceNote } from "./page-parts";
import { hostSubtitle } from "./host-overview";

function serviceStateClass(state: ServiceState) {
  if (state === "Not checked") return "state unknown";
  if (state === "Stale" || state === "Starting") return "state warn";
  if (state === "Failed") return "state err";
  if (state === "Stopped") return "state notrun";
  return "state ok";
}

function serviceStateIcon(state: ServiceState) {
  if (state === "Not checked") return CircleDashed;
  if (state === "Stale" || state === "Starting") return ClockAlert;
  if (state === "Failed") return CircleX;
  if (state === "Stopped") return CircleMinus;
  return CircleCheck;
}

function ServiceFactLines({ data }: { data: ReturnType<typeof useData> }) {
  return serviceFactLines(data.machine, data.observation?.sites).map((line) => (
    <p key={line} className="cap">
      {line}
    </p>
  ));
}

/** W788 (v0.3 item 58): "Is everything running?" in one sentence. */
function servicesAnswer(services: HostService[]): { tone: Tone; text: string } {
  if (services.length === 0) return { tone: "unknown", text: "No services observed yet." };
  const attention = services.filter((s) => s.state !== "Running" && s.state !== "Synced");
  if (attention.length === 0) {
    return { tone: "ok", text: `All ${services.length} services are running.` };
  }
  const failed = attention.some((s) => s.state === "Failed");
  const names = attention.map((s) => s.name).join(", ");
  return {
    tone: failed ? "err" : "warn",
    text: `${attention.length} of ${services.length} services need a look: ${names}.`,
  };
}

function ServiceHostFacts({ data }: { data: ReturnType<typeof useData> }) {
  const hostId = hostLabel(data.source);
  const answer =
    data.source.kind === "loading"
      ? { tone: "unknown" as const, text: "Checking this server…" }
      : servicesAnswer(data.services);
  return (
    <div className="page-head">
      <div className="flex min-w-0 flex-col gap-3">
        <SimpleHeader
          title="Services"
          answer={<AnswerLine tone={answer.tone}>{answer.text}</AnswerLine>}
        />
        <QuietDetails summary="What this page watches and how the server was observed">
          <p className="cap">
            Supported host profile services and their observed state. Restart and configuration
            changes require a reviewed plan.
          </p>
          <ServiceFactLines data={data} />
        </QuietDetails>
      </div>
      <div className="host-ctx">
        <div className="hc-id">
          <Glyph icon={Server} />
          <div>
            <strong>{hostId}</strong>
            <small>{hostSubtitle(data.machine, data.source)}</small>
          </div>
        </div>
      </div>
    </div>
  );
}

function matchingServices(services: HostService[], query: string, stateFilter: string) {
  const needle = query.trim().toLowerCase();
  return services.filter((service) => {
    const matchesState = stateFilter === "All states" || service.state === stateFilter;
    const haystack = `${service.name} ${service.unit} ${service.role}`.toLowerCase();
    return matchesState && (needle === "" || haystack.includes(needle));
  });
}

function UnitSelinux({ context }: { context: string | null | undefined }) {
  if (context === undefined) return null;
  return (
    <>
      <dt>SELinux</dt>
      <dd>{context ? <code translate="no">{context}</code> : "No process label"}</dd>
    </>
  );
}

function ObservedServiceFacts({ service }: { service: HostService }) {
  return (
    <dl className="kv">
      <dt>Unit</dt>
      <dd>
        <code translate="no">{service.unit}</code>
      </dd>
      <dt>Role</dt>
      <dd>{service.role}</dd>
      <dt>Since</dt>
      <dd>{service.since}</dd>
      <dt>Management</dt>
      <dd>{service.management}</dd>
      <UnitSelinux context={service.selinux} />
    </dl>
  );
}

export function HostServices() {
  const data = useData();
  const hostServices = data.services;
  const [query, setQuery] = useState("");
  const [stateFilter, setStateFilter] = useState("All states");
  const [selectedName, setSelectedName] = useDrawerSelection<string>();
  const visible = matchingServices(hostServices, query, stateFilter);
  const selected = visible.find((service) => service.name === selectedName) ?? null;

  return (
    <Page live>
      <Crumbs items={[{ href: "/", label: "Overview" }, { label: "Services" }]} />
      <ServiceHostFacts data={data} />
      <section className="panel flush" aria-label="Services table">
        <div className="toolbar">
          <label className="input search-input">
            <Glyph icon={Search} />
            <input
              aria-label="Filter services"
              placeholder="Filter services"
              autoComplete="off"
              spellCheck={false}
              value={query}
              onChange={(event) => setQuery(event.target.value)}
            />
          </label>
          <label className="field">
            State
            <select
              className="input"
              value={stateFilter}
              onChange={(event) => setStateFilter(event.target.value)}
            >
              <option>All states</option>
              <option>Running</option>
              <option>Synced</option>
              <option>Not checked</option>
              <option>Stale</option>
              <option>Starting</option>
              <option>Stopped</option>
              <option>Failed</option>
            </select>
          </label>
          <span className="muted" style={{ marginLeft: "auto", fontSize: 13 }}>
            {visible.length === hostServices.length
              ? `${hostServices.length} services`
              : `${visible.length} of ${hostServices.length} services`}{" "}
            · <SourceNote />
          </span>
        </div>
        <TableScroll label="Services">
          <table className="data">
            <thead>
              <tr>
                <th>Service</th>
                <th>Role</th>
                <th>State</th>
                <th>Since</th>
                <th>Management</th>
              </tr>
            </thead>
            <tbody>
              {visible.length === 0 ? (
                <tr>
                  <td colSpan={5}>No services match this filter.</td>
                </tr>
              ) : (
                visible.map((service) => (
                  <tr
                    key={service.name}
                    className={selected?.name === service.name ? "selected" : undefined}
                  >
                    <td className="primary-cell">
                      <button
                        type="button"
                        aria-pressed={selected?.name === service.name}
                        onClick={() =>
                          setSelectedName((cur) => (cur === service.name ? null : service.name))
                        }
                      >
                        {service.name}
                      </button>
                      <small className="mono" translate="no">
                        {service.unit}
                      </small>
                    </td>
                    <td>{service.role}</td>
                    <td>
                      <span className={serviceStateClass(service.state)}>
                        <Glyph icon={serviceStateIcon(service.state)} />
                        {service.state}
                      </span>
                    </td>
                    <td className="muted">{service.since}</td>
                    <td>{service.management}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </TableScroll>
      </section>
      {data.source.kind === "live" ? null : <FirewallNotCheckedNote />}
      {selected ? (
        <InspectorPanel
          ariaLabel="Selected service"
          title={selected.name}
          subtitle={selected.unit}
          closeLabel="Close service details"
          onClose={() => setSelectedName(null)}
        >
          <div className="row" style={{ gap: 8 }}>
            <span className={serviceStateClass(selected.state)}>
              <Glyph icon={serviceStateIcon(selected.state)} />
              {selected.state}
            </span>
            <span className="cap">{selected.role}</span>
          </div>
          {selected.name === "OpenLiteSpeed 1.9.3" ? (
            <FixtureOlsFacts />
          ) : (
            <ObservedServiceFacts service={selected} />
          )}
          {selected.name === "OpenLiteSpeed 1.9.3" ? <FixtureOlsEvents /> : null}
        </InspectorPanel>
      ) : null}
    </Page>
  );
}

/** Why the fixture firewall reads Not checked. */
function FirewallNotCheckedNote() {
  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Why “Not checked”?</h2>
      </div>
      <p className="muted">
        The observer runs unprivileged and cannot read firewalld state on this profile. It reports
        Not checked rather than assuming the firewall is active.
      </p>
      <p style={{ marginTop: 8 }}>
        <Link to="/help/$slug" params={{ slug: "security-and-diagnoses" }}>
          Read the observer permissions runbook
        </Link>
      </p>
    </section>
  );
}

/** The fixture OpenLiteSpeed service facts. */
function FixtureOlsFacts() {
  return (
    <dl className="kv">
      <dt>Unit</dt>
      <dd>
        <code translate="no">lshttpd.service</code>
      </dd>
      <dt>Listeners</dt>
      <dd>:80, :443</dd>
      <dt>Workers</dt>
      <dd>2 · user nobody</dd>
      <dt>Config generation</dt>
      <dd>
        41 active · 42{" "}
        <Link to="/operations/$operationId" params={{ operationId: "op_7Q2KX9" }}>
          uncertain
        </Link>
      </dd>
      <dt>Last restart</dt>
      <dd>16:07 UTC by op_7Q2KX9</dd>
      <dt>Observed</dt>
      <dd>16:42 UTC · 38 s ago</dd>
    </dl>
  );
}

/** The fixture OpenLiteSpeed recent events. */
function FixtureOlsEvents() {
  return (
    <div className="stack">
      <h3 style={{ fontSize: 14, fontWeight: 600 }}>Recent events</h3>
      <ul className="list">
        <li>
          <Glyph className="list-muted" icon={RefreshCw} />
          <span className="grow">
            <span className="t">Graceful restart</span>
            <span className="s">op_7Q2KX9 · config activation</span>
          </span>
          <span className="r">16:07</span>
        </li>
        <li>
          <Glyph className="list-ok" icon={CircleCheck} />
          <span className="grow">
            <span className="t">Health probe passed</span>
            <span className="s">6 of 8 sites answered</span>
          </span>
          <span className="r">16:08</span>
        </li>
        <li>
          <Glyph className="list-muted" icon={RefreshCw} />
          <span className="grow">
            <span className="t">Graceful restart</span>
            <span className="s">op_4MN2P1 · config activation</span>
          </span>
          <span className="r">Tue</span>
        </li>
      </ul>
    </div>
  );
}
