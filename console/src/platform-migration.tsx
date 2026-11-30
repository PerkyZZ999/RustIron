// W858 (item 83): the Migration page and its inspector.
import { Link } from "@/components/console/link";
import { CircleX, Server } from "lucide-react";
import { SimpleHeader } from "@/components/console/simple";
import { MigrationWizardsPanel } from "./backup-migration-wizards";
import { isRealHost, useData } from "./data";
import { fixtureMigrations, liveMigrations, type MigrationRecord } from "./platform-data";
import { InspectorPanel, useDrawerSelection } from "./inspector";
import { Crumbs, EmptyState, Glyph, Page, TableScroll } from "./ui";
import { MigrationAnswer } from "./platform-host";

function migrationStatePill(state: MigrationRecord["importState"]) {
  if (state === "ok") return "pill ok";
  if (state === "fail") return "pill err";
  return "pill";
}

function factSourceBadge(source: MigrationRecord["facts"][number]["source"]) {
  if (source === "observed") return "owner-badge";
  if (source === "declared") return "owner-badge host";
  return "pill";
}

function MigrationInspector({
  selected,
  onClose,
}: {
  selected: MigrationRecord;
  onClose: () => void;
}) {
  return (
    <InspectorPanel
      ariaLabel="Migration details"
      title={selected.id}
      subtitle={selected.kind}
      monoTitle
      closeLabel="Close migration details"
      onClose={onClose}
    >
      {selected.refusals.length > 0 ? (
        <div className="attention err" role="status">
          <Glyph icon={CircleX} />
          <div className="att-body">
            <strong>Import blocked by {selected.refusals.length} refusals</strong>
            {selected.refusals.map((r) => (
              <div key={r.code} style={{ marginTop: 4 }}>
                <span className="mono">{r.code}</span> · {r.detail}
              </div>
            ))}
          </div>
        </div>
      ) : null}
      <p className="muted">{selected.note}</p>
      <div>
        <h3 style={{ fontSize: 13, marginBottom: 8 }}>Facts by provenance</h3>
        <ul className="list">
          {selected.facts.map((fact) => (
            <li key={fact.name}>
              <span className="grow">{fact.name}</span>
              <span className={factSourceBadge(fact.source)}>{fact.source}</span>
            </li>
          ))}
        </ul>
      </div>
      <div className="insp-actions">
        {selected.kind.includes("EmDash") ? (
          <Link
            className="btn sm"
            to="/migration/emdash/$migrationId"
            params={{ migrationId: selected.id }}
          >
            Open WXR parity report
          </Link>
        ) : null}
        <Link className="btn quiet sm" to="/help/$slug" params={{ slug: "migrations" }}>
          Migration &amp; EmDash guide
        </Link>
      </div>
    </InspectorPanel>
  );
}

function MigrationTable({
  migrations,
  selectedId,
  onSelect,
}: {
  migrations: MigrationRecord[];
  selectedId: string | null;
  onSelect: (id: string) => void;
}) {
  return (
    <div className="panel flush">
      <TableScroll label="Recorded migration rehearsals">
        <table className="data">
          <thead>
            <tr>
              <th>Rehearsal</th>
              <th>Path</th>
              <th>Target</th>
              <th>Dry run</th>
              <th>Import</th>
              <th>Post-step</th>
            </tr>
          </thead>
          <tbody>
            {migrations.map((mig) => (
              <tr key={mig.id} className={selectedId === mig.id ? "selected" : undefined}>
                <td>
                  <button type="button" className="row-btn" onClick={() => onSelect(mig.id)}>
                    {mig.id}
                  </button>
                  <div className="cap">{mig.source}</div>
                </td>
                <td>{mig.kind}</td>
                <td className="mono">{mig.targetHostname}</td>
                <td>
                  <span className={mig.dryRunState === "ok" ? "pill ok" : "pill err"}>
                    {mig.dryRunLabel}
                  </span>
                </td>
                <td>
                  <span className={migrationStatePill(mig.importState)}>{mig.importLabel}</span>
                </td>
                <td>{mig.scrubLabel}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableScroll>
    </div>
  );
}

export function MigrationPage() {
  const data = useData();
  const isLive = isRealHost(data.source);
  const migrations: MigrationRecord[] = isLive
    ? data.observation
      ? liveMigrations(data.observation)
      : []
    : fixtureMigrations;
  const [selectedId, setSelectedId] = useDrawerSelection<string>();
  const selected = migrations.find((m) => m.id === selectedId) ?? null;

  return (
    <Page live>
      <Crumbs items={[{ href: "/", label: "Overview" }, { label: "Migration" }]} />
      <div className="page-head">
        <SimpleHeader
          title="Migration"
          answer={
            <MigrationAnswer migrations={migrations} loading={data.source.kind === "loading"} />
          }
        />
        <Link className="btn sm" to="/help/$slug" params={{ slug: "migrations" }}>
          Migration guide
        </Link>
      </div>

      <MigrationWizardsPanel />

      <section className="panel" aria-label="How a migration works">
        <ol className="step-rail">
          <li>
            <span className="step-num ok">1</span>
            <span>Export & capture media offline</span>
          </li>
          <li className="muted" aria-hidden="true">
            →
          </li>
          <li>
            <span className="step-num ok">2</span>
            <span>Inventory worker + live target observation</span>
          </li>
          <li className="muted" aria-hidden="true">
            →
          </li>
          <li>
            <span className="step-num ok">3</span>
            <span>Signed OperatorDeclaration (SSHSIG)</span>
          </li>
          <li className="muted" aria-hidden="true">
            →
          </li>
          <li>
            <span className="step-num">4</span>
            <span>Review dry run & refusals</span>
          </li>
          <li className="muted" aria-hidden="true">
            →
          </li>
          <li>
            <span className="step-num">5</span>
            <span>Import, verify parity, scrub leftovers</span>
          </li>
        </ol>
      </section>

      {isLive && migrations.length === 0 ? (
        <EmptyState
          icon={Server}
          title="No migration or import operations recorded on this host yet"
          description="Live mode never shows mock migration rows. Run an offline CyberPanel dry run (rustiron-plan migrate) or WordPress-to-EmDash WXR rehearsal (packaging/wordpress-to-emdash.py), then import via a signed plan."
          command="rustiron-plan migrate --inventory ./inv.json --target-observation ./obs.json --declaration ./decl.json --declaration-sig ./decl.json.sig"
          action={
            <>
              <Link className="btn primary sm" to="/plans/new">
                Prepare plan
              </Link>
              <Link className="btn quiet sm" to="/help/$slug" params={{ slug: "migrations" }}>
                Migration guide
              </Link>
            </>
          }
        />
      ) : (
        <>
          <MigrationTable
            migrations={migrations}
            selectedId={selected?.id ?? null}
            onSelect={(id) => setSelectedId((cur) => (cur === id ? null : id))}
          />
          {selected ? (
            <MigrationInspector selected={selected} onClose={() => setSelectedId(null)} />
          ) : null}
        </>
      )}
    </Page>
  );
}
