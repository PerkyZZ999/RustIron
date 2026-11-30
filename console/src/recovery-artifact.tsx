// W890 (item 129): split from recovery-pages.tsx. A snapshot artifact.
import { Button } from "@/components/ui/button";
import { Link } from "@/components/console/link";
import { Download, CircleCheck, CircleDashed, CircleMinus, TriangleAlert } from "lucide-react";
import { useData } from "./data";
import { liveSnapshot, type LiveSnapshot } from "./live";
import { sites } from "./fixture";
import { CopyId, Crumbs, EvidenceStrip, Glyph, Page, TableScroll } from "./ui";
import { Missing } from "./page-parts";

const snapshotArtifacts = [
  ["art_F1X8", "Site files (public, uploads)", "1.5 GiB", "e3b9…7c21"],
  ["art_D2B4", "Database dump db_shop", "388 MiB", "51aa…0f9e"],
  ["art_M0N3", "Manifest and ownership export", "48 KiB", "9f02…b6d4"],
] as const;

export function ArtifactPage({ artifactId }: { artifactId: string }) {
  const data = useData();
  if (data.source.kind === "unavailable") {
    return (
      <Page live>
        <h1>Snapshot {artifactId}</h1>
        <p className="sub">No observation is available to show this record.</p>
        <Link to="/recovery">Back to recovery</Link>
      </Page>
    );
  }
  if (data.observation) {
    const record = liveSnapshot(data.observation, artifactId);
    if (!record) return <Missing name={artifactId} back="/recovery" />;
    return <LiveSnapshotPage record={record} />;
  }
  if (artifactId !== "snap_P8Q1") return <Missing name={artifactId} />;
  return <FixtureArtifactPage />;
}

function LiveSnapshotPage({ record }: { record: LiveSnapshot }) {
  return (
    <Page live>
      <Crumbs
        items={[
          { href: "/recovery", label: "Backups" },
          ...(record.hostname
            ? [{ href: `/sites/${record.siteId}/recovery`, label: record.hostname }]
            : []),
          { label: record.shortId },
        ]}
      />
      <div className="page-head">
        <div>
          <h1>Snapshot {record.shortId}</h1>
          <div className="row" style={{ marginTop: 6 }}>
            <span className="pill" translate="no">
              {record.hostname ?? record.siteId}
            </span>
            <span className="pill">{record.stateLabel}</span>
            <span className="cap">{record.timing}</span>
          </div>
        </div>
        <div className="head-actions action-note">
          <Button variant="outline" size="sm" disabled>
            <Glyph icon={Download} />
            Export manifest
          </Button>
          <span className="cap">Artifact manifest is not in this observation</span>
        </div>
      </div>
      <div className="grid g-main-side">
        <section className="panel">
          <div className="panel-head">
            <h2>Recorded</h2>
            <span className="meta">Executor journal</span>
          </div>
          <dl className="kv">
            <dt>Snapshot</dt>
            <dd>
              <CopyId id={record.id} label="snapshot ID" />
            </dd>
            <dt>Capture</dt>
            <dd>
              <Link to="/operations/$operationId" params={{ operationId: record.operationId }}>
                {record.operationId}
              </Link>
            </dd>
            <dt>Repository</dt>
            <dd>{record.repository}</dd>
            <dt>Restore test</dt>
            <dd>{record.restoreLabel}</dd>
            <dt>Receipt</dt>
            <dd>
              {record.receiptId ? (
                <Link to="/recovery/evidence/$receiptId" params={{ receiptId: record.receiptId }}>
                  {record.receiptId}
                </Link>
              ) : (
                "No fielded probe"
              )}
            </dd>
          </dl>
          {record.marks ? (
            <p className="row" style={{ marginTop: 16 }}>
              <EvidenceStrip marks={record.marks} />
            </p>
          ) : null}
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>Not in this observation</h2>
          </div>
          <ul className="list">
            <li>
              <Glyph icon={CircleMinus} />
              Artifact file list, sizes and digests
            </li>
            <li>
              <Glyph icon={CircleMinus} />
              Quiescence window and file/database skew
            </li>
          </ul>
        </section>
      </div>
    </Page>
  );
}

function FixtureArtifactPage() {
  const shop = sites.find((site) => site.id === "site_8KD2QW");
  return (
    <Page>
      <Crumbs
        items={[
          { href: "/recovery", label: "Backups" },
          { href: "/sites/site_8KD2QW/recovery", label: "shop.lab.test" },
          { label: "snap_P8Q1" },
        ]}
      />
      <div className="page-head">
        <div>
          <h1>Snapshot snap_P8Q1</h1>
          <div className="row" style={{ marginTop: 6 }}>
            <span className="pill">shop.lab.test</span>
            <span className="pill">Files + database</span>
            <span className="cap">Captured 23 Oct 2026, 02:00:12–02:06:53 UTC by op_9JW3LE</span>
          </div>
        </div>
        <div className="head-actions action-note">
          <Button variant="outline" size="sm" disabled>
            <Glyph icon={Download} />
            Export manifest
          </Button>
          <span className="cap">Available with live host data</span>
        </div>
      </div>
      <div className="attention">
        <Glyph icon={TriangleAlert} />
        <div className="att-body">
          <strong>Captured and checked, but not proven restorable.</strong> No isolated restore has
          used this snapshot yet. Fields 4–6 are not run and field 7 is unknown.
        </div>
      </div>
      <div className="grid g-main-side">
        <div className="stack">
          <section className="panel flush">
            <div className="panel-head">
              <h2>Artifacts</h2>
              <span className="meta">3 artifacts · 1.9 GiB encrypted</span>
            </div>
            <TableScroll label="Artifacts">
              <table className="data">
                <thead>
                  <tr>
                    <th scope="col">Artifact</th>
                    <th scope="col">Content</th>
                    <th scope="col" className="num">
                      Size
                    </th>
                    <th scope="col">SHA-256</th>
                    <th scope="col">Integrity</th>
                  </tr>
                </thead>
                <tbody>
                  {snapshotArtifacts.map(([id, content, size, digest]) => (
                    <tr key={id}>
                      <td className="id">{id}</td>
                      <td>{content}</td>
                      <td className="num tnum">{size}</td>
                      <td className="id">{digest}</td>
                      <td>
                        <span className="state ok">
                          <Glyph icon={CircleCheck} />
                          Checked 02:31
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableScroll>
          </section>
          <section className="panel">
            <div className="panel-head">
              <h2>Capture consistency</h2>
            </div>
            <dl className="kv tnum">
              <dt>Method</dt>
              <dd>Site PHP paused · DB single-transaction dump · file copy</dd>
              <dt>Quiescence window</dt>
              <dd>41 s (02:00:31–02:01:12)</dd>
              <dt>File / DB skew</dt>
              <dd>≤ 41 s, within the window</dd>
              <dt>Services restored</dt>
              <dd>Verified 02:01:14</dd>
              <dt>Limitations</dt>
              <dd>WordPress cron jobs scheduled inside the window run late</dd>
            </dl>
          </section>
        </div>
        <aside className="stack">
          <section className="panel">
            <div className="panel-head">
              <h2>Repository</h2>
            </div>
            <dl className="kv">
              <dt>Destination</dt>
              <dd>offsite-b2</dd>
              <dt>Location</dt>
              <dd>Separate provider and account from lab-01</dd>
              <dt>Independence</dt>
              <dd>
                <span className="state unknown">
                  <Glyph icon={CircleDashed} />
                  Unknown for this snapshot
                </span>
                <p className="cap">Last confirmed for snap_K2M9</p>
              </dd>
              <dt>Encryption</dt>
              <dd>
                Repository key · id <code>key_7Fp…</code> (key not shown)
              </dd>
              <dt>Tooling</dt>
              <dd>restic 0.18.0</dd>
            </dl>
          </section>
          <section className="panel">
            <div className="panel-head">
              <h2>Receipts using this snapshot</h2>
            </div>
            <ul className="list">
              <li>
                <span className="grow">
                  <span className="t mono">rcpt_9PL1</span>
                  <span className="s">Capture receipt · 23 Oct 02:31</span>
                </span>
                {shop ? <EvidenceStrip marks={shop.marks} /> : null}
              </li>
            </ul>
            <p className="cap" style={{ marginTop: 8 }}>
              A restore probe would add a new receipt.
            </p>
          </section>
        </aside>
      </div>
    </Page>
  );
}
