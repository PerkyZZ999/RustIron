// W890 (item 129): split from site-pages.tsx. A site's snapshots and recovery.
import { Link } from "@/components/console/link";
import { BookOpen, KeyRound, TriangleAlert } from "lucide-react";
import { useData } from "./data";
import { type SiteSnapshot } from "./fixture";
import { EvidenceStrip, Glyph, TableScroll } from "./ui";
import { EvidenceKey, RecoveryStateLabel } from "./page-parts";
import { RecoveryReadiness, SiteSection, detailedSiteId } from "./site-overview";

const shopSnapshots: SiteSnapshot[] = [
  {
    id: "snap_P8Q1",
    note: "Files + DB · consistent window 41 s",
    captured: "23 Oct, 02:00–02:06",
    repository: "offsite-b2 · independent",
    size: "1.9 GiB",
    marks: ["pass", "pass", "pass", "not_run", "not_run", "not_run", "unknown"],
    restore: { label: "Not run", kind: "notrun" },
  },
  {
    id: "snap_N4D7",
    note: "Files + DB · consistent window 39 s",
    captured: "22 Oct, 02:00–02:05",
    repository: "offsite-b2 · independent",
    size: "1.9 GiB",
    marks: ["pass", "pass", "pass", "not_run", "not_run", "not_run", "unknown"],
    restore: { label: "Not run", kind: "notrun" },
  },
  {
    id: "snap_K2M9",
    note: "Files + DB · consistent window 44 s",
    captured: "15 Oct, 02:00–02:07",
    repository: "offsite-b2 · independent",
    size: "1.8 GiB",
    marks: ["pass", "pass", "pass", "pass", "pass", "pass", "pass"],
    restore: { label: "Passed 15 Oct", kind: "ok" },
  },
  {
    id: "snap_H7X1",
    note: "Files + DB · window not verified",
    captured: "8 Oct, 02:00–02:09",
    repository: "offsite-b2 · independent",
    size: "1.8 GiB",
    marks: ["pass", "pass", "pass", "unknown", "fail", "not_run", "pass"],
    restore: { label: "Failed 8 Oct", kind: "err" },
  },
];

function SnapshotsPanel({
  snapshots,
  pagerLabel,
  emptyNote = "No snapshots recorded for this site.",
}: {
  snapshots: SiteSnapshot[];
  pagerLabel: string;
  /** W382: what an empty table says, e.g. that an unclaimed snapshot exists. */
  emptyNote?: string;
}) {
  return (
    <section className="panel flush" aria-labelledby="snaps-t">
      <div className="panel-head">
        <div>
          <h2 id="snaps-t">Snapshots</h2>
          <p className="cap">Newest first · retention follows repository policy</p>
        </div>
      </div>
      <TableScroll label="Snapshots">
        <table className="data">
          <thead>
            <tr>
              <th scope="col">Snapshot</th>
              <th scope="col">Captured (UTC)</th>
              <th scope="col">Repository</th>
              <th scope="col" className="num">
                Size
              </th>
              <th scope="col">Evidence</th>
              <th scope="col">Restore test</th>
            </tr>
          </thead>
          <tbody>
            {snapshots.map((snapshot) => (
              <tr key={`${snapshot.id}-${snapshot.captured}`}>
                <td className="primary-cell">
                  {snapshot.artifactId || snapshot.id === "snap_P8Q1" ? (
                    <Link
                      to="/recovery/artifacts/$artifactId"
                      params={{ artifactId: snapshot.artifactId ?? snapshot.id }}
                    >
                      {snapshot.id}
                    </Link>
                  ) : (
                    <strong className="mono">{snapshot.id}</strong>
                  )}
                  <small>{snapshot.note}</small>
                </td>
                <td className="tnum">{snapshot.captured}</td>
                <td>{snapshot.repository}</td>
                <td className={snapshot.size === "—" ? "num muted" : "num tnum"}>
                  {snapshot.size}
                </td>
                <td>
                  <EvidenceStrip marks={snapshot.marks} />
                </td>
                <td>
                  <RecoveryStateLabel state={snapshot.restore} />
                </td>
              </tr>
            ))}
            {snapshots.length === 0 ? (
              <tr>
                <td colSpan={6} className="muted">
                  {emptyNote}
                </td>
              </tr>
            ) : null}
          </tbody>
        </table>
      </TableScroll>
      <div className="pager">
        <span>{pagerLabel}</span>
        <EvidenceKey />
      </div>
    </section>
  );
}

function ShopRecovery() {
  return (
    <>
      <div className="attention">
        <Glyph icon={TriangleAlert} />
        <div className="att-body">
          <strong>Recovery is not proven for the latest snapshot.</strong> snap_P8Q1 was captured
          and checked, but no isolated restore has run against it. The last proven restore used
          snap_K2M9 (9 days old).
          <div className="att-meta">A successful upload is not a tested recovery</div>
        </div>
      </div>
      <SnapshotsPanel snapshots={shopSnapshots} pagerLabel="4 most recent of 14" />
      <div className="grid g2">
        <section className="panel">
          <div className="panel-head">
            <h2>Recovery objectives</h2>
            <span className="pill dashed">Targets · not measured</span>
          </div>
          <dl className="kv tnum">
            <dt>RPO target</dt>
            <dd>24 h target; daily capture at 02:00 UTC, not yet measured</dd>
            <dt>Last measured restore</dt>
            <dd>11 m 20 s in isolated sandbox (15 Oct)</dd>
            <dt>Production RTO</dt>
            <dd className="muted">
              Not promised: a timed sandbox restore is not an operational RTO
            </dd>
          </dl>
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>Guides</h2>
          </div>
          <ul className="list">
            <li>
              <Glyph icon={BookOpen} className="list-info" />
              <span className="grow">
                <Link className="t" to="/help/$slug" params={{ slug: "backups-and-recovery" }}>
                  Manual restore without RustIron
                </Link>
                <span className="s">Verified 15 Oct on clean host</span>
              </span>
            </li>
            <li>
              <Glyph icon={KeyRound} className="list-info" />
              <span className="grow">
                <Link className="t" to="/help/$slug" params={{ slug: "backups-and-recovery" }}>
                  Repository key recovery
                </Link>
                <span className="s">Drill recorded 1 Oct</span>
              </span>
            </li>
          </ul>
        </section>
      </div>
    </>
  );
}

export function SiteRecovery({ siteId }: { siteId: string }) {
  const data = useData();
  return (
    <SiteSection siteId={siteId} tab="Backups">
      {(current) => {
        if (current.id === detailedSiteId) return <ShopRecovery />;
        if (data.source.kind === "live") {
          const snapshots = data.siteSnapshots[current.id] ?? [];
          // W382: a settled capture's unclaimed snapshot is named, never hidden.
          const note = data.recovery.find((row) => row.siteId === current.id)?.snapshotNote;
          return (
            <div className="stack">
              <RecoveryReadiness site={current} />
              <SnapshotsPanel
                snapshots={snapshots}
                pagerLabel={`${snapshots.length} recorded in journal`}
                emptyNote={note?.includes("unclaimed") ? note : undefined}
              />
            </div>
          );
        }
        return <RecoveryReadiness site={current} />;
      }}
    </SiteSection>
  );
}
