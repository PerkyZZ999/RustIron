// W890 (item 129): split from site-pages.tsx. A site's header, tabs, and overview.
import { AnswerLine, type Tone } from "@/components/console/simple";
import { Link } from "@/components/console/link";
import {
  CircleAlert,
  CircleCheck,
  CircleDashed,
  CircleMinus,
  Clock,
  ClockAlert,
  TriangleAlert,
} from "lucide-react";
import { type ReactNode } from "react";
import { useData } from "./data";
import { LiveSiteCoordinatorPanel } from "./live-coordinator";
import { type Site, type SiteJournal, sites } from "./fixture";
import { CopyId, Crumbs, EvidenceStrip, Glyph, Page, Sparkline } from "./ui";
import { Missing, RecoveryStateLabel, observedText } from "./page-parts";
import { OperationLink } from "./site-list";

function SiteTabs({ site, current }: { site: Site; current: string }) {
  const base = `/sites/${site.id}`;
  const tabs = [
    ["Overview", base],
    ["Configuration", `${base}/configuration`],
    ["Maintenance", `${base}/maintenance`],
    ["Operations", `${base}/operations`],
    ["Backups", `${base}/recovery`],
  ];
  return (
    <nav className="tabs" aria-label="Site sections">
      {tabs.map(([label, href]) => (
        <Link key={label} to={href} aria-current={current === label ? "page" : undefined}>
          {label}
        </Link>
      ))}
    </nav>
  );
}

/** The detailed fixture covers shop.lab.test, the site every mockup uses. */
export const detailedSiteId = "site_8KD2QW";

const httpState = {
  ok: { label: "Serving", icon: CircleCheck },
  warn: { label: "Serving, slow", icon: ClockAlert },
  stale: { label: "Observation stale", icon: Clock },
  muted: { label: "Not observed", icon: CircleMinus },
} as const;

/** W372 adopted sites were verified by a re-adoption; Rustiron did not create them. */
export function ownershipLabel(ownership: string): string {
  if (ownership === "Created") return "Created by Rustiron";
  if (ownership === "Adopted") return "Adopted by re-adoption";
  return ownership;
}

/**
 * W737 (QA-06): the HTTP card names the observation the status came from. A
 * live status other than 200 is shown as such, not as "slow".
 */
function httpObservation(site: Site, source: ReturnType<typeof useData>["source"]) {
  const state = httpState[site.httpKind];
  if (site.httpKind === "muted") return { ...state, note: "No HTTP observation" };
  if (source.kind !== "live") return { ...state, note: "HTTP observed 16:41 UTC · 1 min ago" };
  const label = site.httpKind === "warn" ? `Answers HTTP ${site.http}` : state.label;
  return {
    ...state,
    label,
    note: `HTTP ${site.http} · observed ${observedText(source.observedAt)}`,
  };
}

/** W789: "Is this website all right?" from its serving and HTTP observations. */
function siteAnswer(site: Site): { tone: Tone; text: string } {
  if (site.servingKind === "err") {
    return {
      tone: "err",
      text: `This website is ${site.serving.toLowerCase()}. Open its activity to see why.`,
    };
  }
  if (site.httpKind === "warn")
    return { tone: "warn", text: `This website answers HTTP ${site.http}.` };
  if (site.servingKind === "ok" && site.httpKind === "ok") {
    return { tone: "ok", text: "This website is serving and answers normally." };
  }
  return { tone: "unknown", text: "Serving for this website is not observed yet." };
}

function SiteHead({ site }: { site: Site }) {
  const { source } = useData();
  const http = httpObservation(site, source);
  return (
    <div className="page-head">
      <div>
        <h1 translate="no">{site.domain}</h1>
        <div style={{ marginTop: 6 }}>
          <AnswerLine tone={siteAnswer(site).tone}>{siteAnswer(site).text}</AnswerLine>
        </div>
        <div className="row" style={{ marginTop: 6 }}>
          {site.id === detailedSiteId && site.servingKind === "err" ? (
            <span className="pill err">
              <Glyph icon={CircleAlert} />
              Blocked by operation
            </span>
          ) : (
            <span className={site.servingKind === "err" ? "pill err" : "pill"}>
              Serving: {site.serving}
            </span>
          )}
          {/* W750 (QA-19): each chip names its fact, so two "Not observed" read apart. */}
          <span className="pill">Runtime: {site.runtime}</span>
          <span className="pill">{ownershipLabel(site.ownership)}</span>
          <CopyId id={site.id} label="site ID" />
        </div>
      </div>
      <div className="host-ctx" aria-label="Site HTTP observation">
        <div>
          <span className={`state ${site.httpKind}`}>
            <Glyph icon={http.icon} />
            {http.label}
          </span>
          <small>{http.note}</small>
        </div>
      </div>
    </div>
  );
}

export function SiteSection({
  siteId,
  tab,
  children,
}: {
  siteId: string;
  tab: string;
  children: (site: Site) => ReactNode;
}) {
  const data = useData();
  const site = data.sites.find((item) => item.id === siteId);
  if (!site) return <Missing name={siteId} />;
  const crumbs =
    tab === "Overview"
      ? [{ href: "/sites", label: "Websites" }, { label: site.domain }]
      : [
          { href: "/sites", label: "Websites" },
          { href: `/sites/${site.id}`, label: site.domain },
          { label: tab },
        ];
  return (
    <Page live={site.id !== detailedSiteId}>
      <Crumbs items={crumbs} />
      <SiteHead site={site} />
      <SiteTabs site={site} current={tab} />
      {children(site)}
      {site.id === detailedSiteId ? null : (
        <p className="cap muted">
          {data.source.kind === "live"
            ? site.httpKind === "muted"
              ? "From the executor journal: ownership, operations and recovery. Serving, HTTP and runtime are not observed yet."
              : "From the executor journal: ownership, operations and recovery. HTTP comes from the host status of the same observation; runtime is not observed yet."
            : "The detailed fixture covers shop.lab.test. Other sites show their summary records only."}
        </p>
      )}
    </Page>
  );
}

function BlockedNotice() {
  return (
    <div className="attention err">
      <Glyph icon={TriangleAlert} />
      <div className="att-body">
        <strong>New operations are blocked for this site.</strong> Configuration activation
        op_7Q2KX9 could not verify the all-site probe. The site is serving, but generation 42 may or
        may not be active for every listener.
        <div className="att-meta">
          Read-only diagnosis remains available · resolving requires a new reviewed recovery plan
        </div>
      </div>
      <Link className="btn sm" to="/operations/$operationId" params={{ operationId: "op_7Q2KX9" }}>
        Inspect operation
      </Link>
    </div>
  );
}

function ExposureTerm({ text }: { text: string | undefined }) {
  if (!text) return null;
  return (
    <>
      <dt>Local data-loss gap</dt>
      <dd>{text}</dd>
    </>
  );
}

export function RecoveryReadiness({ site }: { site: Site }) {
  const row = useData().recovery.find((item) => item.siteId === site.id);
  return (
    <section className="panel">
      <div className="panel-head">
        <h2>Recovery readiness</h2>
        <Link to="/sites/$siteId/recovery" params={{ siteId: site.id }}>
          Details
        </Link>
      </div>
      <dl className="kv">
        <dt>Latest snapshot</dt>
        <dd>{row?.snapshot ?? row?.snapshotNote ?? "No snapshot"}</dd>
        <ExposureTerm text={row?.exposure} />
        <dt>Last restore test</dt>
        <dd>
          {row?.restore ? (
            <RecoveryStateLabel state={row.restore} />
          ) : (
            <span className="muted">Not run</span>
          )}
        </dd>
        <dt>Evidence</dt>
        <dd>
          <EvidenceStrip marks={site.marks} />
        </dd>
      </dl>
      {site.id === detailedSiteId ? (
        <p className="cap" style={{ marginTop: 12 }}>
          Capture and integrity checks passed. Restore, health checks and independence are not
          proven for this snapshot.
        </p>
      ) : null}
    </section>
  );
}

function ShopOverviewPanels() {
  return (
    <>
      <div className="grid g3 detail-cards">
        <section className="panel">
          <div className="panel-head">
            <h2>HTTP observation</h2>
            <span className="meta">16:41 UTC</span>
          </div>
          <dl className="kv tnum">
            <dt>Request</dt>
            <dd>
              <code>GET https://shop.lab.test/</code>
            </dd>
            <dt>Status</dt>
            <dd>200 OK</dd>
            <dt>Time to first byte</dt>
            <dd>
              <span className="state warn">1.9 s</span>{" "}
              <span className="cap">(7-day median 210 ms)</span>
            </dd>
            <dt>TLS certificate</dt>
            <dd>Valid until 18 Jan 2027</dd>
            <dt>Generation served</dt>
            <dd>
              <span className="state unknown">
                <Glyph icon={CircleDashed} />
                Unknown (41 or 42)
              </span>
            </dd>
          </dl>
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>Runtime and identity</h2>
            <span className="meta">16:05 UTC</span>
          </div>
          <dl className="kv">
            <dt>PHP process identity</dt>
            <dd>
              <code>u_shop:g_shop</code>{" "}
              <span className="state ok">
                <Glyph icon={CircleCheck} />
                Verified
              </span>
            </dd>
            <dt>PHP workers</dt>
            <dd className="tnum">3 of 6 max</dd>
            <dt>Database</dt>
            <dd>
              <code>db_shop</code> · 412 MiB
            </dd>
            <dt>Document root</dt>
            <dd>
              <code>/srv/sites/site_8KD2QW/public</code>
            </dd>
            <dt>Files</dt>
            <dd className="tnum">2.3 GiB · 41,208 inodes</dd>
          </dl>
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>Resource use</h2>
            <span className="meta">last 24 h</span>
          </div>
          <ul className="list tnum">
            {(
              [
                ["PHP CPU", "Mean across workers", "cpu", 11, 30, "9.1%"],
                ["PHP memory", "Resident", "memory", 5, 45, "610 MiB"],
                ["Disk", "Files + database", "disk", 2, 60, "2.7 GiB"],
              ] as const
            ).map(([title, detail, color, seed, base, value]) => (
              <li key={title}>
                <span className="grow">
                  <span className="t">{title}</span>
                  <span className="s">{detail}</span>
                </span>
                <Sparkline seed={seed} base={base} color={color} />
                <span className="r">{value}</span>
              </li>
            ))}
          </ul>
        </section>
      </div>
      <div className="grid g2">
        <section className="panel">
          <div className="panel-head">
            <h2>Recent operations</h2>
            <Link to="/sites/$siteId/operations" params={{ siteId: detailedSiteId }}>
              View all
            </Link>
          </div>
          <ul className="list">
            <li>
              <Glyph icon={CircleAlert} className="list-err" />
              <span className="grow">
                <span className="t">Config activation · generation 42</span>
                <span className="s">Needs attention · op_7Q2KX9</span>
              </span>
              <span className="r">16:07</span>
            </li>
            <li>
              <Glyph icon={CircleCheck} className="list-ok" />
              <span className="grow">
                <span className="t">Backup capture</span>
                <span className="s">Succeeded · snapshot snap_P8Q1</span>
              </span>
              <span className="r">Yesterday</span>
            </li>
            <li>
              <Glyph icon={CircleCheck} className="list-ok" />
              <span className="grow">
                <span className="t">Config activation · generation 41</span>
                <span className="s">Succeeded · op_4MN2P1</span>
              </span>
              <span className="r">Tue</span>
            </li>
          </ul>
        </section>
        <RecoveryReadiness site={sites.find((site) => site.id === detailedSiteId) as Site} />
      </div>
    </>
  );
}

export function SiteOverview({ siteId }: { siteId: string }) {
  return (
    <SiteSection siteId={siteId} tab="Overview">
      {(current) =>
        current.id === detailedSiteId ? (
          <>
            <BlockedNotice />
            <ShopOverviewPanels />
          </>
        ) : (
          <>
            <div className="grid g3">
              <section className="panel">
                <div className="panel-head">
                  <h2>HTTP observation</h2>
                </div>
                <dl className="kv tnum">
                  <dt>Status</dt>
                  <dd>{current.http}</dd>
                  <dt>Runtime</dt>
                  <dd>{current.runtime}</dd>
                  <dt>Ownership</dt>
                  <dd>{ownershipLabel(current.ownership)}</dd>
                </dl>
              </section>
              <section className="panel">
                <div className="panel-head">
                  <h2>Last operation</h2>
                </div>
                <p>
                  <OperationLink site={current} />
                </p>
                <p className="cap">{current.operationDetail || "No recorded operation"}</p>
              </section>
              <RecoveryReadiness site={current} />
            </div>
            {current.journal ? <SiteJournalPanel journal={current.journal} /> : null}
            <LiveSiteCoordinatorPanel siteId={current.id} />
          </>
        )
      }
    </SiteSection>
  );
}

/** W379: page cache, quota and adoption as the journal records them; nothing is read live. */
function SiteJournalPanel({ journal }: { journal: SiteJournal }) {
  return (
    <section className="panel" aria-labelledby="site-journal-t">
      <div className="panel-head">
        <h2 id="site-journal-t">Recorded settings</h2>
        <span className="meta">Executor journal, not a live read</span>
      </div>
      <dl className="kv">
        <dt>Page cache</dt>
        <dd>{journal.pageCache}</dd>
        <dt>Cache state</dt>
        <dd>Plugin state and cache hits are not in this observation</dd>
        <dt>Disk quota limit</dt>
        <dd className="tnum">{journal.quotaLimit}</dd>
        <dt>Disk quota usage</dt>
        <dd>{journal.quotaUsage}</dd>
        {journal.adoption ? (
          <>
            <dt>Re-adoption</dt>
            <dd>
              <Link
                to="/operations/$operationId"
                params={{ operationId: journal.adoption.operationId }}
              >
                {journal.adoption.operationId}
              </Link>{" "}
              · from epoch <span translate="no">{journal.adoption.previousEpoch}</span> ·{" "}
              <span translate="no">{journal.adoption.evidence}</span>
            </dd>
          </>
        ) : null}
      </dl>
    </section>
  );
}
