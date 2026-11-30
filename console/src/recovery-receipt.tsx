// W890 (item 129): split from recovery-pages.tsx. A recovery receipt.
import { Button } from "@/components/ui/button";
import { Link } from "@/components/console/link";
import {
  BookOpen,
  ChevronDown,
  Download,
  CircleCheck,
  CircleDashed,
  CircleMinus,
  CircleX,
  LoaderCircle,
} from "lucide-react";
import { Fragment, type ReactNode } from "react";
import { useData } from "./data";
import { liveReceipt, type LiveReceipt } from "./live";
import { type Mark } from "./fixture";
import { Crumbs, Glyph, Page } from "./ui";
import { Missing } from "./page-parts";

type ReceiptField = {
  name: string;
  short: string;
  scope: string;
  mark: Mark;
  rows: [string, ReactNode][];
  open?: boolean;
};

const receiptFields: ReceiptField[] = [
  {
    name: "Artifacts complete",
    short: "Artifacts complete",
    scope: "files, database, manifest",
    mark: "pass",
    rows: [
      ["Status", "Pass"],
      ["Scope", "3 of 3 expected artifacts present with matching sizes"],
      ["Observed", "11:21 UTC"],
      [
        "Evidence",
        <span key="value" className="pill">
          manifest-diff #881
        </span>,
      ],
      ["Limitations", "Presence only; not content correctness"],
    ],
  },
  {
    name: "Repository integrity checked",
    short: "Integrity checked",
    scope: "pack files for this snapshot",
    mark: "pass",
    rows: [
      ["Status", "Pass"],
      ["Scope", "Read-data check of packs referenced by snap_R3T6 (not the whole repository)"],
      ["Observed", "11:24 UTC"],
      [
        "Evidence",
        <span key="value" className="pill">
          restic-check #882
        </span>,
      ],
      ["Limitations", "Hash verification is not application health"],
    ],
  },
  {
    name: "Decryption tested",
    short: "Decryption tested",
    scope: "with the recovered key",
    mark: "fail",
    open: true,
    rows: [
      [
        "Status",
        <span key="value" className="state err">
          Fail
        </span>,
      ],
      ["Scope", "Key recovered from the offline escrow copy, used on a clean sandbox"],
      ["Observed", "11:27 UTC"],
      [
        "Result",
        <>
          Recovered key id <code>key_9Ab…</code> does not match the repository key id{" "}
          <code>key_7Fp…</code>. The escrow copy appears outdated after the 3 Oct key rotation.
        </>,
      ],
      [
        "Evidence",
        <>
          <span className="pill">decrypt-attempt #883</span>{" "}
          <span className="pill">key-provenance #61</span>
        </>,
      ],
      [
        "Limitations",
        "The live host key still decrypts; this failure concerns recovery without the host",
      ],
    ],
  },
  {
    name: "Application consistency assessed",
    short: "App consistency",
    scope: "not run",
    mark: "not_run",
    open: true,
    rows: [
      ["Status", "Not run"],
      ["Reason", "Depends on decryption, which failed"],
    ],
  },
  {
    name: "Restored in isolation",
    short: "Restored in isolation",
    scope: "not run",
    mark: "not_run",
    rows: [
      ["Status", "Not run"],
      ["Reason", "Depends on decryption, which failed"],
    ],
  },
  {
    name: "Health checks passed",
    short: "Health checks",
    scope: "not run",
    mark: "not_run",
    rows: [
      ["Status", "Not run"],
      [
        "Reason",
        "No restored site to probe. The 17 Oct pass for snap_Q1V9 is recorded on its own receipt and is not carried over.",
      ],
    ],
  },
  {
    name: "Independent copy confirmed",
    short: "Independent copy",
    scope: "offsite-b2",
    mark: "pass",
    rows: [
      ["Status", "Pass"],
      [
        "Scope",
        "Snapshot listed from a separate provider account using recovered read credentials",
      ],
      ["Observed", "11:22 UTC"],
      [
        "Evidence",
        <span key="value" className="pill">
          remote-list #884
        </span>,
      ],
    ],
  },
];

const markState = {
  pass: { kind: "ok", icon: CircleCheck, word: "Pass" },
  fail: { kind: "err", icon: CircleX, word: "Fail" },
  unknown: { kind: "unknown", icon: CircleDashed, word: "Unknown" },
  not_run: { kind: "notrun", icon: CircleMinus, word: "Not run" },
} as const;

function ReceiptExport({ caption }: { caption: string }) {
  return (
    <div className="head-actions">
      <div className="action-note">
        <Button variant="outline" size="sm" disabled>
          <Glyph icon={Download} />
          Export receipt (JSON)
        </Button>
        <span className="cap">{caption}</span>
      </div>
      <Link className="btn sm" to="/help/$slug" params={{ slug: "backups-and-recovery" }}>
        <Glyph icon={BookOpen} />
        Recovery guide
      </Link>
    </div>
  );
}

function FieldDisclosure({
  name,
  mark,
  open,
  scopeNote,
  children,
}: {
  name: string;
  mark: Mark;
  open?: boolean;
  scopeNote?: string;
  children: ReactNode;
}) {
  const state = markState[mark];
  return (
    <details className={`disclose ev-${state.kind}`} open={open}>
      <summary>
        <Glyph icon={state.icon} className={`ev-icon ${state.kind}`} />
        <span>
          <span className="ev-name">{name}</span>
          {scopeNote ? <span className="ev-scope"> · {scopeNote}</span> : null}
          <span className="sr-only">: {state.word}</span>
        </span>
        <Glyph icon={ChevronDown} className="chev" />
      </summary>
      <div className="d-body">{children}</div>
    </details>
  );
}

function EvidenceSummary({ fields }: { fields: { key: string; label: string; mark: Mark }[] }) {
  return (
    <ul className="evgrid" aria-label="Evidence summary">
      {fields.map((field) => {
        const state = markState[field.mark];
        return (
          <li key={field.key} className={`evcell ${state.kind}`}>
            <span className="ev-label">{field.label}</span>
            <span className={`state ${state.kind}`}>
              <Glyph icon={state.icon} />
              {state.word}
            </span>
          </li>
        );
      })}
    </ul>
  );
}

export function ReceiptPage({ receiptId }: { receiptId: string }) {
  const data = useData();
  if (data.source.kind === "unavailable") {
    return (
      <Page live>
        <h1>Recovery receipt {receiptId}</h1>
        <p className="sub">No observation is available to show this record.</p>
        <Link to="/recovery">Back to recovery</Link>
      </Page>
    );
  }
  if (data.observation) {
    const record = liveReceipt(data.observation, receiptId);
    if (!record) return <Missing name={receiptId} back="/recovery" />;
    return <LiveReceiptPage record={record} />;
  }
  if (receiptId !== "rcpt_2YB7") return <Missing name={receiptId} />;
  return <FixtureReceiptPage />;
}

function LiveReceiptPage({ record }: { record: LiveReceipt }) {
  const shortSnapshot = record.snapshotId.slice(0, 8);
  return (
    <Page live>
      <Crumbs
        items={[
          { href: "/recovery", label: "Backups" },
          ...(record.hostname
            ? [{ href: `/sites/${record.siteId}/recovery`, label: record.hostname }]
            : []),
          { label: record.id },
        ]}
      />
      <div className="page-head">
        <div>
          <h1>Recovery receipt {record.id}</h1>
          <div className="row" style={{ marginTop: 6 }}>
            <span className={record.stateKind === "unknown" ? "pill" : `pill ${record.stateKind}`}>
              <Glyph
                icon={
                  record.stateKind === "ok"
                    ? CircleCheck
                    : record.stateKind === "err"
                      ? CircleX
                      : LoaderCircle
                }
              />
              {record.stateLabel}
            </span>
            <span className="pill" translate="no">
              {record.hostname ?? record.siteId}
            </span>
            <span className="pill" translate="no">
              {shortSnapshot}
            </span>
            <span className="cap">{record.timing}</span>
          </div>
        </div>
        <ReceiptExport caption="Signed receipt bytes are not in this observation" />
      </div>
      <EvidenceSummary
        fields={record.fields.map((field) => ({
          key: field.name,
          label: field.name,
          mark: field.mark,
        }))}
      />
      {record.independence ? (
        <div className="attention journal-note" role="note">
          <Glyph icon={CircleDashed} />
          <span className="att-body">{record.independence}</span>
        </div>
      ) : null}
      <div className="grid g-main-side">
        <section aria-labelledby="fields-t">
          <h2 id="fields-t" className="sr-only">
            Evidence fields
          </h2>
          {record.fields.map((field) => (
            <FieldDisclosure
              key={field.name}
              name={field.name}
              mark={field.mark}
              open={
                field.mark === "fail" ||
                (record.independence !== null && field.name === "Independent copy confirmed")
              }
            >
              <dl className="kv">
                <dt>Status</dt>
                <dd>{markState[field.mark].word}</dd>
                <dt>Scope</dt>
                <dd>{field.scope ?? "Scope not recorded"}</dd>
              </dl>
            </FieldDisclosure>
          ))}
        </section>
        <aside className="stack">
          <section className="panel">
            <div className="panel-head">
              <h2>Recorded</h2>
              <span className="meta">Executor journal</span>
            </div>
            <dl className="kv">
              <dt>Probe</dt>
              <dd translate="no">{record.id}</dd>
              <dt>Snapshot</dt>
              <dd translate="no">{record.snapshotId}</dd>
              <dt>Site</dt>
              <dd>
                {record.hostname ? (
                  <Link to="/sites/$siteId/recovery" params={{ siteId: record.siteId }}>
                    {record.hostname}
                  </Link>
                ) : (
                  <span translate="no">{record.siteId}</span>
                )}
              </dd>
            </dl>
            <p style={{ marginTop: 12 }}>
              <Link to="/operations/$operationId" params={{ operationId: record.id }}>
                Open operation {record.id}
              </Link>
            </p>
          </section>
          <section className="panel">
            <div className="panel-head">
              <h2>Not in this observation</h2>
            </div>
            <ul className="list">
              <li>
                <Glyph icon={CircleMinus} />
                Sandbox identity, cleanup result and phase timings
              </li>
              <li>
                <Glyph icon={CircleMinus} />
                Attester key
              </li>
              <li>
                <Glyph icon={CircleMinus} />
                Signed receipt bytes
              </li>
            </ul>
          </section>
        </aside>
      </div>
    </Page>
  );
}

function FixtureReceiptPage() {
  return (
    <Page>
      <Crumbs
        items={[
          { href: "/recovery", label: "Backups" },
          { href: "/sites/site_2PL7VB/recovery", label: "portfolio.lab.test" },
          { label: "rcpt_2YB7" },
        ]}
      />
      <div className="page-head">
        <div>
          <h1>Recovery receipt rcpt_2YB7</h1>
          <div className="row" style={{ marginTop: 6 }}>
            <span className="pill">portfolio.lab.test</span>
            <span className="pill">snap_R3T6</span>
            <span className="cap">
              Restore probe op_6TT0CV · 24 Oct 2026, 11:20–11:31 UTC · receipt schema v1
            </span>
          </div>
        </div>
        <ReceiptExport caption="Available with live host data" />
      </div>
      <EvidenceSummary
        fields={receiptFields.map((field) => ({
          key: field.name,
          label: field.short,
          mark: field.mark,
        }))}
      />
      <div className="grid g-main-side">
        <section aria-labelledby="fields-t">
          <h2 id="fields-t" className="sr-only">
            Evidence fields
          </h2>
          {receiptFields.map((field) => (
            <FieldDisclosure
              key={field.name}
              name={field.name}
              mark={field.mark}
              open={field.open}
              scopeNote={field.scope}
            >
              <dl className="kv">
                {field.rows.map(([term, value]) => (
                  <Fragment key={term}>
                    <dt>{term}</dt>
                    <dd>{value}</dd>
                  </Fragment>
                ))}
              </dl>
            </FieldDisclosure>
          ))}
        </section>
        <aside className="stack">
          <section className="panel">
            <div className="panel-head">
              <h2>Restore environment</h2>
            </div>
            <dl className="kv">
              <dt>Sandbox</dt>
              <dd>sbx-probe-v1 · new, no egress</dd>
              <dt>Physical host</dt>
              <dd>lab-02 (separate VM)</dd>
              <dt>Cleanup</dt>
              <dd>
                <span className="state ok">
                  <Glyph icon={CircleCheck} />
                  Verified 11:31
                </span>
              </dd>
              <dt>Attester</dt>
              <dd>
                executor on lab-02 · key <code>SHA256:Lx2…9ae</code>
                <p className="cap">Self-attested. This is not independent evidence.</p>
              </dd>
            </dl>
          </section>
          <section className="panel">
            <div className="panel-head">
              <h2>Timing</h2>
            </div>
            <dl className="kv tnum">
              <dt>Snapshot age at test</dt>
              <dd>9 h 20 m</dd>
              <dt>RPO target</dt>
              <dd>24 h target; daily capture, not yet measured</dd>
              <dt>Fetch</dt>
              <dd>2 m 10 s</dd>
              <dt>Decrypt</dt>
              <dd>Failed after 14 s</dd>
              <dt>Restore</dt>
              <dd className="muted">Not run</dd>
            </dl>
          </section>
          <section className="panel">
            <div className="panel-head">
              <h2>Safe next step</h2>
            </div>
            <p className="muted">
              Update the offline escrow copy of the repository key, then record a new key-recovery
              drill. The recovery guide covers both steps without RustIron.
            </p>
            <p style={{ marginTop: 8 }}>
              <Link to="/help/$slug" params={{ slug: "backups-and-recovery" }}>
                Repository key recovery guide
              </Link>
            </p>
          </section>
        </aside>
      </div>
    </Page>
  );
}
