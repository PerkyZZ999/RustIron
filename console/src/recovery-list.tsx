// W890 (item 129): split from recovery-pages.tsx. The backups list.
import { AnswerLine, QuietDetails, SimpleHeader } from "@/components/console/simple";
import {
  type BulkAction,
  BulkBar,
  PageCheck,
  RowCheck,
  type Selection,
  useSelection,
} from "@/components/console/bulk";
import {
  FilterChips,
  ListArea,
  ListControls,
  ListToolbar,
  matches,
  rowClass,
  rowLinkClass,
  usePaged,
} from "@/components/console/list";
import { buildProductBackupCaptureCmd, buildProductRestoreProbeCmd } from "./cli-commands";
import { Link } from "@/components/console/link";
import { Download, CircleX } from "lucide-react";
import { useMemo, useState } from "react";
import { BackupRestoreActionsPanel } from "./backup-migration-wizards";
import { isRealHost, useData } from "./data";
import { RecoveryTabs } from "./platform-subviews";
import { type RecoveryRow, type Site } from "./fixture";
import { EvidenceStrip, Glyph, Page } from "./ui";
import { EvidenceKey, RecoveryStateLabel } from "./page-parts";

function ReceiptCell({ receipt, live }: { receipt: string | null; live: boolean }) {
  if (receipt && (live || receipt === "rcpt_2YB7")) {
    return (
      <Link className="mono" to="/recovery/evidence/$receiptId" params={{ receiptId: receipt }}>
        {receipt}
      </Link>
    );
  }
  return <span className="mono muted">{receipt ?? "—"}</span>;
}

/** W790 (v0.3 item 60): "Am I protected?" counted from each site's evidence fields. */
function RecoveryAnswer({ data }: { data: ReturnType<typeof useData> }) {
  const recorded = useMemo(() => {
    const byId = new Map(data.sites.map((s) => [s.id, s]));
    const matched: Site[] = [];
    for (const row of data.recovery) {
      const site = byId.get(row.siteId);
      if (site) matched.push(site);
    }
    return matched;
  }, [data.recovery, data.sites]);
  if (data.source.kind === "loading") {
    return <AnswerLine tone="unknown">Checking this server…</AnswerLine>;
  }
  if (recorded.length === 0)
    return <AnswerLine tone="unknown">No backups recorded yet.</AnswerLine>;
  const proven = recorded.filter((s) => s.marks.every((m) => m === "pass")).length;
  const failing = recorded.filter((s) => s.marks.includes("fail")).length;
  const text =
    `${proven} of ${recorded.length} ${recorded.length === 1 ? "website passes" : "websites pass"} every recovery check` +
    (failing > 0 ? `; ${failing} ${failing === 1 ? "has" : "have"} a failed check.` : ".");
  return (
    <AnswerLine tone={failing > 0 ? "err" : proven === recorded.length ? "ok" : "warn"}>
      {text}
    </AnswerLine>
  );
}

type RecoveryFilter = "all" | "attention" | "proven";
type RecoveryEntry = { row: RecoveryRow; site: Site };

/** How many of the seven recovery checks are not passing. */
const weakness = (site: Site) => site.marks.filter((mark) => mark !== "pass").length;

/** Signed backup changes for several websites: one plan per website (item 64). */
/** W897 (item 133): the recovery list's actions; the site list adds its own after them. */
export const recoveryBulkActions: BulkAction[] = [
  {
    label: "Back up now",
    question: (n) => `Back up ${n} ${n === 1 ? "website" : "websites"} now?`,
    command: (siteId) => buildProductBackupCaptureCmd({ siteId, consistency: "marker" }),
  },
  {
    label: "Test a restore",
    question: (n) => `Test a restore of ${n} ${n === 1 ? "website" : "websites"}?`,
    command: (siteId) => buildProductRestoreProbeCmd({ siteId }),
  },
];

function recoveryFilterMatch(site: Site, filter: RecoveryFilter): boolean {
  if (filter === "all") return true;
  return filter === "attention" ? weakness(site) > 0 : weakness(site) === 0;
}

function ExportRecoveryButton() {
  const data = useData();
  return (
    <button
      type="button"
      className="btn sm"
      disabled={data.source.kind !== "live" || data.source.stale}
      title={
        data.source.kind !== "live"
          ? "Disabled on fixture sample data"
          : data.source.stale
            ? "Disabled while live observation is stale"
            : "Export live recovery rows with provenance metadata"
      }
      onClick={() => {
        const hostId = data.observation?.host.host_id ?? "host";
        const payload = {
          schema: "rustiron-console-recovery-export/1",
          authoritative_evidence: data.source.kind === "live" && !data.source.stale,
          source: data.source,
          host_id: hostId,
          exported_at: new Date().toISOString(),
          recovery: data.recovery,
        };
        const blob = new Blob([JSON.stringify(payload, null, 2)], {
          type: "application/json;charset=utf-8",
        });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `rustiron-recovery-${hostId}.json`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
      }}
    >
      <Glyph icon={Download} />
      Export recovery JSON
    </button>
  );
}

function BackupRow({
  row,
  site,
  selection,
  live,
}: {
  row: RecoveryRow;
  site: Site;
  selection: Selection | null;
  live: boolean;
}) {
  return (
    <li className={rowClass}>
      {selection ? <RowCheck selection={selection} id={site.id} label={site.domain} /> : null}
      <div className="min-w-0 flex-1">
        <Link
          className={rowLinkClass}
          to="/sites/$siteId/recovery"
          params={{ siteId: site.id }}
          translate="no"
        >
          {site.domain}
        </Link>
        <p className="truncate text-sm text-muted-foreground">
          {row.snapshot ? `Newest backup ${row.snapshot}` : row.snapshotNote}
          {row.snapshot && row.exposure ? ` · ${row.exposure}` : ""}
          {row.receipt ? (
            <>
              {" · "}
              <span className="relative z-10">
                <ReceiptCell receipt={row.receipt} live={live} />
              </span>
            </>
          ) : null}
        </p>
      </div>
      <span className="hidden md:block">
        <EvidenceStrip marks={site.marks} />
      </span>
      <span className="flex justify-end sm:w-44">
        {row.restore ? (
          <RecoveryStateLabel state={row.restore} />
        ) : (
          <span className="muted">No restore test</span>
        )}
      </span>
    </li>
  );
}

function RecoveryList() {
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<RecoveryFilter>("all");
  const [sort, setSort] = useState<"weakest" | "name">("weakest");
  const selection = useSelection();
  const data = useData();
  const all = useMemo<RecoveryEntry[]>(() => {
    const byId = new Map(data.sites.map((s) => [s.id, s]));
    const out: RecoveryEntry[] = [];
    for (const row of data.recovery) {
      const site = byId.get(row.siteId);
      if (site) out.push({ row, site });
    }
    return out;
  }, [data.recovery, data.sites]);
  const attention = useMemo(() => all.filter(({ site }) => weakness(site) > 0).length, [all]);
  const rows = useMemo(
    () =>
      all
        .filter(({ row, site }) =>
          matches(query, site.domain, row.snapshot ?? "", row.receipt ?? ""),
        )
        .filter(({ site }) => recoveryFilterMatch(site, filter))
        .sort((a, b) =>
          sort === "name"
            ? a.site.domain.localeCompare(b.site.domain)
            : weakness(b.site) - weakness(a.site) || a.site.domain.localeCompare(b.site.domain),
        ),
    [all, query, filter, sort],
  );
  const paged = usePaged(rows, `${query}|${filter}|${sort}|${all.length}`);
  const bulk = all.length > 1;
  return (
    <>
      <ListToolbar
        filters={
          <FilterChips
            label="Show"
            value={filter}
            onChange={setFilter}
            options={[
              { value: "all", label: "All", count: all.length },
              { value: "attention", label: "Needs a look", count: attention },
              { value: "proven", label: "Every check passed", count: all.length - attention },
            ]}
          />
        }
      >
        <ListControls
          count={all.length}
          searchLabel="Find a website, backup, or receipt"
          query={query}
          onQuery={setQuery}
          sort={sort}
          onSort={setSort}
          sorts={[
            { value: "weakest", label: "Weakest first" },
            { value: "name", label: "Name A–Z" },
          ]}
        />
      </ListToolbar>
      <ListArea
        label="Backups by website"
        noun="websites"
        total={all.length}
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
              pageIds={paged.rows.map(({ site }) => site.id)}
              noun="websites"
            />
          ) : null
        }
        bottom={
          <BulkBar
            selection={selection}
            matchingIds={rows.map(({ site }) => site.id)}
            nameOf={(id) => data.sites.find((site) => site.id === id)?.domain ?? id}
            noun="websites"
            one="website"
            actions={recoveryBulkActions}
          />
        }
      >
        {paged.rows.map(({ row, site }) => (
          <BackupRow
            key={site.id}
            row={row}
            site={site}
            selection={bulk ? selection : null}
            live={data.source.kind === "live"}
          />
        ))}
      </ListArea>
    </>
  );
}

export function RecoveryPage() {
  const data = useData();
  return (
    <Page live>
      <div className="page-head">
        <SimpleHeader title="Backups" answer={<RecoveryAnswer data={data} />} />
        <ExportRecoveryButton />
      </div>
      <RecoveryTabs current="/recovery" />
      <BackupRestoreActionsPanel />
      {isRealHost(data.source) ? null : (
        <>
          <div className="attention err">
            <Glyph icon={CircleX} />
            <div className="att-body">
              <strong>Decryption test failed for portfolio.lab.test.</strong> snap_R3T6 could not be
              decrypted with the recovered repository key during the 11:20 drill. Later snapshots
              use the same key.
              <div className="att-meta">Receipt rcpt_2YB7 · 24 Oct, 11:31 UTC</div>
            </div>
            <Link
              className="btn sm"
              to="/recovery/evidence/$receiptId"
              params={{ receiptId: "rcpt_2YB7" }}
            >
              Inspect receipt
            </Link>
          </div>
        </>
      )}
      <div className="flex flex-col gap-4">
        <RecoveryList />
        <p className="text-xs text-muted-foreground">
          {data.source.kind === "live"
            ? `Repository: ${data.source.host.backup_destination ?? "none enrolled"} (lab store on the operator PC, not independent)`
            : isRealHost(data.source)
              ? "Repository: not observed"
              : "Repositories: offsite-b2 (independent provider) · local-stage"}
        </p>
        <QuietDetails
          title="The seven recovery checks"
          summary="Each is recorded separately; there is no combined “backup healthy” score."
        >
          <div className="mb-3">
            <EvidenceKey />
          </div>
          <ol className="grid g4 field-key">
            {[
              ["1 · Artifacts complete", "Every expected file and database artifact exists"],
              ["2 · Repository integrity checked", "Repository check covered this snapshot"],
              ["3 · Decryption tested", "Decrypted with a recovered key"],
              ["4 · Application consistency assessed", "File and database capture skew evaluated"],
              ["5 · Restored in isolation", "Restored into a fresh sandbox without egress"],
              ["6 · Health checks passed", "Restored site answered application probes"],
              ["7 · Independent copy confirmed", "A physically independent off-host copy exists"],
            ].map(([title, detail]) => (
              <li key={title}>
                <strong>{title}</strong>
                <p className="cap">{detail}</p>
              </li>
            ))}
          </ol>
        </QuietDetails>
      </div>
    </Page>
  );
}
