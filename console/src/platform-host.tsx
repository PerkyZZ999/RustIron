// W858 (item 83): the host Diagnoses and Updates pages.
import { Link } from "@/components/console/link";
import { ChevronDown, ChevronRight, Copy, Terminal } from "lucide-react";
import { useState } from "react";
import { AnswerLine, QuietDetails, SimpleHeader, type Tone } from "@/components/console/simple";
import { isRealHost, useData } from "./data";
import {
  type AppRecord,
  type DiagnosisFinding,
  liveSupportComponents,
  type MigrationRecord,
  type SupportComponent,
} from "./platform-data";
import { FindingChip, OwnerBadge, hostFindings } from "./findings-panel";
import { InspectorPanel, useDrawerSelection } from "./inspector";
import { copyText, Crumbs, Glyph, Page, DataTable } from "./ui";
import { ageText } from "./page-parts";
import { releaseSummary, type UpdateCheck, useUpdateCheck } from "./update-check";

function FindingRows({
  items,
  selectedId,
  showSeen,
  onSelect,
}: {
  items: DiagnosisFinding[];
  selectedId: string | null;
  showSeen: boolean;
  onSelect: (id: string) => void;
}) {
  return (
    <>
      {items.map((f) => (
        <tr key={f.id} className={selectedId === f.id ? "selected" : undefined}>
          <td>
            <FindingChip state={f.state} />
          </td>
          <td>
            <button
              type="button"
              className="row-btn"
              style={{ fontFamily: "var(--font)" }}
              onClick={() => onSelect(f.id)}
            >
              {f.check}
            </button>
          </td>
          <td className="mono">{f.subject}</td>
          <td>
            <OwnerBadge owner={f.owner} />
          </td>
          {showSeen ? <td>{f.seen}</td> : null}
        </tr>
      ))}
    </>
  );
}

function FindingInspector({
  finding,
  copiedId,
  onCopy,
  onClose,
}: {
  finding: DiagnosisFinding;
  copiedId: string | null;
  onCopy: (id: string, text: string) => void;
  onClose: () => void;
}) {
  return (
    <InspectorPanel
      ariaLabel="Finding details"
      title={finding.check}
      subtitle="Host diagnosis details"
      closeLabel="Close finding details"
      onClose={onClose}
    >
      <div className="row" style={{ gap: 8 }}>
        <FindingChip state={finding.state} />
        <OwnerBadge owner={finding.owner} prefix="owner: " />
      </div>
      <dl className="kv">
        <dt>Subject</dt>
        <dd className="mono">{finding.subject}</dd>
        <dt>Reason</dt>
        <dd>{finding.reason}</dd>
        <dt>Action</dt>
        <dd>{finding.action}</dd>
      </dl>
      {finding.command ? (
        <div>
          <div className="row" style={{ justifyContent: "space-between", marginBottom: 6 }}>
            <span className="cap">
              <Glyph icon={Terminal} /> Run on host as root
            </span>
            <button
              type="button"
              className="btn quiet sm"
              onClick={() => onCopy(finding.id, finding.command ?? "")}
            >
              <Glyph icon={Copy} />
              {copiedId === finding.id ? "Copied" : "Copy"}
            </button>
          </div>
          <pre className="code signed-bytes">{finding.command}</pre>
        </div>
      ) : null}
      <div className="insp-actions">
        <Link
          className="btn quiet sm"
          to="/help/$slug"
          params={{ slug: finding.guideSlug ?? "security-and-diagnoses" }}
        >
          {finding.runbook ?? "Open Docs & KB guide"}
        </Link>
      </div>
    </InspectorPanel>
  );
}

function diagnosisSummaryMessage(failCount: number, warnCount: number, unknownCount: number) {
  if (failCount > 0) return "Resolve failing checks before making host changes.";
  if (warnCount > 0) return "Warnings require review; critical checks are passing.";
  if (unknownCount > 0) {
    return `All observable checks passed; ${unknownCount} root-only host check(s) require shell verification.`;
  }
  return "All observed host checks passed.";
}

function DiagnosesSummaryBar({
  findings,
  passedCount,
}: {
  findings: DiagnosisFinding[];
  passedCount: number;
}) {
  const failCount = findings.filter((f) => f.state === "fail").length;
  const unknownCount = findings.filter((f) => f.state === "unknown").length;
  const warnCount = findings.filter((f) => f.state === "warn").length;
  const worst: DiagnosisFinding["state"] =
    failCount > 0 ? "fail" : unknownCount > 0 ? "unknown" : warnCount > 0 ? "warn" : "ok";
  return (
    <section className="panel diag-summary" aria-label="Diagnosis summary">
      <div className="row" style={{ gap: 12 }}>
        <FindingChip state={worst} />
        <span className="muted">{diagnosisSummaryMessage(failCount, warnCount, unknownCount)}</span>
      </div>
      <div className="diag-counts">
        <span className="diag-stat">
          <strong>{failCount}</strong> fail
        </span>
        <span className="diag-stat">
          <strong>{unknownCount}</strong> unknown
        </span>
        <span className="diag-stat">
          <strong>{warnCount}</strong> warn
        </span>
        <span className="diag-stat">
          <strong>{passedCount}</strong> ok
        </span>
        <span className="cap">Nothing was changed.</span>
      </div>
    </section>
  );
}

function DiagnosesTableCard({
  open,
  passed,
  selectedId,
  passedOpen,
  onTogglePassed,
  onSelect,
}: {
  open: DiagnosisFinding[];
  passed: DiagnosisFinding[];
  selectedId: string | null;
  passedOpen: boolean;
  onTogglePassed: () => void;
  onSelect: (id: string) => void;
}) {
  return (
    <div className="panel flush">
      <DataTable
        label="Open host diagnosis findings"
        columns={["State", "Check", "Subject", "Owner", "Seen"]}
      >
        {open.length === 0 ? (
          <tr>
            <td colSpan={5} className="muted">
              No failing, unknown, or warning findings.
            </td>
          </tr>
        ) : (
          <FindingRows items={open} selectedId={selectedId} showSeen onSelect={onSelect} />
        )}
      </DataTable>
      <button
        type="button"
        className="disc-btn"
        aria-expanded={passedOpen}
        onClick={onTogglePassed}
      >
        <span>Passed checks · {passed.length}</span>
        <Glyph icon={passedOpen ? ChevronDown : ChevronRight} />
      </button>
      {passedOpen ? (
        <DataTable
          label="Passed host diagnosis checks"
          columns={["State", "Check", "Subject", "Owner", "Seen"]}
        >
          <FindingRows items={passed} selectedId={selectedId} showSeen onSelect={onSelect} />
        </DataTable>
      ) : null}
    </div>
  );
}

/** W789 (v0.3 item 59): "Which apps run here?" */
export function AppsAnswer({ apps, loading }: { apps: AppRecord[]; loading: boolean }) {
  if (loading) return <AnswerLine tone="unknown">Checking this server…</AnswerLine>;
  if (apps.length === 0) return <AnswerLine tone="unknown">No apps deployed yet.</AnswerLine>;
  const down = apps.filter((app) => app.servingKind !== "ok");
  const count = `${apps.length} ${apps.length === 1 ? "app" : "apps"}`;
  if (down.length === 0) return <AnswerLine tone="ok">{count}, all serving.</AnswerLine>;
  return (
    <AnswerLine tone={down.some((app) => app.servingKind === "err") ? "err" : "warn"}>
      {count}. Not serving normally: {down.map((app) => app.hostname).join(", ")}.
    </AnswerLine>
  );
}

/** W789: "What am I moving in, and how far is it?" */
export function MigrationAnswer({
  migrations,
  loading,
}: {
  migrations: MigrationRecord[];
  loading: boolean;
}) {
  if (loading) return <AnswerLine tone="unknown">Checking this server…</AnswerLine>;
  if (migrations.length === 0) {
    return <AnswerLine tone="unknown">No migrations recorded yet.</AnswerLine>;
  }
  const imported = migrations.filter((m) => m.importState === "ok").length;
  const failed = migrations.filter(
    (m) => m.importState === "fail" || m.dryRunState === "fail",
  ).length;
  const text = `${imported} of ${migrations.length} ${migrations.length === 1 ? "migration" : "migrations"} imported${failed > 0 ? `, ${failed} stopped` : ""}.`;
  return (
    <AnswerLine tone={failed > 0 ? "warn" : imported === migrations.length ? "ok" : "unknown"}>
      {text}
    </AnswerLine>
  );
}

/** W788 (v0.3 item 58): "Is anything wrong?" in one sentence. */
function diagnosesTone(open: DiagnosisFinding[]): Tone {
  if (open.some((f) => f.state === "fail")) return "err";
  if (open.some((f) => f.state === "warn")) return "warn";
  return open.length > 0 ? "unknown" : "ok";
}

function diagnosesText(open: DiagnosisFinding[]): string {
  if (open.length === 0) return "Nothing is wrong in this observation.";
  const failed = open.filter((f) => f.state === "fail").length;
  const warned = open.filter((f) => f.state === "warn").length;
  const unknown = open.length - failed - warned;
  const parts = [
    failed > 0 ? `${failed} ${failed === 1 ? "problem" : "problems"}` : "",
    warned > 0 ? `${warned} ${warned === 1 ? "warning" : "warnings"}` : "",
    unknown > 0 ? `${unknown} not checked` : "",
  ].filter(Boolean);
  return `${parts.join(", ")}. Open one to see what to do.`;
}

export function HostDiagnosesPage() {
  const data = useData();
  const findings = hostFindings(data);
  const open = findings.filter((f) => f.state !== "ok");
  const passed = findings.filter((f) => f.state === "ok");
  // Never call a server healthy before anything was observed.
  const observed = !isRealHost(data.source) || data.observation !== null;
  const hasAlerts = open.some((f) => f.state === "fail" || f.state === "warn");
  const [selectedId, setSelectedId] = useDrawerSelection<string>();
  const [passedOpen, setPassedOpen] = useState(!hasAlerts && passed.length > 0);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const selected = findings.find((f) => f.id === selectedId) ?? null;

  async function handleCopy(id: string, text: string) {
    if (await copyText(text, "Command copied")) setCopiedId(id);
  }

  return (
    <Page live>
      <Crumbs items={[{ href: "/", label: "Overview" }, { label: "Host diagnoses" }]} />
      <div className="page-head">
        <SimpleHeader
          title="Host diagnoses"
          answer={
            observed ? (
              <AnswerLine tone={diagnosesTone(open)}>{diagnosesText(open)}</AnswerLine>
            ) : (
              <AnswerLine tone="unknown">
                {data.source.kind === "loading"
                  ? "Checking this server…"
                  : "No observation of this server yet."}
              </AnswerLine>
            )
          }
        />
      </div>
      <DiagnosesSummaryBar findings={findings} passedCount={passed.length} />

      <DiagnosesTableCard
        open={open}
        passed={passed}
        selectedId={selected?.id ?? null}
        passedOpen={passedOpen}
        onTogglePassed={() => setPassedOpen((prev) => !prev)}
        onSelect={(id) => setSelectedId((cur) => (cur === id ? null : id))}
      />

      {selected ? (
        <FindingInspector
          finding={selected}
          copiedId={copiedId}
          onCopy={handleCopy}
          onClose={() => setSelectedId(null)}
        />
      ) : null}
    </Page>
  );
}

function ReleaseStatus({ check }: { check: UpdateCheck }) {
  const summary = releaseSummary(check);
  return (
    <section className="panel" aria-label="RustIron release">
      <AnswerLine tone={summary.tone}>{summary.text}</AnswerLine>
      {check.kind === "checked" ? (
        <dl className="kv">
          <dt>Installed</dt>
          <dd className="mono">{check.installed ?? "Untracked"}</dd>
          <dt>Latest signed</dt>
          <dd className="mono">
            {check.latest ?? "None"} ({check.channel})
          </dd>
          <dt>Checked</dt>
          <dd>{ageText(check.checkedAt)}, every 6 h</dd>
          {check.migrationRequired ? (
            <>
              <dt>Journal</dt>
              <dd>The update migrates the journal schema; review Runbook 16 first.</dd>
            </>
          ) : null}
        </dl>
      ) : null}
      {check.kind === "failed" ? (
        <p className="cap">Checked {ageText(check.checkedAt)}; it retries hourly.</p>
      ) : null}
      {check.kind === "checked" && check.updateAvailable ? (
        <p className="cap">
          Plan and apply the signed update from the server CLI with{" "}
          <code>rustiron-host updater plan</code>, then <code>updater apply</code>.
        </p>
      ) : null}
    </section>
  );
}

function updatesTone(inRange: number, installed: number, unobserved: number): Tone {
  if (unobserved > 0) return "unknown";
  return inRange === installed ? "ok" : "warn";
}

export function HostUpdatesPage() {
  const data = useData();
  const releaseCheck = useUpdateCheck();
  const isLive = isRealHost(data.source);
  const components: SupportComponent[] = liveSupportComponents(data.machine, isLive);
  const [selectedId, setSelectedId] = useDrawerSelection<string>();
  const selected = components.find((c) => c.id === selectedId) ?? null;
  const inRange = components.filter((c) => c.state === "supported").length;
  const optionalAbsent = components.filter((c) => c.state === "optional").length;
  const installedCount = components.length - optionalAbsent;
  const unobservedCount = components.filter((c) => c.state === "unknown").length;
  const buildLabel = isLive
    ? data.machine?.os.version
      ? `AlmaLinux ${data.machine.os.version}`
      : (data.observation?.host.host_id ?? "Enrolled host")
    : "AlmaLinux 10";

  return (
    <Page live>
      <Crumbs items={[{ href: "/", label: "Overview" }, { label: "Host updates" }]} />
      <div className="page-head">
        <SimpleHeader
          title="Host updates"
          answer={
            <AnswerLine tone={updatesTone(inRange, installedCount, unobservedCount)}>
              {unobservedCount > 0
                ? `${inRange} of ${installedCount} components are in a supported series; ${unobservedCount} not observed.`
                : inRange === installedCount
                  ? `All ${installedCount} components are in a supported series.`
                  : `${installedCount - inRange} of ${installedCount} components are outside a supported series.`}
            </AnswerLine>
          }
          action={
            <Link
              className="btn quiet sm"
              to="/help/$slug"
              params={{ slug: "updates-and-releases" }}
            >
              Update guide
            </Link>
          }
        />
      </div>

      <ReleaseStatus check={releaseCheck} />

      <QuietDetails summary={`${buildLabel} · verified updates with automatic rollback`}>
        <dl className="kv">
          <dt>Server platform</dt>
          <dd>{buildLabel}</dd>
          <dt>Version policy</dt>
          <dd>Supported stack: pinned versions and security advisory checks</dd>
          <dt>Optional</dt>
          <dd>{optionalAbsent} optional components not installed</dd>
        </dl>
        <p className="cap">
          Run stack updates from the server CLI to apply verified updates with automatic rollback.
        </p>
      </QuietDetails>

      <div className="panel flush">
        <DataTable
          label="Support matrix components"
          columns={["Component", "Series", "Observed", "Minimum patch", "End of life", "State"]}
        >
          {components.map((comp) => (
            <tr key={comp.id} className={selected?.id === comp.id ? "selected" : undefined}>
              <td>
                <button
                  type="button"
                  className="row-btn"
                  style={{ fontFamily: "var(--font)" }}
                  onClick={() => setSelectedId((cur) => (cur === comp.id ? null : comp.id))}
                >
                  {comp.component}
                </button>
              </td>
              <td>{comp.series}</td>
              <td className="mono">{comp.observed}</td>
              <td className="mono">{comp.minimumPatch}</td>
              <td>{comp.endOfLife}</td>
              <td>
                <span
                  className={
                    comp.state === "supported"
                      ? "pill ok"
                      : comp.state === "optional"
                        ? "pill"
                        : "pill warn"
                  }
                >
                  {comp.stateLabel}
                </span>
              </td>
            </tr>
          ))}
        </DataTable>
      </div>

      {selected ? (
        <InspectorPanel
          ariaLabel="Component details"
          title={`${selected.component} ${selected.series}`}
          closeLabel="Close component details"
          onClose={() => setSelectedId(null)}
        >
          <dl className="kv">
            <dt>Package pin</dt>
            <dd className="mono">{selected.packagePin}</dd>
            <dt>Minimum patch</dt>
            <dd className="mono">{selected.minimumPatch}</dd>
            <dt>End of life</dt>
            <dd>{selected.endOfLife}</dd>
          </dl>
          <p className="muted">{selected.note}</p>
          <div className="insp-actions">
            <Link
              className="btn quiet sm"
              to="/help/$slug"
              params={{ slug: "updates-and-releases" }}
            >
              Product &amp; stack updates guide
            </Link>
          </div>
        </InspectorPanel>
      ) : null}
    </Page>
  );
}
