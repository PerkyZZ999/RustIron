// W890 (item 129): split from host-pages.tsx. Host metrics.
import { AnswerLine, SimpleHeader, type Tone } from "@/components/console/simple";
import { ListChecks, ChevronDown, Download, Info } from "lucide-react";
import { useMemo } from "react";
import { hostLabel, isRealHost, useData } from "./data";
import { triggerCsvDownload } from "./live-coordinator";
import { inodeUseText, hostHistoryCaption, liveHostHistory, type Machine } from "./live";
import { Crumbs, Glyph, Page, ResourceChart, TableScroll } from "./ui";
import { Range, resolveOverviewMetrics, usageWord } from "./host-shared";

function InodeMeta({ disk }: { disk: Machine["disk"] | undefined }) {
  if (!disk) return null;
  return <span className="meta">{inodeUseText(disk) ?? "Inodes not observed"}</span>;
}

function exportMetricsCsv(hostId: string, history: ReturnType<typeof liveHostHistory>) {
  if (!history) return;
  const rows: string[][] = [["timestamp_utc", "cpu_pct", "memory_pct", "disk_pct"]];
  for (const s of history.samples) {
    rows.push([
      new Date(s.t * 1000).toISOString(),
      s.cpu === null ? "" : String(s.cpu),
      s.mem === null ? "" : String(s.mem),
      s.disk === null ? "" : String(s.disk),
    ]);
  }
  triggerCsvDownload(`rustiron-metrics-${hostId}.csv`, rows);
}

/** W788 (v0.3 item 58): "How busy is the server?" with a word per resource. */
function metricsAnswer(
  source: ReturnType<typeof useData>["source"],
  machine: Machine | null,
): { tone: Tone; text: string } {
  if (source.kind === "loading") return { tone: "unknown", text: "Checking this server…" };
  const metrics = resolveOverviewMetrics(isRealHost(source), machine);
  const parts = [
    ["CPU", usageWord(metrics.cpu.value)],
    ["memory", usageWord(metrics.memory.value)],
    ["disk", usageWord(metrics.disk.value)],
  ] as const;
  if (parts.every(([, u]) => u.percent === null)) {
    return { tone: "unknown", text: "No resource use observed yet." };
  }
  const tone: Tone = parts.some(([, u]) => u.tone === "err")
    ? "err"
    : parts.some(([, u]) => u.tone === "warn")
      ? "warn"
      : "ok";
  const text = parts
    .map(
      ([name, u]) =>
        `${name} ${u.percent === null ? "not observed" : `${u.percent}% (${u.word.toLowerCase()})`}`,
    )
    .join(", ");
  return { tone, text: `${text.charAt(0).toUpperCase()}${text.slice(1)}.` };
}

export function HostMetrics() {
  const data = useData();
  const isLive = isRealHost(data.source);
  const history = useMemo(
    () => (data.machine ? liveHostHistory(data.machine) : null),
    [data.machine],
  );
  const answer = useMemo(
    () => metricsAnswer(data.source, data.machine),
    [data.source, data.machine],
  );
  const hostId = hostLabel(data.source);
  const diskPath = data.machine?.disk.path ?? "/var";

  return (
    <Page live>
      <Crumbs items={[{ href: "/", label: "Overview" }, { label: "Host metrics" }]} />
      <div className="page-head">
        <SimpleHeader
          title="Host metrics"
          answer={<AnswerLine tone={answer.tone}>{answer.text}</AnswerLine>}
        />
        <div className="head-actions">
          {isLive ? null : <Range extra />}
          <button
            className="btn sm"
            type="button"
            disabled={!history}
            onClick={() => exportMetricsCsv(hostId, history)}
          >
            <Glyph icon={Download} />
            Export CSV
          </button>
        </div>
      </div>
      {isLive ? (
        <div className="attention info">
          <Glyph icon={Info} />
          <div className="att-body">
            <strong>{history ? hostHistoryCaption(history) : "Collecting host samples."}</strong>{" "}
            {history
              ? "Gaps stay as gaps, not zeros."
              : "History appears after the next observation."}
            <div className="att-meta">Source: rustiron-control on the host</div>
          </div>
        </div>
      ) : (
        <div className="attention info">
          <Glyph icon={Info} />
          <div className="att-body">
            <strong>25-minute collection gap.</strong> No samples between 07:55 and 08:20 UTC while
            the observer restarted after a package update. Gaps are shown as gaps, not zeros.
            <div className="att-meta">Source: rustiron-observer journal · 24 Oct 2026</div>
          </div>
        </div>
      )}
      <section className="panel" id="cpu">
        <div className="panel-head">
          <div>
            <h2 className="c-cpu">CPU</h2>
            <p className="cap">
              {isLive
                ? "5-minute load as a percent of vCPU · UTC"
                : "5-minute average of all 4 vCPU · UTC"}
            </p>
          </div>
        </div>
        <ResourceChart
          live={isLive}
          history={history}
          label={
            history
              ? "Live CPU samples from the host"
              : "CPU usage over 24 hours with a collection gap"
          }
          height={180}
          only="cpu"
        />
      </section>
      <section className="panel" id="memory">
        <div className="panel-head">
          <h2 className="c-mem">Memory</h2>
        </div>
        <ResourceChart
          live={isLive}
          history={history}
          label={
            history
              ? "Live memory samples from the host"
              : "Memory usage over 24 hours with a collection gap"
          }
          height={180}
          only="mem"
        />
      </section>
      <section className="panel" id="disk">
        <div className="panel-head">
          <h2 className="c-disk">Disk {diskPath}</h2>
          <InodeMeta disk={data.machine?.disk} />
        </div>
        <ResourceChart
          live={isLive}
          history={history}
          label={
            history
              ? "Live disk samples from the host"
              : "Disk usage over 24 hours with a collection gap"
          }
          height={180}
          only="disk"
        />
      </section>
      {history ? (
        <details className="disclose">
          <summary>
            <Glyph icon={ListChecks} />
            <span>Collected samples ({history.samples.length} observations)</span>
            <Glyph icon={ChevronDown} className="chev" />
          </summary>
          <div className="d-body">
            <TableScroll label="Collected host metric samples">
              <table className="data tnum">
                <thead>
                  <tr>
                    <th scope="col">Timestamp (UTC)</th>
                    <th scope="col">CPU %</th>
                    <th scope="col">Memory %</th>
                    <th scope="col">Disk %</th>
                  </tr>
                </thead>
                <tbody>
                  {history.samples
                    .slice(-50)
                    .reverse()
                    .map((s) => (
                      <tr key={s.t}>
                        <td className="mono">
                          {new Date(s.t * 1000).toISOString().replace("T", " ").slice(0, 19)}
                        </td>
                        <td>{s.cpu === null ? "—" : `${s.cpu}%`}</td>
                        <td>{s.mem === null ? "—" : `${s.mem}%`}</td>
                        <td>{s.disk === null ? "—" : `${s.disk}%`}</td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </TableScroll>
          </div>
        </details>
      ) : null}
    </Page>
  );
}
