// W890 (item 129): split from host-pages.tsx. The host overview.
import { MotionBeat } from "@/components/console/motion";
import { AnimatedNumber, FillMeter, usageTone } from "@/components/console/motion-kit";
import {
  AnswerLine,
  HealthTile,
  QuietDetails,
  SimpleHeader,
  type Tone,
} from "@/components/console/simple";
import { TrendChart, TrendLegend } from "@/components/console/trend-chart";
import { ActivityIcon, ClockIcon, CpuIcon, DatabaseIcon } from "lucide-animated";
import { Link } from "@/components/console/link";
import {
  Globe,
  CircleAlert,
  CircleCheck,
  CircleX,
  ClockAlert,
  RefreshCw,
  Server,
  TriangleAlert,
} from "lucide-react";
import { useState } from "react";
import { hostLabel, isRealHost, useData } from "./data";
import { OverviewFindingsPanel } from "./findings-panel";
import { type DiagnosisFinding, fixtureFindings, liveFindings } from "./platform-data";
import {
  clockSyncText,
  liveHostHistory,
  liveOverviewMetrics,
  type Machine,
  type OverviewMetrics,
} from "./live";
import { type HostService, type OperationRow, type Site, sites } from "./fixture";
import { EvidenceStrip, Glyph, Page, ResourceChart, trendRows } from "./ui";
import { SourceNote } from "./page-parts";

const ranges = ["1 hour", "6 hours", "24 hours", "7 days"] as const;

export function Range({ extra = false }: { extra?: boolean }) {
  const [current, setCurrent] = useState("24 hours");
  const items = extra ? [...ranges, "30 days" as const] : ranges;
  return (
    <div className="seg" role="group" aria-label="Time range">
      {items.map((item) => (
        <button
          key={item}
          type="button"
          aria-pressed={current === item}
          onClick={() => setCurrent(item)}
        >
          {item}
        </button>
      ))}
    </div>
  );
}

const fixtureOverviewMetrics: OverviewMetrics = {
  cpu: { value: "24", unit: "%", detail: "5-min average · 4 vCPU", width: "24%" },
  memory: { value: "56", unit: "%", detail: "4.5 GiB of 8 GiB in use", width: "56%" },
  disk: {
    extra: "/var",
    value: "71",
    unit: "%",
    detail: "113 GiB of 160 GiB · inodes 18%",
    width: "71%",
  },
  uptime: {
    value: "23",
    unit: " days",
    detail: "Booted 1 Oct 2026, 09:12 UTC",
    kernel: "Kernel 6.12.0-55",
  },
};

type DataSource = ReturnType<typeof useData>["source"];

/**
 * W732 (QA-01): the host status chip. Only a live or sample source may claim a
 * connection; loading and unavailable sources say so.
 */
export function hostSubtitle(
  machine: ReturnType<typeof useData>["machine"],
  source: ReturnType<typeof useData>["source"],
) {
  if (!machine) {
    return isRealHost(source)
      ? "Host status not observed"
      : "Profile almalinux10-ols-lsphp84 · rev 3";
  }
  const os = `${machine.os.name ?? "Unknown OS"} ${machine.os.version ?? ""}`.trim();
  return `${os} · SELinux ${machine.selinux ?? "not checked"} · ${clockSyncText(machine.clock)}`;
}

function hostStatus(source: DataSource) {
  if (source.kind === "loading") {
    return {
      tone: "muted",
      icon: CircleX,
      label: "Checking",
      note: "Reading the host observation",
    };
  }
  if (source.kind === "unavailable") {
    return {
      tone: "err",
      icon: CircleX,
      label: "Unavailable",
      note: "No observation of this host",
    };
  }
  if (source.kind === "live" && source.stale) {
    return { tone: "warn", icon: ClockAlert, label: "Stale", note: "" };
  }
  return {
    tone: "ok",
    icon: CircleCheck,
    label: "Connected",
    note: "Observed 24 Oct 2026, 16:42 UTC · 38 s ago",
  };
}

/** The footer of the Overview metric cards. */
function HostContext() {
  const { source, machine, refresh } = useData();
  const hostId = hostLabel(source);
  const status = hostStatus(source);
  return (
    <div className="host-ctx" aria-label="Host context">
      <div className="hc-id">
        <Glyph icon={Server} />
        <div>
          <strong>{hostId}</strong>
          <small>{hostSubtitle(machine, source)}</small>
        </div>
      </div>
      <span className="sep" />
      <div>
        <span className={`state ${status.tone}`}>
          <Glyph icon={status.icon} />
          {status.label}
        </span>
        <small>{source.kind === "live" ? <SourceNote /> : status.note} </small>
      </div>
      <button
        className="icon-btn"
        type="button"
        aria-label="Refresh observation"
        onClick={() => void refresh()}
      >
        <Glyph icon={RefreshCw} />
      </button>
    </div>
  );
}

function OverviewAttention() {
  return (
    <div className="attention err" role="status">
      <Glyph icon={TriangleAlert} />
      <div className="att-body">
        <strong>Operation needs attention.</strong> Configuration activation for{" "}
        <Link to="/sites/$siteId" params={{ siteId: "site_8KD2QW" }}>
          shop.lab.test
        </Link>{" "}
        stopped at the all-site probe; effect on 2 sites is uncertain. New operations on the global
        OpenLiteSpeed configuration are blocked.
        <div className="att-meta">
          Since 16:07 UTC · operation op_7Q2KX9 · read-only diagnosis remains available
        </div>
      </div>
      <Link className="btn sm" to="/operations/$operationId" params={{ operationId: "op_7Q2KX9" }}>
        Inspect operation
      </Link>
    </div>
  );
}

const fixtureSummaryServices = [
  { name: "OpenLiteSpeed", kind: "ok", state: "Running", note: "38 s" },
  { name: "LSPHP 8.4", kind: "ok", state: "Running", note: "38 s" },
  { name: "MariaDB 11.4", kind: "ok", state: "Running", note: "38 s" },
  { name: "Executor", kind: "ok", state: "Running", note: "38 s" },
  { name: "firewalld", kind: "unknown", state: "Not checked", note: "—" },
];

function overviewServices(isLive: boolean, services: HostService[]) {
  if (!isLive) return fixtureSummaryServices;
  return services.slice(0, 5).map((service) => {
    const kind =
      service.state === "Running" || service.state === "Synced"
        ? "ok"
        : service.state === "Failed"
          ? "err"
          : "unknown";
    return {
      name: service.name,
      kind,
      state: service.state,
      note: service.since === "—" ? "—" : service.since.replace(" UTC", ""),
    };
  });
}

function adoptedCount(list: Site[]) {
  const count = list.filter((site) => site.ownership === "Adopted").length;
  return count ? [{ count, label: "Adopted (serving not observed)", dot: "unknown" }] : [];
}

function overviewSiteCounts(isLive: boolean, list: Site[]) {
  if (!isLive) {
    return [
      { count: 6, label: "Serving", dot: "ok" },
      { count: 1, label: "Blocked by operation", dot: "err" },
      { count: 1, label: "Observed only", dot: "unknown" },
      { count: 8, label: "Registered sites", dot: null },
    ];
  }
  return [
    {
      count: list.filter((site) => site.ownership === "Created" && site.serving !== "Ejected")
        .length,
      label: "Created (serving not observed)",
      dot: "unknown",
    },
    // W372: adopted sites are listed only when the journal holds one.
    ...adoptedCount(list),
    {
      count: list.filter((site) => site.serving === "Quarantined").length,
      label: "Quarantined",
      dot: "err",
    },
    {
      count: list.filter((site) => site.serving === "Ejected").length,
      label: "Ejected",
      dot: "unknown",
    },
    { count: list.length, label: "Registered sites", dot: null },
  ];
}

function OverviewRecentOps({
  isLive,
  operations,
}: {
  isLive: boolean;
  operations: OperationRow[];
}) {
  if (isLive) {
    return (
      <ul className="list">
        {operations.slice(0, 4).map((row) => (
          <li key={`${row.action}-${row.id}`}>
            <Glyph icon={row.icon} />
            <span className="grow">
              <span className="t">
                {row.linked ? (
                  <Link to="/operations/$operationId" params={{ operationId: row.id }}>
                    {row.action}
                  </Link>
                ) : (
                  row.action
                )}
              </span>
              <span className="s">
                {row.resources} · {row.outcome.toLowerCase()}
              </span>
            </span>
            <span className="r">
              {row.started === "—" ? row.id : (row.started.split(", ")[1] ?? row.started)}
            </span>
          </li>
        ))}
      </ul>
    );
  }
  return (
    <ul className="list">
      <li>
        <Glyph icon={CircleAlert} />
        <span className="grow">
          <span className="t">Config activation</span>
          <span className="s">shop.lab.test · needs attention</span>
        </span>
        <span className="r">35m</span>
      </li>
      <li>
        <Glyph icon={CircleCheck} />
        <span className="grow">
          <span className="t">Backup capture</span>
          <span className="s">blog.lab.test · succeeded</span>
        </span>
        <span className="r">2h</span>
      </li>
      <li>
        <Glyph icon={CircleCheck} />
        <span className="grow">
          <span className="t">Restore probe</span>
          <span className="s">docs.lab.test · succeeded</span>
        </span>
        <span className="r">5h</span>
      </li>
      <li>
        <Glyph icon={CircleX} />
        <span className="grow">
          <span className="t">Site provision</span>
          <span className="s">news.lab.test · failed, partial</span>
        </span>
        <span className="r">1d</span>
      </li>
    </ul>
  );
}

const unobservedOverviewMetrics: OverviewMetrics = {
  cpu: { value: "—", unit: "", detail: "Not observed in this snapshot", width: "0%" },
  memory: { value: "—", unit: "", detail: "Not observed in this snapshot", width: "0%" },
  disk: {
    extra: "/var",
    value: "—",
    unit: "",
    detail: "Not observed in this snapshot",
    width: "0%",
  },
  uptime: {
    value: "—",
    unit: "",
    detail: "Run rustiron-control --host-status",
    kernel: "Not observed",
  },
};

export function resolveOverviewMetrics(isLive: boolean, machine: Machine | null): OverviewMetrics {
  if (machine) return liveOverviewMetrics(machine);
  return isLive ? unobservedOverviewMetrics : fixtureOverviewMetrics;
}

/** W787 (v0.3 item 58): the plain-language word and tone for a usage percentage. */
export function usageWord(value: string): { percent: number | null; word: string; tone: Tone } {
  const percent = Number.parseFloat(value);
  if (!Number.isFinite(percent)) return { percent: null, word: "Not observed", tone: "unknown" };
  const tone = usageTone(percent);
  const word = tone === "err" ? "High" : tone === "warn" ? "Busy" : "Normal";
  return { percent, word, tone };
}

function UsageTile({
  label,
  icon,
  metric,
  hash,
}: {
  label: string;
  icon: Parameters<typeof HealthTile>[0]["icon"];
  metric: OverviewMetrics["cpu"];
  hash: string;
}) {
  const usage = usageWord(metric.value);
  return (
    <HealthTile
      label={label}
      icon={icon}
      to="/host/metrics"
      hash={hash}
      word={usage.word}
      wordTone={usage.tone}
      value={
        usage.percent === null ? "—" : <AnimatedNumber value={usage.percent} suffix={metric.unit} />
      }
    >
      {usage.percent === null ? null : (
        <FillMeter
          value={usage.percent}
          label={`${label} in use`}
          tone={usage.tone === "unknown" ? "info" : usage.tone}
        />
      )}
      <span className="text-xs text-muted-foreground">{metric.detail}</span>
    </HealthTile>
  );
}

/** One sentence that answers "is my server fine?" before any panel. */
function overviewAnswer(
  isLive: boolean,
  findings: DiagnosisFinding[] | null,
): {
  tone: Tone;
  text: string;
} {
  if (!isLive) {
    return { tone: "err", text: "One operation needs attention. Everything else is running." };
  }
  if (findings === null) return { tone: "unknown", text: "No observation of this server yet." };
  const failed = findings.filter((f) => f.state === "fail").length;
  const warned = findings.filter((f) => f.state === "warn").length;
  if (failed > 0) {
    return {
      tone: "err",
      text: `${failed} ${failed === 1 ? "check fails" : "checks fail"} on this server.`,
    };
  }
  if (warned > 0) {
    return {
      tone: "warn",
      text: `${warned} ${warned === 1 ? "check needs" : "checks need"} a look.`,
    };
  }
  return { tone: "ok", text: "Everything checked on this server is healthy." };
}

function overviewFindings(
  isLive: boolean,
  data: ReturnType<typeof useData>,
): DiagnosisFinding[] | null {
  if (!isLive) return fixtureFindings;
  return data.observation ? liveFindings(data.observation, data.machine) : null;
}

function overviewChartText(isLive: boolean, hasHistory: boolean) {
  const chartSubtitle = !isLive
    ? "5-minute averages · UTC · disk is /var"
    : hasHistory
      ? "Collected host samples · UTC"
      : "Collecting host samples · history appears after the next observation";
  const chartLabel = hasHistory
    ? "Live CPU, memory and disk samples from the host"
    : "CPU, memory and disk usage over the last 24 hours, with a 25-minute gap in samples around 08:00";
  return { chartSubtitle, chartLabel };
}

export function Overview() {
  const data = useData();
  const isLive = isRealHost(data.source);
  const metrics = resolveOverviewMetrics(isLive, data.machine);
  const history = data.machine ? liveHostHistory(data.machine) : null;
  const summaryServices = overviewServices(isLive, data.services);
  const siteCounts = overviewSiteCounts(isLive, data.sites);
  const answer =
    data.source.kind === "loading"
      ? { tone: "unknown" as const, text: "Checking this server…" }
      : overviewAnswer(isLive, overviewFindings(isLive, data));
  const { chartSubtitle, chartLabel } = overviewChartText(isLive, history !== null);

  return (
    <Page live>
      <MotionBeat beat={0}>
        <div className="page-head">
          <SimpleHeader
            title="Host overview"
            answer={<AnswerLine tone={answer.tone}>{answer.text}</AnswerLine>}
            action={
              <Link className="btn primary" to="/sites/new">
                <Glyph icon={Globe} />
                Add website
              </Link>
            }
          />
          <HostContext />
        </div>
      </MotionBeat>
      {isLive ? null : (
        <MotionBeat beat={1}>
          <OverviewAttention />
        </MotionBeat>
      )}
      <MotionBeat beat={2}>
        <section className="grid g4" aria-label="Current metrics">
          <UsageTile label="CPU" icon={CpuIcon} metric={metrics.cpu} hash="cpu" />
          <UsageTile label="Memory" icon={ActivityIcon} metric={metrics.memory} hash="memory" />
          <UsageTile label="Disk" icon={DatabaseIcon} metric={metrics.disk} hash="disk" />
          <HealthTile
            label="Uptime"
            icon={ClockIcon}
            to="/host/metrics"
            word={metrics.uptime.value === "—" ? "Not observed" : "Running"}
            wordTone={metrics.uptime.value === "—" ? "unknown" : "ok"}
            value={
              <>
                {metrics.uptime.value}
                {metrics.uptime.unit ? (
                  <small className="text-base font-medium text-muted-foreground">
                    {metrics.uptime.unit}
                  </small>
                ) : null}
              </>
            }
          >
            <span className="text-xs text-muted-foreground">{metrics.uptime.detail}</span>
          </HealthTile>
        </section>
      </MotionBeat>
      <MotionBeat beat={3}>
        <div className="aside-grid">
          <section className="panel" aria-labelledby="hist-title">
            <div className="panel-head">
              <div>
                <h2 id="hist-title">Resource history</h2>
                <p className="cap">{chartSubtitle}</p>
              </div>
              <Link className="btn quiet sm" to="/host/metrics">
                View as table
              </Link>
            </div>
            {isLive && !history ? (
              <ResourceChart live history={null} label={chartLabel} />
            ) : (
              <>
                <TrendChart rows={trendRows(history)} label={chartLabel} />
                <TrendLegend />
              </>
            )}
          </section>
          <OverviewFindingsPanel />
        </div>
      </MotionBeat>
      <MotionBeat beat={4}>
        <OverviewSummaries siteCounts={siteCounts} backupSites={isLive ? data.sites : sites} />
      </MotionBeat>
      <MotionBeat beat={5}>
        <QuietDetails
          title="Server details"
          summary={`${summaryServices.length} services and the latest operations`}
        >
          <div className="grid g2">
            <article>
              <div className="panel-head">
                <h2>Services</h2>
                <Link to="/host/services">View all</Link>
              </div>
              <ul className="list">
                {summaryServices.map((service) => (
                  <li key={service.name}>
                    <span className={`dot ${service.kind}`} />
                    <span className="grow t">{service.name}</span>
                    <span className={`state ${service.kind}`}>{service.state}</span>
                    <span className="r">{service.note}</span>
                  </li>
                ))}
              </ul>
            </article>
            <article>
              <div className="panel-head">
                <h2>Recent operations</h2>
                <Link to="/operations">View all</Link>
              </div>
              <OverviewRecentOps isLive={isLive} operations={data.operations} />
            </article>
          </div>
        </QuietDetails>
      </MotionBeat>
    </Page>
  );
}

/** The website and backup summaries. */
function OverviewSummaries({
  siteCounts,
  backupSites,
}: {
  siteCounts: ReturnType<typeof overviewSiteCounts>;
  backupSites: Site[];
}) {
  return (
    <section className="grid g2" aria-label="Summaries">
      <article className="panel">
        <div className="panel-head">
          <h2>Websites</h2>
          <Link to="/sites">View all</Link>
        </div>
        <ul className="list tnum">
          {siteCounts.map((item) => (
            <li key={item.label}>
              <strong style={{ width: 28 }}>
                <AnimatedNumber value={item.count} />
              </strong>
              <span className={item.dot ? "grow" : "grow muted"}>{item.label}</span>
              {item.dot ? <span className={`dot ${item.dot}`} /> : null}
            </li>
          ))}
        </ul>
      </article>
      <article className="panel">
        <div className="panel-head">
          <h2>Backups</h2>
          <Link to="/recovery">View all</Link>
        </div>
        <ul className="list">
          {backupSites.slice(0, 4).map((site) => (
            <li key={site.id}>
              <span className="grow">
                <span className="t">{site.domain}</span>
                <span className="s">{site.operationDetail || site.operation}</span>
              </span>
              <EvidenceStrip marks={site.marks} />
            </li>
          ))}
        </ul>
      </article>
    </section>
  );
}
