// W890 (item 129): split from host-pages.tsx. The host overview.
import { MotionBeat } from "@/components/console/motion";
import { AnimatedNumber, FillMeter, HealthTile } from "@/components/console/motion-kit";
import { AnswerLine, QuietDetails, SimpleHeader, type Tone } from "@/components/console/simple";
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
import { Suspense, lazy, useMemo } from "react";
import { hostLabel, isRealHost, useData } from "./data";
import { OverviewFindingsPanel } from "./findings-panel";
import { type DiagnosisFinding, fixtureFindings, liveFindings } from "./platform-data";
import { liveHostHistory, type OverviewMetrics } from "./live";
import { type HostService, type OperationRow, type Site, sites } from "./fixture";
import { EvidenceStrip, Glyph, Page, ResourceChart, trendRows } from "./ui";
import { SourceNote } from "./page-parts";
import { hostSubtitle, resolveOverviewMetrics, usageWord } from "./host-shared";

// Lazy-load Recharts/d3/redux/immer so the Overview shell and hero metrics paint first.
const LazyTrendChart = lazy(() =>
  import("@/components/console/trend-chart").then((mod) => ({ default: mod.TrendChart })),
);

const TREND_SERIES = [
  { key: "cpu", label: "CPU", color: "var(--cpu)" },
  { key: "memory", label: "Memory", color: "var(--memory)" },
  { key: "disk", label: "Disk", color: "var(--disk)" },
] as const;

function TrendLegend() {
  return (
    <ul className="flex flex-wrap gap-4 text-xs text-muted-foreground" aria-label="Chart legend">
      {TREND_SERIES.map((s) => (
        <li key={s.key} className="flex items-center gap-1.5">
          <span
            className="size-2 rounded-full"
            style={{ background: s.color }}
            aria-hidden="true"
          />
          {s.label}
        </li>
      ))}
    </ul>
  );
}

type DataSource = ReturnType<typeof useData>["source"];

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
  observation: ReturnType<typeof useData>["observation"],
  machine: ReturnType<typeof useData>["machine"],
): DiagnosisFinding[] | null {
  if (!isLive) return fixtureFindings;
  return observation ? liveFindings(observation, machine) : null;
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

function OverviewHistoryPanel({
  isLive,
  history,
  rows,
  chartSubtitle,
  chartLabel,
}: {
  isLive: boolean;
  history: ReturnType<typeof liveHostHistory>;
  rows: ReturnType<typeof trendRows>;
  chartSubtitle: string;
  chartLabel: string;
}) {
  return (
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
          <Suspense fallback={<div style={{ height: 220 }} aria-hidden="true" />}>
            <LazyTrendChart rows={rows} label={chartLabel} />
          </Suspense>
          <TrendLegend />
        </>
      )}
    </section>
  );
}

export function Overview() {
  const data = useData();
  const isLive = isRealHost(data.source);
  const metrics = useMemo(
    () => resolveOverviewMetrics(isLive, data.machine),
    [isLive, data.machine],
  );
  const history = useMemo(
    () => (data.machine ? liveHostHistory(data.machine) : null),
    [data.machine],
  );
  const findings = useMemo(
    () => overviewFindings(isLive, data.observation, data.machine),
    [isLive, data.observation, data.machine],
  );
  const rows = useMemo(() => (isLive && !history ? [] : trendRows(history)), [isLive, history]);
  const summaryServices = useMemo(
    () => overviewServices(isLive, data.services),
    [isLive, data.services],
  );
  const siteCounts = useMemo(() => overviewSiteCounts(isLive, data.sites), [isLive, data.sites]);
  const answer =
    data.source.kind === "loading"
      ? { tone: "unknown" as const, text: "Checking this server…" }
      : overviewAnswer(isLive, findings);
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
          <OverviewHistoryPanel
            isLive={isLive}
            history={history}
            rows={rows}
            chartSubtitle={chartSubtitle}
            chartLabel={chartLabel}
          />
          <OverviewFindingsPanel findings={findings ?? []} />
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
