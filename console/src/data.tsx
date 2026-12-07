// One data source for every screen: the live read-only observation when the
// server has one, otherwise the mockup fixture. Screens never mix the two
// silently; the shell labels which one is showing and how old it is.
import { AUTH_REQUIRED_EVENT, consoleRequest } from "./console-request";
import {
  createContext,
  type ReactNode,
  useCallback,
  use,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";

import type { BackendStatus } from "./backend-server";
import {
  type HostService,
  hostServices,
  type OperationRow,
  operationRows,
  type RecoveryRow,
  recoveryRows,
  type Site,
  sites,
  type SiteSnapshot,
} from "./fixture";
import {
  isExecutorRefusal,
  isObservation,
  liveOperations,
  liveRecovery,
  liveServices,
  liveSiteSnapshots,
  liveSites,
  type Machine,
  type Observation,
} from "./live";

/** Older than this, a live observation is shown as stale. */
const STALE_MS = 60_000;
const POLL_MS = 15_000;

type Source =
  | { kind: "fixture" }
  | { kind: "loading" }
  | { kind: "live"; observedAt: number; stale: boolean; host: Observation["host"] }
  | { kind: "unavailable"; reason: string; notEnrolled?: true };

type Data = {
  source: Source;
  sites: Site[];
  operations: OperationRow[];
  recovery: RecoveryRow[];
  siteSnapshots: Record<string, SiteSnapshot[]>;
  services: HostService[];
  /** Live host status; null on fixture data or when the host read failed. */
  machine: Machine | null;
  /** The live journal snapshot; null on fixture data. */
  observation: Observation | null;
  /** W612 (CP04/D-090): live loopback backend adapter status; null when offline/unprobed. */
  backend: BackendStatus | null;
  /** True while an on-demand refresh is in flight. */
  refreshing: boolean;
  /** Re-reads /api/observation (or /api/coordinator/live). */
  /** Resolves true when a live or fixture observation arrived, false when it did not. */
  refresh: () => Promise<boolean>;
};

const noopRefresh = async () => false;

const fixture: Data = {
  source: { kind: "fixture" },
  sites,
  operations: operationRows,
  recovery: recoveryRows,
  siteSnapshots: {},
  services: hostServices,
  machine: null,
  observation: null,
  backend: null,
  refreshing: false,
  refresh: noopRefresh,
};

const loadingData: Data = {
  source: { kind: "loading" },
  sites: [],
  operations: [],
  recovery: [],
  siteSnapshots: {},
  services: [],
  machine: null,
  observation: null,
  backend: null,
  refreshing: false,
  refresh: noopRefresh,
};

const DataContext = createContext<Data>(fixture);

/**
 * W732 (QA-01): true unless the Console runs on its sample data. Loading and
 * unavailable sources are the real host with nothing known yet, so they never
 * fall back to sample content.
 */
export function isRealHost(source: Source): boolean {
  return source.kind !== "fixture";
}

/** The host's name for headings: the observed ID, the sample host, or "this host". */
export function hostLabel(source: Source): string {
  if (source.kind === "live") return source.host.host_id;
  return source.kind === "fixture" ? "lab-01" : "this host";
}

export function useData() {
  return use(DataContext);
}

type Reply =
  | { kind: "fixture" }
  | { kind: "unchanged" }
  | { kind: "live"; observation: Observation; observedAt: number; etag: string | null }
  | { kind: "unavailable"; reason: string; notEnrolled?: true };

/** W347: the executor answered EXECUTOR_NOT_ENROLLED; there is no journal to show. */
const notEnrolled: Reply = {
  kind: "unavailable",
  reason: "The executor is installed but not enrolled (EXECUTOR_NOT_ENROLLED)",
  notEnrolled: true,
};

/** W745 (QA-14): what failed and what to check, per server code (Runbook 38). */
const UNAVAILABLE_REASONS: Record<string, string> = {
  LIVE_SOURCE_NOT_CONFIGURED:
    "No observation file is configured; set RUSTIRON_OBSERVATION and enable rustiron-console-observe.timer (Runbook 38)",
  UNAUTHORIZED_PEER:
    "The coordinator refused the Console's user; run the Console as rustiron-coordinator (Runbook 38)",
  COORDINATOR_NOT_CONFIGURED: "No coordinator socket is configured (RUSTIRON_COORDINATOR_SOCKET)",
  DEPENDENCY_UNAVAILABLE:
    "The coordinator's inventory or executor is not answering; check rustiron-coordinator and rustiron-executor",
};

export function unavailableReason(status: number | null, code: string | null): string {
  if (status === null) return "The Console server did not answer";
  const reason = code === null ? undefined : UNAVAILABLE_REASONS[code];
  if (reason) return reason;
  return code ? `The server answered ${status} (${code})` : `The server answered ${status}`;
}

function parseObservationBody(raw: unknown, etag: string | null): Reply {
  const body = (raw ?? {}) as {
    source?: string;
    observed_at?: number;
    observation?: unknown;
  };
  if (body.source === "fixture") return { kind: "fixture" };
  if (isExecutorRefusal(body.observation)) return notEnrolled;
  if (typeof body.observed_at !== "number" || !isObservation(body.observation)) {
    return {
      kind: "unavailable",
      reason: "The server sent an observation this Console does not recognise",
    };
  }
  return { kind: "live", observation: body.observation, observedAt: body.observed_at, etag };
}

function handleErrorReply(status: number, raw: unknown): Reply {
  const errBody = (raw ?? {}) as { error?: unknown };
  const code = typeof errBody.error === "string" ? errBody.error : null;
  if (status === 401 && code === "AUTH_REQUIRED" && typeof window !== "undefined") {
    window.dispatchEvent(new Event(AUTH_REQUIRED_EVENT));
  }
  return { kind: "unavailable", reason: unavailableReason(status, code) };
}

async function loadFromEndpoint(endpoint: string, ifNoneMatch?: string | null): Promise<Reply> {
  const headers: Record<string, string> = {};
  if (ifNoneMatch) headers["if-none-match"] = ifNoneMatch;
  let res: Response;
  try {
    res = await fetch(endpoint, {
      method: "GET",
      cache: "no-store",
      credentials: "same-origin",
      headers,
    });
  } catch {
    return { kind: "unavailable", reason: unavailableReason(null, null) };
  }
  if (res.status === 304) return { kind: "unchanged" };
  const raw: unknown = await res.json().catch(() => null);
  if (!res.ok) return handleErrorReply(res.status, raw);
  return parseObservationBody(raw, res.headers?.get("etag") ?? null);
}

async function loadBackendStatus(): Promise<BackendStatus | null> {
  const reply = await consoleRequest<Partial<BackendStatus> | null>("/api/backend/status");
  if (!reply.ok || reply.data?.schema !== "rustiron-console-backend/1") return null;
  return reply.data as BackendStatus;
}

async function fetchLiveCycle(ifNoneMatch: string | null): Promise<{
  backend: BackendStatus | null;
  reply: Reply;
}> {
  const [backend, obsReply] = await Promise.all([
    loadBackendStatus(),
    loadFromEndpoint("/api/observation", ifNoneMatch),
  ]);
  if (obsReply.kind === "live" || obsReply.kind === "unchanged") {
    return { backend, reply: obsReply };
  }
  if (backend?.coordinator_configured) {
    return { backend, reply: await loadFromEndpoint("/api/coordinator/live") };
  }
  return { backend, reply: obsReply };
}

function unavailableData(
  reply: Extract<Reply, { kind: "unavailable" }>,
  backend: BackendStatus | null,
): Data {
  return {
    source: { ...reply },
    sites: [],
    operations: [],
    recovery: [],
    siteSnapshots: {},
    services: [],
    machine: null,
    observation: null,
    backend,
    refreshing: false,
    refresh: noopRefresh,
  };
}

function toData(
  observation: Observation,
  observedAt: number,
  now: number,
  backend: BackendStatus | null,
): Data {
  return {
    source: {
      kind: "live",
      observedAt,
      stale: now - observedAt > STALE_MS,
      host: observation.host,
    },
    sites: liveSites(observation),
    operations: liveOperations(observation),
    recovery: liveRecovery(observation),
    siteSnapshots: liveSiteSnapshots(observation),
    services: observation.machine ? liveServices(observation.machine) : [],
    machine: observation.machine ?? null,
    observation,
    backend,
    refreshing: false,
    refresh: noopRefresh,
  };
}

type LastLive = { observation: Observation; observedAt: number; etag: string | null };

function updateStaleFlag(prev: Data, observedAt: number, backend: BackendStatus | null): Data {
  const nextStale = Date.now() - observedAt > STALE_MS;
  if (prev.source.kind !== "live" || prev.source.stale === nextStale) return prev;
  return { ...prev, source: { ...prev.source, stale: nextStale }, backend };
}

function applyReplyData(
  reply: Exclude<Reply, { kind: "unchanged" }>,
  last: LastLive | null,
  backend: BackendStatus | null,
): { nextLast: LastLive | null; nextData: Data } {
  if (reply.kind === "fixture") {
    return { nextLast: null, nextData: { ...fixture, backend } };
  }
  if (reply.kind === "live") {
    return {
      nextLast: reply,
      nextData: toData(reply.observation, reply.observedAt, Date.now(), backend),
    };
  }
  if (last && !reply.notEnrolled) {
    // Keep the last observation visible, marked stale, rather than blanking.
    return {
      nextLast: last,
      nextData: toData(last.observation, last.observedAt, Number.POSITIVE_INFINITY, backend),
    };
  }
  // Not enrolled is a definite executor answer: an older journal view is not kept.
  return { nextLast: null, nextData: unavailableData(reply, backend) };
}

export function DataProvider({ children }: { children: ReactNode }) {
  // W736 (QA-05): nothing is known before the first reply; the sample data
  // appears only when the server says the Console runs on it.
  const [data, setData] = useState<Data>(loadingData);
  const [refreshing, setRefreshing] = useState(false);
  const apply = useRef(noopRefresh);
  useEffect(() => {
    let active = true;
    let seq = 0;
    let last: LastLive | null = null;
    async function refresh(manual = false): Promise<boolean> {
      if (manual && active) setRefreshing(true);
      const token = ++seq;
      const { backend, reply } = await fetchLiveCycle(last?.etag ?? null);
      if (!active || token !== seq) return false;
      setRefreshing(false);
      if (reply.kind === "unchanged") {
        const snapshot = last;
        if (snapshot) setData((prev) => updateStaleFlag(prev, snapshot.observedAt, backend));
        return true;
      }
      const applied = applyReplyData(reply, last, backend);
      last = applied.nextLast;
      setData(applied.nextData);
      return reply.kind !== "unavailable";
    }
    apply.current = () => refresh(true);
    void refresh(false);
    const timer = setInterval(() => {
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return;
      void refresh(false);
    }, POLL_MS);
    const onVisibility = () => {
      if (document.visibilityState === "visible") void refresh(false);
    };
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", onVisibility);
    }
    return () => {
      active = false;
      apply.current = noopRefresh;
      clearInterval(timer);
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", onVisibility);
      }
    };
  }, []);
  const refresh = useCallback(() => apply.current(), []);
  const value = useMemo(() => ({ ...data, refreshing, refresh }), [data, refreshing, refresh]);
  return <DataContext.Provider value={value}>{children}</DataContext.Provider>;
}
