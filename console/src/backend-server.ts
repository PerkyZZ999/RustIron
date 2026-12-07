// W612 (P29 Slice 4 / CP04): D-090 hardened loopback HTTP read-only backend
// adapter for the Rustiron Console. Enforces loopback Host allowlist against
// DNS rebinding, zero CORS, GET/HEAD-only methods, strict CSP, and bounded
// error responses without data leaks.
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readFileSync } from "node:fs";
import { extname, join, resolve, sep } from "node:path";
import {
  type CoordinatorErrorCode,
  type CoordinatorResult,
  coordinatorDoctor,
  coordinatorDraftList,
  coordinatorEvidenceExport,
  coordinatorOperationStatus,
  coordinatorSiteInspect,
  coordinatorSiteList,
} from "./coordinator-client";
import { observationResponse, updateCheckResponse } from "./observation-route";

export const D090_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";

export const D090_SECURITY_HEADERS: Record<string, string> = {
  "content-security-policy": D090_CSP,
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=()",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
  "cache-control": "no-store",
};

export const HSTS_HEADER = "max-age=31536000; includeSubDomains";

export type BackendStatus = {
  schema: "rustiron-console-backend/1";
  mode: "read_only" | "write_opt_in";
  d090_hardened: true;
  write_workflows_enabled: boolean;
  observation_configured: boolean;
  coordinator_configured: boolean;
  coordinator_reachable: boolean;
  doctor: unknown;
};

export function allowedLoopbackHosts(port: number): Set<string> {
  return new Set([`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`]);
}

/**
 * Builds the D-090 Host allowlist: always includes the loopback listener hosts, plus
 * the exact hostname[:port] from an explicitly configured `RUSTIRON_CONSOLE_ORIGIN`
 * when serving behind a TLS reverse proxy (Runbook 38).
 */
export function allowedConsoleHosts(port: number, origin?: string): Set<string> {
  const hosts = allowedLoopbackHosts(port);
  if (!origin?.trim()) return hosts;
  try {
    const parsed = new URL(origin.trim());
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      hosts.add(parsed.host.toLowerCase());
    }
  } catch {
    // Ignore malformed origin; fail closed to loopback-only hosts.
  }
  return hosts;
}

export function jsonReply(
  status: number,
  body: unknown,
  extraHeaders?: Record<string, string>,
): Response {
  return Response.json(body, {
    status,
    headers: { ...D090_SECURITY_HEADERS, ...extraHeaders },
  });
}

export function withD090Headers(
  response: Response,
  options?: { hsts?: boolean; preserveCacheControl?: boolean },
): Response {
  const headers = new Headers(response.headers);
  const existingCache = options?.preserveCacheControl ? headers.get("cache-control") : null;
  for (const [key, value] of Object.entries(D090_SECURITY_HEADERS)) {
    headers.set(key, value);
  }
  if (existingCache) {
    headers.set("cache-control", existingCache);
  }
  if (options?.hsts) {
    headers.set("strict-transport-security", HSTS_HEADER);
  }
  // D-090 explicitly forbids CORS headers on the loopback console listener.
  headers.delete("access-control-allow-origin");
  headers.delete("access-control-allow-credentials");
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function originMatchesHost(origin: string, allowedHosts: ReadonlySet<string>): boolean {
  try {
    return allowedHosts.has(new URL(origin).host.toLowerCase());
  } catch {
    return false;
  }
}

/** W635 (M-02): shared loopback Host + same-origin Origin + Sec-Fetch-Site write guard. */
export function checkSameOriginMutation(
  req: Request,
  allowedHosts: ReadonlySet<string>,
): Response | null {
  const host = req.headers.get("host")?.toLowerCase() ?? "";
  if (!allowedHosts.has(host)) return jsonReply(421, { error: "MISDIRECTED_HOST" });
  const origin = req.headers.get("origin");
  if (origin && !originMatchesHost(origin, allowedHosts)) {
    return jsonReply(403, { error: "CROSS_ORIGIN_DENIED" });
  }
  const fetchSite = req.headers.get("sec-fetch-site");
  if (fetchSite && fetchSite !== "same-origin" && fetchSite !== "none") {
    return jsonReply(403, { error: "CROSS_SITE_DENIED" });
  }
  const mutating = req.method !== "GET" && req.method !== "HEAD";
  if (mutating && !origin && fetchSite !== "same-origin") {
    return jsonReply(403, { error: "ORIGIN_REQUIRED" });
  }
  return null;
}

/** Enforces D-090 Host allowlist, zero-CORS same-origin check, and GET/HEAD-only methods. */
export function checkD090Request(
  request: Request,
  allowedHosts: ReadonlySet<string>,
): Response | null {
  const host = request.headers.get("host")?.trim().toLowerCase() ?? "";
  if (!host || !allowedHosts.has(host)) {
    return jsonReply(421, { error: "HOST_NOT_ALLOWED" });
  }
  const origin = request.headers.get("origin");
  if (origin !== null) {
    const normalized = origin.trim().toLowerCase();
    if (normalized !== `http://${host}` && normalized !== `https://${host}`) {
      return jsonReply(403, { error: "CROSS_ORIGIN_FORBIDDEN" });
    }
  }
  if (request.method !== "GET" && request.method !== "HEAD") {
    return jsonReply(405, { error: "METHOD_NOT_ALLOWED" }, { allow: "GET, HEAD" });
  }
  return null;
}

function mapCoordinatorErrorStatus(code: CoordinatorErrorCode): number {
  switch (code) {
    case "INVALID_ID":
    case "INVALID_REQUEST":
      return 400;
    case "UNAUTHORIZED_PEER":
      return 403;
    case "RESPONSE_TOO_LARGE":
    case "INVALID_RESPONSE":
      return 502;
    case "COORDINATOR_NOT_CONFIGURED":
    case "DEPENDENCY_UNAVAILABLE":
      return 503;
  }
}

/**
 * W739 (QA-08): the HTTP status of an error inside a coordinator reply
 * (`ErrorCode` in crates/contracts/src/error.rs). A dependency outage is a
 * server condition, not a client mistake.
 */
export function replyErrorStatus(code: string): number {
  switch (code) {
    case "NOT_FOUND":
    case "CURSOR_EXPIRED":
      return 404;
    case "INVALID_REQUEST":
    case "REQUEST_TOO_LARGE":
      return 400;
    case "UNAUTHORIZED_PEER":
      return 403;
    case "DEPENDENCY_UNAVAILABLE":
      return 503;
    default:
      // UNSUPPORTED_VERSION, RESPONSE_TOO_LARGE, or an unknown code: the
      // Console and the coordinator disagree.
      return 502;
  }
}

function mapCoordinatorResult(result: CoordinatorResult): Response {
  if (!result.ok) {
    return jsonReply(mapCoordinatorErrorStatus(result.code), { error: result.code });
  }
  if (result.response.status === "error") {
    const { code } = result.response.error;
    return jsonReply(replyErrorStatus(code), { error: code, response: result.response });
  }
  return jsonReply(200, result.response);
}

export type BackendConfig = {
  observationPath?: string;
  coordinatorSocket?: string;
  writeWorkflowsEnabled?: boolean;
  allowFixture?: boolean;
  getAllowedHosts: () => ReadonlySet<string>;
};

function guard(
  config: BackendConfig,
  handler: (request: Request) => Promise<Response>,
): (request: Request) => Promise<Response> {
  return async (request) => {
    const refused = checkD090Request(request, config.getAllowedHosts());
    if (refused) return refused;
    return withD090Headers(await handler(request));
  };
}

type CoordinatorSiteEntry = {
  site_id?: string;
  name?: string;
  hostname?: string;
  ownership?: string;
  state?: string;
  operation_id?: string;
  account?: string;
  site_kind?: string;
};

const validSiteStates = new Set([
  "running",
  "quarantined",
  "adopted",
  "succeeded",
  "unknown",
  "not_observed",
]);

function asString(value: unknown, fallback: string): string {
  return typeof value === "string" && value.length > 0 ? value : fallback;
}

// W635 (H-03): never fabricate `"succeeded"`, `"coordinator"`, or `"rs_<id>"` when
// the coordinator SiteSummary omits journal/host facts; report unknown/not_observed truthfully.
function toObservedSiteFromCoordinator(raw: CoordinatorSiteEntry) {
  const siteId = asString(raw.site_id, "");
  const state =
    typeof raw.state === "string" && validSiteStates.has(raw.state)
      ? (raw.state as "running" | "quarantined" | "adopted" | "succeeded" | "unknown")
      : "unknown";
  return {
    site_id: siteId,
    operation_id: asString(raw.operation_id, "not_observed"),
    hostname: asString(raw.hostname, asString(raw.name, siteId)),
    account: asString(raw.account, "not_observed"),
    state,
    site_kind: typeof raw.site_kind === "string" ? raw.site_kind : undefined,
    ejected: false,
  };
}

function extractCoordinatorSites(value: unknown): CoordinatorSiteEntry[] {
  if (!value || typeof value !== "object") return [];
  const obj = value as { items?: unknown; sites?: unknown };
  const list = Array.isArray(obj.items) ? obj.items : obj.sites;
  if (!Array.isArray(list)) return [];
  // W976: the coordinator is a boundary; an entry that is not an object is skipped.
  return list.filter(
    (entry: unknown): entry is CoordinatorSiteEntry => typeof entry === "object" && entry !== null,
  );
}

function buildCoordinatorObservation(doctorVal: unknown, sitesVal: unknown) {
  const doc = (doctorVal && typeof doctorVal === "object" ? doctorVal : {}) as Record<
    string,
    unknown
  >;
  const hostId = typeof doc.host_id === "string" && doc.host_id ? doc.host_id : "not_observed";
  const siteList = extractCoordinatorSites(sitesVal)
    .filter((entry) => typeof entry.site_id === "string" && entry.site_id.length > 0)
    .map(toObservedSiteFromCoordinator);
  return {
    schema: "rustiron-lab-observation/1",
    host: {
      host_id: hostId,
      host_epoch: typeof doc.host_epoch === "string" ? doc.host_epoch : "not_observed",
      issuer: typeof doc.issuer === "string" ? doc.issuer : "not_observed",
      signer_policy_epoch: typeof doc.signer_epoch === "string" ? doc.signer_epoch : "not_observed",
      ols_listener: null,
      backup_destination: null,
      backup_retention_days: null,
    },
    sites: siteList,
    operations: [],
    captures: [],
    probes: [],
    generations: [],
  };
}

const DIST_MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".json": "application/json; charset=utf-8",
  ".webmanifest": "application/manifest+json",
  ".woff2": "font/woff2",
};

/**
 * W719: a top-level path that names a built asset. Every build output sits at
 * the top of `dist/`; page addresses that contain a dot (such as a hostname)
 * are always nested, so they still get `index.html`.
 */
const TOP_LEVEL_ASSET = /^\/[^/]+\.(?:js|css|map|gz|br|svg|png|ico|json|webmanifest|woff2|txt)$/i;
const IMMUTABLE_ASSET = /^(?:chunk-[a-z0-9]+|[a-z0-9_.-]+-[a-z0-9]{8})\.(?:js|css|svg|png|woff2)$/i;

function isSafeRelativeAsset(rel: string): boolean {
  return Boolean(rel) && !rel.includes("\0") && !rel.includes("..");
}

function resolveDistFile(
  distDir: string,
  pathname: string,
): { filePath: string; immutable: boolean; mtimeMs: number; size: number } | null {
  const rel = pathname.replace(/^\/+/, "");
  if (!isSafeRelativeAsset(rel)) return null;
  const candidate = resolve(distDir, rel);
  if (!candidate.startsWith(`${distDir}${sep}`) || !existsSync(candidate)) return null;
  const info = lstatSync(candidate);
  if (!info.isFile() || info.isSymbolicLink()) return null;
  return {
    filePath: candidate,
    immutable: IMMUTABLE_ASSET.test(rel),
    mtimeMs: info.mtimeMs,
    size: info.size,
  };
}

/** True when `accept-encoding` lists `encoding` without `q=0`. */
function acceptsEncoding(req: Request, encoding: "br" | "gzip"): boolean {
  return (req.headers.get("accept-encoding") ?? "").split(",").some((part) => {
    const [coding, ...params] = part.trim().toLowerCase().split(";");
    return coding === encoding && !params.some((p) => /^\s*q=0(\.0*)?\s*$/.test(p));
  });
}

function matchesIfNoneMatch(req: Request, etag: string): boolean {
  const header = req.headers.get("if-none-match");
  if (!header) return false;
  if (header.trim() === "*") return true;
  const target = etag.replace(/^W\//, "");
  return header.split(",").some((part) => part.trim().replace(/^W\//, "") === target);
}

function shortEtag(bytes: Uint8Array, suffix = ""): string {
  const digest = createHash("sha256").update(bytes).digest("hex").slice(0, 16);
  return `"${digest}${suffix}"`;
}

type CachedDistAsset = {
  bytes: Uint8Array<ArrayBuffer>;
  etag: string;
  mime: string;
  immutable: boolean;
  brBytes: Uint8Array<ArrayBuffer> | null;
  brEtag: string | null;
  gzBytes: Uint8Array<ArrayBuffer> | null;
  gzEtag: string | null;
};

/**
 * W723: the Console port from `RUSTIRON_CONSOLE_PORT`. An unset or empty value
 * is the default 4319, as is a value that is not a whole number from 0 to
 * 65535. Port 0 still asks for a free port on purpose.
 */
export function consolePort(raw: string | undefined): number {
  const text = raw?.trim();
  if (!text) return 4319;
  const port = Number(text);
  return Number.isInteger(port) && port >= 0 && port <= 65535 ? port : 4319;
}

/** W651: serves built production SPA & hashed assets with full D-090 Host + CSP/HSTS headers. */
export function createProdDistHandler(options: {
  distDir: string;
  getAllowedHosts: () => ReadonlySet<string>;
  hsts?: boolean;
}) {
  const distRoot = resolve(options.distDir);
  const indexPath = join(distRoot, "index.html");
  const hsts = Boolean(options.hsts);
  const assetCache = new Map<string, CachedDistAsset>();
  let cachedIndex: {
    bytes: Uint8Array<ArrayBuffer>;
    etag: string;
    mtimeMs: number;
    size: number;
  } | null = null;

  function loadIndex(): { bytes: Uint8Array<ArrayBuffer>; etag: string } {
    const info = lstatSync(indexPath);
    if (cachedIndex && cachedIndex.mtimeMs === info.mtimeMs && cachedIndex.size === info.size) {
      return cachedIndex;
    }
    const bytes = new Uint8Array(readFileSync(indexPath));
    cachedIndex = { bytes, etag: shortEtag(bytes), mtimeMs: info.mtimeMs, size: info.size };
    return cachedIndex;
  }

  function loadAsset(pathname: string): CachedDistAsset | null {
    const cached = assetCache.get(pathname);
    if (cached) return cached;
    const hit = resolveDistFile(distRoot, pathname);
    if (!hit) return null;
    const bytes = new Uint8Array(readFileSync(hit.filePath));
    const mime = DIST_MIME_TYPES[extname(hit.filePath).toLowerCase()] ?? "application/octet-stream";
    const entry: CachedDistAsset = {
      bytes,
      etag: shortEtag(bytes),
      mime,
      immutable: hit.immutable,
      brBytes: null,
      brEtag: null,
      gzBytes: null,
      gzEtag: null,
    };
    assetCache.set(pathname, entry);
    return entry;
  }

  function loadSidecar(
    asset: CachedDistAsset,
    pathname: string,
    encoding: "br" | "gzip",
  ): { bytes: Uint8Array<ArrayBuffer>; etag: string } | null {
    if (encoding === "br") {
      if (asset.brBytes && asset.brEtag) return { bytes: asset.brBytes, etag: asset.brEtag };
      const file = resolveDistFile(distRoot, `${pathname}.br`);
      if (!file) return null;
      asset.brBytes = new Uint8Array(readFileSync(file.filePath));
      asset.brEtag = `"${asset.etag.slice(1, -1)}-br"`;
      return { bytes: asset.brBytes, etag: asset.brEtag };
    }
    if (asset.gzBytes && asset.gzEtag) return { bytes: asset.gzBytes, etag: asset.gzEtag };
    const file = resolveDistFile(distRoot, `${pathname}.gz`);
    if (!file) return null;
    asset.gzBytes = new Uint8Array(readFileSync(file.filePath));
    asset.gzEtag = `"${asset.etag.slice(1, -1)}-gz"`;
    return { bytes: asset.gzBytes, etag: asset.gzEtag };
  }

  function selectAssetVariant(
    asset: CachedDistAsset,
    pathname: string,
    req: Request,
  ): { bytes: Uint8Array<ArrayBuffer>; etag: string; encoding: string | null } {
    if (asset.immutable) {
      if (acceptsEncoding(req, "br")) {
        const br = loadSidecar(asset, pathname, "br");
        if (br) return { bytes: br.bytes, etag: br.etag, encoding: "br" };
      }
      if (acceptsEncoding(req, "gzip")) {
        const gz = loadSidecar(asset, pathname, "gzip");
        if (gz) return { bytes: gz.bytes, etag: gz.etag, encoding: "gzip" };
      }
    }
    return { bytes: asset.bytes, etag: asset.etag, encoding: null };
  }

  function serveDistAsset(asset: CachedDistAsset, pathname: string, req: Request): Response {
    const variant = selectAssetVariant(asset, pathname, req);
    const headers: Record<string, string> = {
      "content-type": asset.mime,
      etag: variant.etag,
    };
    if (asset.immutable) {
      headers["cache-control"] = "public, max-age=31536000, immutable";
      headers.vary = "accept-encoding";
    }
    if (variant.encoding) headers["content-encoding"] = variant.encoding;
    const opts = { hsts, preserveCacheControl: asset.immutable };
    if (matchesIfNoneMatch(req, variant.etag)) {
      return withD090Headers(new Response(null, { status: 304, headers }), opts);
    }
    headers["content-length"] = String(variant.bytes.byteLength);
    return withD090Headers(
      new Response(req.method === "HEAD" ? null : variant.bytes, { headers }),
      opts,
    );
  }

  function serveSpaIndex(req: Request): Response {
    const html = loadIndex();
    const headers: Record<string, string> = {
      "content-type": "text/html; charset=utf-8",
      etag: html.etag,
    };
    if (matchesIfNoneMatch(req, html.etag)) {
      return withD090Headers(new Response(null, { status: 304, headers }), { hsts });
    }
    headers["content-length"] = String(html.bytes.byteLength);
    return withD090Headers(new Response(req.method === "HEAD" ? null : html.bytes, { headers }), {
      hsts,
    });
  }

  return (req: Request): Response => {
    const refused = checkD090Request(req, options.getAllowedHosts());
    if (refused) return refused;
    const pathname = new URL(req.url).pathname;
    if (pathname.startsWith("/api/")) {
      return withD090Headers(new Response("Not Found", { status: 404 }), { hsts });
    }
    const asset = loadAsset(pathname);
    if (asset) return serveDistAsset(asset, pathname, req);
    // W719: a missing asset (an old chunk after an update) is 404, never the
    // app's HTML, so the lazy route loader sees a failed import and reloads once.
    if (TOP_LEVEL_ASSET.test(pathname)) {
      return withD090Headers(new Response("Not Found", { status: 404 }), { hsts });
    }
    return serveSpaIndex(req);
  };
}

function decodePathSegment(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

export function createReadOnlyBackendHandlers(config: BackendConfig) {
  const allowFixture =
    config.allowFixture ?? (!config.observationPath && !config.coordinatorSocket);

  async function buildStatusResponse(includeDoctor: boolean): Promise<Response> {
    const doctorResult =
      includeDoctor && config.coordinatorSocket
        ? await coordinatorDoctor(config.coordinatorSocket)
        : null;
    const coordinatorReachable =
      doctorResult !== null && doctorResult.ok && doctorResult.response.status === "ok";
    const writeEnabled = Boolean(config.writeWorkflowsEnabled);
    const body: BackendStatus = {
      schema: "rustiron-console-backend/1",
      mode: writeEnabled ? "write_opt_in" : "read_only",
      d090_hardened: true,
      write_workflows_enabled: writeEnabled,
      observation_configured: Boolean(config.observationPath),
      coordinator_configured: Boolean(config.coordinatorSocket),
      coordinator_reachable: coordinatorReachable,
      doctor: coordinatorReachable ? (doctorResult.response.data?.value ?? null) : null,
    };
    return jsonReply(200, body);
  }

  function coordinatorIdRoute(
    prefix: RegExp,
    call: (socket: string | undefined, id: string) => Promise<CoordinatorResult>,
  ) {
    return guard(config, async (request) => {
      const id = decodePathSegment(new URL(request.url).pathname.replace(prefix, ""));
      if (id === null) return jsonReply(400, { error: "INVALID_ID" });
      return mapCoordinatorResult(await call(config.coordinatorSocket, id));
    });
  }

  return {
    observation: guard(config, (request) =>
      observationResponse(config.observationPath, { allowFixture }, request),
    ),
    updateCheck: guard(config, (request) =>
      updateCheckResponse(config.observationPath, { allowFixture }, request),
    ),
    status: guard(config, () => buildStatusResponse(true)),
    // W635 (M-17): unauthenticated capability flags only; never calls coordinator doctor.
    publicStatus: guard(config, () => buildStatusResponse(false)),
    coordinatorLive: guard(config, async () => {
      if (!config.coordinatorSocket) {
        return jsonReply(503, { error: "COORDINATOR_NOT_CONFIGURED" });
      }
      const [docRes, sitesRes] = await Promise.all([
        coordinatorDoctor(config.coordinatorSocket),
        coordinatorSiteList(config.coordinatorSocket, 100, null),
      ]);
      if (!docRes.ok) {
        return jsonReply(mapCoordinatorErrorStatus(docRes.code), { error: docRes.code });
      }
      if (docRes.response.status !== "ok") {
        return mapCoordinatorResult(docRes);
      }
      // W635 (H-03): fail closed when site_list fails instead of returning 200 with empty sites.
      if (!sitesRes.ok) {
        return jsonReply(mapCoordinatorErrorStatus(sitesRes.code), { error: sitesRes.code });
      }
      if (sitesRes.response.status !== "ok") {
        return mapCoordinatorResult(sitesRes);
      }
      return jsonReply(200, {
        source: "coordinator",
        observed_at: Date.now(),
        observation: buildCoordinatorObservation(
          docRes.response.data?.value,
          sitesRes.response.data?.value,
        ),
      });
    }),
    coordinatorDoctor: guard(config, async () =>
      mapCoordinatorResult(await coordinatorDoctor(config.coordinatorSocket)),
    ),
    coordinatorDrafts: guard(config, async () =>
      mapCoordinatorResult(await coordinatorDraftList(config.coordinatorSocket)),
    ),
    coordinatorSites: guard(config, async (request) => {
      const url = new URL(request.url);
      const limitParam = url.searchParams.get("limit");
      const cursorParam = url.searchParams.get("cursor");
      const parsedLimit = limitParam === null ? 25 : Number(limitParam);
      if (!Number.isInteger(parsedLimit) || parsedLimit < 1 || parsedLimit > 100) {
        return jsonReply(400, { error: "INVALID_REQUEST" });
      }
      return mapCoordinatorResult(
        await coordinatorSiteList(config.coordinatorSocket, parsedLimit, cursorParam),
      );
    }),
    coordinatorSiteInspect: coordinatorIdRoute(
      /^\/api\/coordinator\/sites\//,
      coordinatorSiteInspect,
    ),
    coordinatorOperationStatus: coordinatorIdRoute(
      /^\/api\/coordinator\/operations\//,
      coordinatorOperationStatus,
    ),
    coordinatorEvidenceExport: coordinatorIdRoute(
      /^\/api\/coordinator\/evidence\//,
      coordinatorEvidenceExport,
    ),
  };
}
