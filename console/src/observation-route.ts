// Read-only route: serves the newest executor observation file, never writes.
// Without RUSTIRON_OBSERVATION the console runs on fixture data.
// W635 (V-02): opens with O_NOFOLLOW and validates fstat on the open descriptor
// so a local writer cannot swap in a symlink between stat and read.
import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { access, open } from "node:fs/promises";
import { dirname, join } from "node:path";

const MAX_BYTES = 4 * 1024 * 1024;
const GZIP_MIN_BYTES = 1_024;
const MAX_CACHE_ENTRIES = 16;

const OBSERVATION_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";

const OBSERVATION_HEADERS: Record<string, string> = {
  "content-security-policy": OBSERVATION_CSP,
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=()",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
};

type CachedPayload = {
  dev: bigint;
  ino: bigint;
  mtimeNs: bigint;
  size: bigint;
  etag: string;
  jsonBytes: Uint8Array<ArrayBuffer>;
  gzBytes: Uint8Array<ArrayBuffer> | null;
};

type CachedEntry = { ok: true; payload: CachedPayload } | { ok: false; error: string };

const payloadCache = new Map<string, CachedPayload>();
const inFlight = new Map<string, Promise<CachedEntry>>();

function reply(status: number, body: unknown) {
  return Response.json(body, { status, headers: OBSERVATION_HEADERS });
}

function acceptsGzip(req?: Request): boolean {
  if (!req) return false;
  return (req.headers.get("accept-encoding") ?? "").split(",").some((part) => {
    const [coding, ...params] = part.trim().toLowerCase().split(";");
    return coding === "gzip" && !params.some((p) => /^\s*q=0(\.0*)?\s*$/.test(p));
  });
}

function etagMatches(req: Request | undefined, etag: string): boolean {
  const header = req?.headers.get("if-none-match");
  if (!header) return false;
  if (header.trim() === "*") return true;
  const bare = etag.replace(/^W\//, "");
  return header.split(",").some((tag) => {
    const clean = tag.trim().replace(/^W\//, "");
    return clean === bare || clean === `"${bare.slice(1, -1)}-gz"`;
  });
}

function cacheSet(key: string, value: CachedPayload): void {
  payloadCache.delete(key);
  payloadCache.set(key, value);
  if (payloadCache.size > MAX_CACHE_ENTRIES) {
    const oldest = payloadCache.keys().next().value;
    if (oldest !== undefined) payloadCache.delete(oldest);
  }
}

type BigStat = { dev: bigint; ino: bigint; mtimeNs: bigint; size: bigint; mtimeMs: bigint };

function statMatchesCache(
  cached: CachedPayload | undefined,
  info: BigStat,
): cached is CachedPayload {
  return Boolean(
    cached &&
    cached.dev === info.dev &&
    cached.ino === info.ino &&
    cached.mtimeNs === info.mtimeNs &&
    cached.size === info.size,
  );
}

function buildCachedPayload(
  info: BigStat,
  raw: string,
  wrap: (mtimeMs: number, value: unknown) => Record<string, unknown>,
): CachedPayload {
  const value: unknown = JSON.parse(raw);
  const serialized = JSON.stringify(wrap(Number(info.mtimeMs), value));
  const jsonBytes = Buffer.from(serialized, "utf8");
  const etag = `"${createHash("sha256").update(jsonBytes).digest("hex").slice(0, 16)}"`;
  let gzBytes: Uint8Array<ArrayBuffer> | null = null;
  if (jsonBytes.byteLength >= GZIP_MIN_BYTES) {
    const gz = Bun.gzipSync(jsonBytes, { level: 6 });
    if (gz.byteLength < jsonBytes.byteLength) gzBytes = new Uint8Array(gz);
  }
  return {
    dev: info.dev,
    ino: info.ino,
    mtimeNs: info.mtimeNs,
    size: info.size,
    etag,
    jsonBytes,
    gzBytes,
  };
}

/**
 * Opens one bounded regular file without following a final symlink, checks its
 * `(dev, ino, mtimeNs, size)` against the in-memory cache, and serializes once.
 */
async function readCachedEnvelope(
  path: string,
  cacheKey: string,
  wrap: (mtimeMs: number, value: unknown) => Record<string, unknown>,
  unusable: string,
  unavailable: string,
): Promise<CachedEntry> {
  const existingPromise = inFlight.get(cacheKey);
  if (existingPromise) return existingPromise;

  const work = (async (): Promise<CachedEntry> => {
    let handle: Awaited<ReturnType<typeof open>> | null = null;
    try {
      handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
      const info = await handle.stat({ bigint: true });
      if (!info.isFile() || info.size > BigInt(MAX_BYTES)) {
        return { ok: false, error: unusable };
      }
      const cached = payloadCache.get(cacheKey);
      if (statMatchesCache(cached, info)) return { ok: true, payload: cached };
      const payload = buildCachedPayload(info, await handle.readFile("utf8"), wrap);
      cacheSet(cacheKey, payload);
      return { ok: true, payload };
    } catch {
      return { ok: false, error: unavailable };
    } finally {
      await handle?.close().catch(() => {});
    }
  })();

  inFlight.set(cacheKey, work);
  try {
    return await work;
  } finally {
    inFlight.delete(cacheKey);
  }
}

function responseFromPayload(payload: CachedPayload, req?: Request): Response {
  const useGzip = payload.gzBytes !== null && acceptsGzip(req);
  const etag = useGzip ? `"${payload.etag.slice(1, -1)}-gz"` : payload.etag;
  if (etagMatches(req, payload.etag)) {
    return new Response(null, {
      status: 304,
      headers: { ...OBSERVATION_HEADERS, etag, vary: "accept-encoding" },
    });
  }
  const bytes = useGzip && payload.gzBytes ? payload.gzBytes : payload.jsonBytes;
  const headers: Record<string, string> = {
    ...OBSERVATION_HEADERS,
    "content-type": "application/json; charset=utf-8",
    etag,
    vary: "accept-encoding",
    "content-length": String(bytes.byteLength),
  };
  if (useGzip) headers["content-encoding"] = "gzip";
  return new Response(req?.method === "HEAD" ? null : bytes, { status: 200, headers });
}

export async function observationResponse(
  path: string | undefined,
  options?: { allowFixture?: boolean },
  req?: Request,
): Promise<Response> {
  if (!path) {
    if (options?.allowFixture === false) {
      return reply(503, { error: "LIVE_SOURCE_NOT_CONFIGURED" });
    }
    return reply(200, { source: "fixture" });
  }
  const read = await readCachedEnvelope(
    path,
    `obs:${path}`,
    (observed_at, observation) => ({ observed_at, observation }),
    "OBSERVATION_UNUSABLE",
    "OBSERVATION_UNAVAILABLE",
  );
  if (!read.ok) return reply(503, { error: read.error });
  return responseFromPayload(read.payload, req);
}

/**
 * Item 169: the signed updater check that rustiron-console-observe writes beside
 * the observation, as `{ checked_at, check }`; both are null until the first check ran.
 */
export async function updateCheckResponse(
  observationPath: string | undefined,
  options?: { allowFixture?: boolean },
  req?: Request,
): Promise<Response> {
  if (!observationPath) {
    if (options?.allowFixture === false) {
      return reply(503, { error: "LIVE_SOURCE_NOT_CONFIGURED" });
    }
    return reply(200, { source: "fixture" });
  }
  const path = join(dirname(observationPath), "update-check.json");
  const read = await readCachedEnvelope(
    path,
    `upd:${path}`,
    (checked_at, check) => ({ checked_at, check }),
    "UPDATE_CHECK_UNUSABLE",
    "UPDATE_CHECK_UNAVAILABLE",
  );
  if (!read.ok) {
    return access(path).then(
      () => reply(503, { error: read.error }),
      () => reply(200, { checked_at: null, check: null }),
    );
  }
  return responseFromPayload(read.payload, req);
}

/** The only handler servers mount: reads only, so a sample screen cannot become a write. */
export function observationRoute(
  path: string | undefined,
  options?: { allowFixture?: boolean },
): (request: Request) => Promise<Response> {
  return async (request) => {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return Response.json(
        { error: "METHOD_NOT_ALLOWED" },
        { status: 405, headers: { ...OBSERVATION_HEADERS, allow: "GET, HEAD" } },
      );
    }
    return observationResponse(path, options, request);
  };
}
