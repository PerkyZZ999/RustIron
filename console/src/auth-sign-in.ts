// W855 (item 82): the first-Admin setup, the sign-in limits and log, and the Better Auth handler.
import { rmSync } from "node:fs";
import { KEEP_DAYS } from "./sign-in-log";
import { jsonReply, withD090Headers } from "./backend-server";
import { clientAddress, createSignInLimiter } from "./sign-in-limiter";
import {
  type PeerSource,
  CLIENT_HEADER,
  MAX_ACCOUNT_KEY,
  MAX_AUTH_BODY_BYTES,
  LOGIN_WINDOW_MS,
  LOGIN_MAX_FAILURES,
  isCodeCheck,
  isSignInAttempt,
  trustedDeviceRefusal,
  checkSameOriginWrite,
  tokenEquals,
  type ParsedAccount,
  parseAccountBody,
} from "./auth-shared";
import type { AuthCore } from "./auth-backend";

export function createAuthSignIn(core: AuthCore) {
  const {
    db,
    auth,
    options,
    signInLog,
    ensureReady,
    countUsers,
    callSignUp,
    setupToken,
    setupTokenPath,
  } = core;

  let setupInFlight = false;
  const signInLimiter = createSignInLimiter();
  const failedSetupAttempts: number[] = [];

  function pruneAndCheckRate(bucket: number[], now: number): boolean {
    for (
      let first = bucket[0];
      first !== undefined && now - first > LOGIN_WINDOW_MS;
      first = bucket[0]
    ) {
      bucket.shift();
    }
    return bucket.length >= LOGIN_MAX_FAILURES;
  }

  async function createFirstAdmin(parsed: ParsedAccount): Promise<Response> {
    if (setupToken && !tokenEquals(setupToken, parsed.setupToken)) {
      failedSetupAttempts.push(Date.now());
      return jsonReply(403, {
        error: "SETUP_TOKEN_REQUIRED",
        message: "Provide the one-time setup token from the Console startup log.",
      });
    }
    if (countUsers() > 0) return jsonReply(409, { error: "ALREADY_INITIALIZED" });
    const signUpRes = await callSignUp(parsed);
    if (!signUpRes.ok) return withD090Headers(signUpRes);
    const created = (await signUpRes.clone().json()) as { user?: { id?: string } };
    if (created.user?.id) {
      db.query("UPDATE user SET role = 'admin' WHERE id = ?").run(created.user.id);
    }
    failedSetupAttempts.length = 0;
    signInLog.record({
      kind: "setup",
      ok: true,
      account: parsed.email,
      address: "",
      detail: "admin",
    });
    if (!options.setupToken) rmSync(setupTokenPath, { force: true });
    const headers = new Headers(signUpRes.headers);
    headers.set("cache-control", "no-store");
    return withD090Headers(
      new Response(
        JSON.stringify({
          ok: true,
          user: { id: created.user?.id, name: parsed.name, email: parsed.email, role: "admin" },
        }),
        { status: 201, headers },
      ),
    );
  }

  async function setupAdmin(req: Request): Promise<Response> {
    if (req.method !== "POST") return jsonReply(405, { error: "METHOD_NOT_ALLOWED" });
    const guard = checkSameOriginWrite(req, options.getAllowedHosts());
    if (guard) return guard;
    if (pruneAndCheckRate(failedSetupAttempts, Date.now())) {
      return jsonReply(429, {
        error: "RATE_LIMITED",
        message: "Too many failed setup attempts. Wait 60 seconds and try again.",
      });
    }
    await ensureReady();
    // W635 (H-02): serialize first-run Admin creation so concurrent setup requests
    // can never create two admins.
    if (setupInFlight || countUsers() > 0) return jsonReply(409, { error: "ALREADY_INITIALIZED" });
    setupInFlight = true;
    try {
      const parsed = await parseAccountBody(req);
      if (parsed instanceof Response) return parsed;
      return await createFirstAdmin(parsed);
    } finally {
      setupInFlight = false;
    }
  }

  /** A code check names no account; a successful one returns the user it signed in. */
  async function responseEmail(res: Response): Promise<string> {
    const body: unknown = await res
      .clone()
      .json()
      .catch(() => null);
    const email = (body as { user?: { email?: unknown } } | null)?.user?.email;
    return typeof email === "string" ? email.slice(0, MAX_ACCOUNT_KEY) : "";
  }

  /** The account a sign-in names, for its slowdown; null when the body has none. */
  async function signInAccount(req: Request): Promise<string | null> {
    const body: unknown = await req
      .clone()
      .json()
      .catch(() => null);
    const email = (body as { email?: unknown } | null)?.email;
    return typeof email === "string" ? email.trim().toLowerCase().slice(0, MAX_ACCOUNT_KEY) : null;
  }

  /** The request Better Auth sees: the derived client address in `CLIENT_HEADER`. */
  function withClientHeader(req: Request, address: string): Request {
    const headers = new Headers(req.headers);
    headers.set(CLIENT_HEADER, address);
    return new Request(req, { headers });
  }

  function refuseSignIn(reason: "address" | "global", retryAfterSeconds: number): Response {
    const message =
      reason === "global"
        ? `Sign-in is paused after many failed attempts. Try again in ${retryAfterSeconds} seconds, or sign in over the SSH tunnel.`
        : `Too many failed sign-in attempts from this address. Wait ${retryAfterSeconds} seconds and try again.`;
    return jsonReply(
      429,
      { error: "RATE_LIMITED", message },
      {
        "retry-after": String(retryAfterSeconds),
      },
    );
  }

  function exceedsAuthBodyLimit(req: Request): boolean {
    const contentLength = Number(req.headers.get("content-length") ?? "0");
    return Number.isFinite(contentLength) && contentLength > MAX_AUTH_BODY_BYTES;
  }

  /** v0.4 item 96: one sign-in step in the sign-in log; other answers are not attempts. */
  async function logSignIn(
    res: Response,
    step: "password" | "code",
    account: string | null,
    address: string,
  ): Promise<void> {
    if (res.status === 429) {
      // Better Auth's own limit refused it; the log says so like the Console's.
      signInLog.record({ kind: "rate_limited", ok: false, account: account ?? "", address });
      return;
    }
    if (!res.ok && res.status !== 401 && res.status !== 400) return;
    const named = account ?? (res.ok ? await responseEmail(res) : "");
    signInLog.record({ kind: step, ok: res.ok, account: named, address });
  }

  /** W694: a sign-in, after the address, account, and global limits allow it. */
  async function signIn(
    req: Request,
    client: { address: string; tunnel: boolean },
    step: "password" | "code",
  ): Promise<Response> {
    // Read the account from a clone first: the forwarded request takes over the body.
    const account = await signInAccount(req);
    const forwarded = withClientHeader(req, client.address);
    const verdict = signInLimiter.check(client.address, account, client.tunnel, Date.now());
    if (verdict.kind === "refuse") {
      signInLog.record({
        kind: "rate_limited",
        ok: false,
        account: account ?? "",
        address: client.address,
      });
      return refuseSignIn(verdict.reason, verdict.retryAfterSeconds);
    }
    if (verdict.delayMs > 0) await Bun.sleep(verdict.delayMs);
    const res = await auth.handler(forwarded);
    const failed = res.status === 401 || res.status === 400;
    if (failed || res.ok) signInLimiter.record(client.address, account, failed, Date.now());
    await logSignIn(res, step, account, client.address);
    return res;
  }

  async function handleAuth(req: Request, server?: PeerSource): Promise<Response> {
    const guard = checkSameOriginWrite(req, options.getAllowedHosts());
    if (guard) return guard;
    if (exceedsAuthBodyLimit(req)) return jsonReply(413, { error: "PAYLOAD_TOO_LARGE" });
    await ensureReady();
    const pathname = new URL(req.url).pathname.toLowerCase();
    // W635 (H-02) / W651: always refuse public self-signup (case-insensitive), even before setup.
    if (pathname.includes("/sign-up")) return jsonReply(403, { error: "SIGNUP_DISABLED" });
    // W727: a second-factor code check counts like a sign-in attempt, so the
    // W694 limits also slow code guessing. A trusted device would skip the
    // code at later sign-ins, which the owner does not want.
    const refusal = await trustedDeviceRefusal(req, pathname);
    if (refusal) return refusal;
    const isSignIn = isSignInAttempt(req.method, pathname);
    const client = clientAddress(req.headers, server?.requestIP(req)?.address ?? null);
    if (isSignIn) {
      const step = isCodeCheck(req.method, pathname) ? "code" : "password";
      return withD090Headers(await signIn(req, client, step));
    }
    return withD090Headers(await auth.handler(withClientHeader(req, client.address)));
  }

  /** v0.4 item 96: the kept sign-in log; the route allows Admins and Operators only. */
  function signInEvents(req: Request): Response {
    if (req.method !== "GET" && req.method !== "HEAD") {
      return jsonReply(405, { error: "METHOD_NOT_ALLOWED" });
    }
    return jsonReply(200, { keep_days: KEEP_DAYS, events: signInLog.list() });
  }

  return { setupAdmin, handleAuth, signInEvents };
}
