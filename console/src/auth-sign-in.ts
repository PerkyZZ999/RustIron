// W855 (item 82): the first-Admin setup, the sign-in limits and log, and the Better Auth handler.
import { rmSync } from "node:fs";
import { KEEP_DAYS } from "./sign-in-log";
import { jsonReply, withD090Headers } from "./backend-server";
import { readBoundedRawBody } from "./request-body";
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
  // Item 181: each second-factor code signs in once (RFC 6238 section 5.2),
  // persisted in auth.sqlite so restarts and concurrent requests cannot replay a code.
  db.run(`CREATE TABLE IF NOT EXISTS console_totp_used_codes (
    user_id TEXT NOT NULL,
    code TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (user_id, code)
  ) STRICT`);
  const pruneUsedCodes = db.query("DELETE FROM console_totp_used_codes WHERE expires_at <= ?");
  const recordUsedCode = db.query(
    "INSERT OR IGNORE INTO console_totp_used_codes (user_id, code, expires_at) VALUES (?, ?, ?)",
  );
  const USED_CODE_MS = 120_000;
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

  /** Parses a JSON request body once; returns null on empty or malformed payloads. */
  function parseAuthJson(rawBody: string | null): unknown {
    if (!rawBody) return null;
    try {
      return JSON.parse(rawBody) as unknown;
    } catch {
      return null;
    }
  }

  /** The account a sign-in names, for its slowdown; null when the body has none. */
  function signInAccount(parsedBody: unknown): string | null {
    const email = (parsedBody as { email?: unknown } | null)?.email;
    return typeof email === "string" ? email.trim().toLowerCase().slice(0, MAX_ACCOUNT_KEY) : null;
  }

  /** The request Better Auth sees: derived client address in `CLIENT_HEADER` and bounded body. */
  function withClientHeader(req: Request, address: string, rawBody: string | null): Request {
    const headers = new Headers(req.headers);
    headers.set(CLIENT_HEADER, address);
    if (rawBody === null) return new Request(req.url, { method: req.method, headers });
    headers.delete("content-length");
    return new Request(req.url, { method: req.method, headers, body: rawBody });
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

  /** v0.4 item 96: one sign-in step in the sign-in log; other answers are not attempts. */
  function logSignIn(
    res: Response,
    step: "password" | "code",
    account: string | null,
    address: string,
    responseUserEmail: string,
  ): void {
    if (res.status === 429) {
      // Better Auth's own limit refused it; the log says so like the Console's.
      signInLog.record({ kind: "rate_limited", ok: false, account: account ?? "", address });
      return;
    }
    if (!res.ok && res.status !== 401 && res.status !== 400) return;
    const named = account ?? (res.ok ? responseUserEmail : "");
    signInLog.record({ kind: step, ok: res.ok, account: named, address });
  }

  /** The code a TOTP check sends, or null for other steps. */
  function totpCode(pathname: string, parsedBody: unknown): string | null {
    if (!pathname.endsWith("/two-factor/verify-totp")) return null;
    const code = (parsedBody as { code?: unknown } | null)?.code;
    return typeof code === "string" ? code.trim() : null;
  }

  const claimUsedCodeTx = db.transaction((userId: string, code: string, now: number): boolean => {
    pruneUsedCodes.run(now);
    return recordUsedCode.run(userId, code, now + USED_CODE_MS).changes === 1;
  });

  /** Item 181: true the first time this user's code signs in within two minutes. */
  function firstUse(userId: string, code: string): boolean {
    return claimUsedCodeTx.immediate(userId, code, Date.now());
  }

  async function parseJsonReplyObject(res: Response): Promise<Record<string, unknown> | null> {
    const ct = res.headers.get("content-type")?.toLowerCase() ?? "";
    if (!ct.includes("application/json")) return null;
    const body = (await res
      .clone()
      .json()
      .catch(() => null)) as Record<string, unknown> | null;
    return body && typeof body === "object" && !Array.isArray(body) ? body : null;
  }

  function stripTokenField(res: Response, body: Record<string, unknown>): Response {
    if (!("token" in body)) return res;
    const { token: _omitted, ...safeBody } = body;
    const headers = new Headers(res.headers);
    headers.delete("content-length");
    return new Response(JSON.stringify(safeBody), {
      status: res.status,
      statusText: res.statusText,
      headers,
    });
  }

  function replayedCodeRefusal(
    body: Record<string, unknown>,
    code: string | null,
  ): Response | null {
    if (code === null) return null;
    const userId = (body.user as { id?: unknown } | undefined)?.id;
    if (typeof userId !== "string" || firstUse(userId, code)) return null;
    db.query("DELETE FROM session WHERE token = ?").run(String(body.token ?? ""));
    return jsonReply(401, {
      error: "CODE_ALREADY_USED",
      message: "This code was already used. Wait for the next code in your authenticator app.",
    });
  }

  /**
   * Item 181 + W755: refuses a replayed TOTP code (revoking the newly issued
   * session), extracts the signed-in email for logging, and strips any raw
   * session `token` from the JSON reply so page script never sees it.
   */
  async function inspectAndSanitizeAuthReply(
    res: Response,
    code: string | null,
  ): Promise<{ response: Response; userEmail: string }> {
    if (!res.ok) return { response: res, userEmail: "" };
    const body = await parseJsonReplyObject(res);
    if (!body) return { response: res, userEmail: "" };
    const replayed = replayedCodeRefusal(body, code);
    if (replayed) return { response: replayed, userEmail: "" };
    const email = (body.user as { email?: unknown } | undefined)?.email;
    const userEmail = typeof email === "string" ? email.slice(0, MAX_ACCOUNT_KEY) : "";
    return { response: stripTokenField(res, body), userEmail };
  }

  /** Runs a credential check under the sign-in limiter with an in-flight concurrency slot. */
  async function runRateLimited(
    client: { address: string; tunnel: boolean },
    key: string | null,
    run: () => Promise<Response>,
  ): Promise<{ refused: Response } | { response: Response; failed: boolean }> {
    const verdict = signInLimiter.check(client.address, key, client.tunnel, Date.now());
    if (verdict.kind === "refuse") {
      return { refused: refuseSignIn(verdict.reason, verdict.retryAfterSeconds) };
    }
    const release = signInLimiter.enter(client.address, client.tunnel);
    try {
      if (verdict.delayMs > 0) await Bun.sleep(verdict.delayMs);
      const response = await run();
      const failed = response.status === 400 || response.status === 401;
      if (failed || response.ok) signInLimiter.record(client.address, key, failed, Date.now());
      return { response, failed };
    } finally {
      release();
    }
  }

  /** W694: a sign-in, after the address, account, and global limits allow it. */
  async function signIn(
    req: Request,
    pathname: string,
    rawBody: string | null,
    parsedBody: unknown,
    client: { address: string; tunnel: boolean },
    step: "password" | "code",
  ): Promise<Response> {
    const account = signInAccount(parsedBody);
    const code = totpCode(pathname, parsedBody);
    const forwarded = withClientHeader(req, client.address, rawBody);
    let userEmail = "";
    const result = await runRateLimited(client, account, async () => {
      const inspected = await inspectAndSanitizeAuthReply(await auth.handler(forwarded), code);
      userEmail = inspected.userEmail;
      return inspected.response;
    });
    if ("refused" in result) {
      signInLog.record({
        kind: "rate_limited",
        ok: false,
        account: account ?? "",
        address: client.address,
      });
      return result.refused;
    }
    logSignIn(result.response, step, account, client.address, userEmail);
    return result.response;
  }

  function logPasswordChange(ok: boolean, account: string, address: string): void {
    signInLog.record({
      kind: "password_changed",
      ok,
      account,
      address,
      // A change made is a user change by the account itself; a refusal is a failed attempt.
      ...(ok ? { by: account, detail: "other sessions ended" } : {}),
    });
  }

  /**
   * Item 181: a password change always ends the account's other sessions. A
   * wrong current password counts like a failed sign-in, and both are logged.
   */
  async function changePassword(
    req: Request,
    parsedBody: unknown,
    client: { address: string; tunnel: boolean },
  ): Promise<Response> {
    if (!parsedBody || typeof parsedBody !== "object" || Array.isArray(parsedBody)) {
      return jsonReply(400, { error: "INVALID_BODY" });
    }
    const session = await auth.api.getSession({ headers: req.headers });
    const account = session?.user.email ?? "";
    const forwarded = withClientHeader(
      req,
      client.address,
      JSON.stringify({ ...(parsedBody as Record<string, unknown>), revokeOtherSessions: true }),
    );
    const result = await runRateLimited(client, account || null, async () => {
      const inspected = await inspectAndSanitizeAuthReply(await auth.handler(forwarded), null);
      return inspected.response;
    });
    if ("refused" in result) return result.refused;
    if (result.failed || result.response.ok) {
      logPasswordChange(result.response.ok, account, client.address);
    }
    return result.response;
  }

  /** Password-verifying second-factor enrollment counts against the sign-in limiter too. */
  async function enableSecondFactor(
    req: Request,
    rawBody: string | null,
    client: { address: string; tunnel: boolean },
  ): Promise<Response> {
    const session = await auth.api.getSession({ headers: req.headers });
    const forwarded = withClientHeader(req, client.address, rawBody);
    const result = await runRateLimited(client, session?.user.email || null, () =>
      auth.handler(forwarded),
    );
    return "refused" in result ? result.refused : result.response;
  }

  /** Sign-ins, password changes, and 2FA password checks pass the Console's limits. */
  function route(
    req: Request,
    pathname: string,
    rawBody: string | null,
    parsedBody: unknown,
    client: { address: string; tunnel: boolean },
  ): Promise<Response> {
    if (isSignInAttempt(req.method, pathname)) {
      return signIn(
        req,
        pathname,
        rawBody,
        parsedBody,
        client,
        isCodeCheck(req.method, pathname) ? "code" : "password",
      );
    }
    if (req.method === "POST" && pathname.endsWith("/change-password")) {
      return changePassword(req, parsedBody, client);
    }
    if (req.method === "POST" && pathname.endsWith("/two-factor/enable")) {
      return enableSecondFactor(req, rawBody, client);
    }
    return auth.handler(withClientHeader(req, client.address, rawBody));
  }

  async function readOptionalAuthBody(req: Request): Promise<string | null | Response> {
    if (req.method === "GET" || req.method === "HEAD") return null;
    const read = await readBoundedRawBody(req, MAX_AUTH_BODY_BYTES);
    return read instanceof Response ? withD090Headers(read) : read;
  }

  async function handleAuth(req: Request, server?: PeerSource): Promise<Response> {
    const guard = checkSameOriginWrite(req, options.getAllowedHosts());
    if (guard) return guard;
    const pathname = new URL(req.url).pathname.toLowerCase();
    // W635 (H-02) / W651: always refuse public self-signup (case-insensitive), even before setup.
    if (pathname.includes("/sign-up")) return jsonReply(403, { error: "SIGNUP_DISABLED" });
    const rawBody = await readOptionalAuthBody(req);
    if (rawBody instanceof Response) return rawBody;
    await ensureReady();
    const parsedBody = parseAuthJson(rawBody);
    // W727: a second-factor code check counts like a sign-in attempt, so the
    // W694 limits also slow code guessing. A trusted device would skip the
    // code at later sign-ins, which the owner does not want.
    const refusal = trustedDeviceRefusal(req.method, pathname, parsedBody);
    if (refusal) return refusal;
    const client = clientAddress(
      req.headers,
      server?.requestIP(req)?.address ?? null,
      options.trustForwarded ?? true,
    );
    return withD090Headers(await route(req, pathname, rawBody, parsedBody, client));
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
