// W629 (P29 Slice 9): Better Auth Console user accounts, sessions, and role-based access
// backed by Bun's built-in SQLite (bun:sqlite). Preserves D-090 loopback hardening and
// separate host signing custody (Console auth gates panel access & roles, never host keys).
// W855 (item 82): this file builds the shared core; auth-sessions, auth-sign-in, and
// auth-accounts hold the routes, and auth-shared the helpers and types.
import { betterAuth } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import { createSignInLog } from "./sign-in-log";
import {
  CLIENT_HEADER,
  MAX_PASSWORD_LENGTH,
  SESSION_LIFETIME_SECONDS,
  secondFactor,
  defaultAuthDbPath,
  loadOrCreateSecret,
  countUsersIn,
  openAuthDatabase,
} from "./auth-shared";
import type { AuthBackendOptions } from "./auth-shared";
import { createAuthAccounts } from "./auth-accounts";
import { createAuthSessions } from "./auth-sessions";
import { createAuthSignIn } from "./auth-sign-in";

export type {
  AuthBackendOptions,
  ConsoleAccountUser,
  ConsoleAuthStatus,
  ConsoleRole,
} from "./auth-shared";
export { generateRecoveryCodes, SESSION_LIFETIME_SECONDS } from "./auth-shared";

/** W855: what the route modules share: the database, Better Auth, and the account counts. */
export type AuthCore = ReturnType<typeof createAuthCore>;
/** W855: the session reads the account routes build on. */
export type AuthSessions = ReturnType<typeof createAuthSessions>;

function createAuthCore(options: AuthBackendOptions) {
  const dbPath = options.dbPath ?? defaultAuthDbPath();
  const db = openAuthDatabase(dbPath);
  // v0.4 item 96: who signed in, from where, and user changes, for the Activity page.
  const signInLog = createSignInLog(db);
  const secret = loadOrCreateSecret(dbPath, options.secret);
  const setupTokenPath = `${dbPath}.setup-token`;
  const setupToken =
    options.setupToken ||
    (options.requireSetupToken && countUsersIn(db) === 0
      ? loadOrCreateSecret(dbPath, undefined, ".setup-token")
      : undefined);
  if (setupToken && !options.setupToken && dbPath !== ":memory:") {
    console.log(`Rustiron console first-run setup token: read it from ${setupTokenPath} (0600)`);
  }
  const trustedOrigins = options.trustedOrigins ?? [options.baseURL];

  const isHttpsOrigin = options.baseURL.trim().toLowerCase().startsWith("https://");
  const auth = betterAuth({
    database: db,
    baseURL: options.baseURL,
    basePath: "/api/auth",
    // W755 (QA-24): disable Better Auth routes that return/take raw session tokens
    // or mutate user accounts outside the Console's own admin/session endpoints.
    disabledPaths: [
      "/get-session",
      "/list-sessions",
      "/revoke-session",
      "/revoke-sessions",
      "/revoke-other-sessions",
      "/update-user",
      "/delete-user",
      "/change-email",
    ],
    secret,
    trustedOrigins,
    emailAndPassword: {
      enabled: true,
      minPasswordLength: 10,
      maxPasswordLength: MAX_PASSWORD_LENGTH,
      autoSignIn: true,
    },
    // W678 (security-and-hardening): an admin console session lasts 12 hours,
    // refreshed hourly while in use, instead of Better Auth's 7-day default.
    session: {
      expiresIn: SESSION_LIFETIME_SECONDS,
      updateAge: 60 * 60,
    },
    rateLimit: {
      enabled: true,
      window: 60,
      max: 20,
      storage: "memory",
      // W703: only the first-Admin setup reaches sign-up (public sign-up is 403
      // before Better Auth). Setup has its own limiter and a one-time 409, and
      // the process-wide count would otherwise couple separate backends.
      customRules: { "/sign-up/email": false },
    },
    plugins: [secondFactor()],
    user: {
      additionalFields: {
        role: {
          type: "string",
          defaultValue: "viewer",
          input: false,
        },
      },
    },
    advanced: {
      // W694: Better Auth keys its own limits on the address the Console derived.
      ipAddress: { ipAddressHeaders: [CLIENT_HEADER] },
      useSecureCookies: isHttpsOrigin,
      defaultCookieAttributes: {
        httpOnly: true,
        sameSite: "strict",
        secure: isHttpsOrigin,
      },
    },
  });

  let migrated: Promise<void> | null = null;
  function ensureReady(): Promise<void> {
    if (!migrated) {
      migrated = getMigrations(auth.options).then((m) => m.runMigrations());
    }
    return migrated;
  }

  let hasUsersCached = false;

  function countUsers(): number {
    const row = db.query("SELECT COUNT(*) as c FROM user").get() as { c: number } | null;
    const count = row?.c ?? 0;
    if (count > 0) hasUsersCached = true;
    return count;
  }

  /** Monotonic check: once the first Admin exists, the last Admin can never be removed. */
  function hasUsers(): boolean {
    return hasUsersCached || countUsers() > 0;
  }

  function countAdmins(): number {
    const row = db.query("SELECT COUNT(*) as c FROM user WHERE role = 'admin'").get() as {
      c: number;
    } | null;
    return row?.c ?? 0;
  }

  function isEnforcementActive(): boolean {
    if (options.disableEnforcement) return false;
    if (options.forceRequired) return true;
    return hasUsers();
  }

  async function callSignUp(account: { name: string; email: string; password: string }) {
    const signUpReq = new Request(new URL("/api/auth/sign-up/email", options.baseURL), {
      method: "POST",
      // W694: a server-side call; the setup route has its own limiter.
      headers: {
        "content-type": "application/json",
        origin: options.baseURL,
        [CLIENT_HEADER]: "127.0.0.1",
      },
      body: JSON.stringify(account),
    });
    return auth.handler(signUpReq);
  }

  return {
    db,
    auth,
    options,
    signInLog,
    ensureReady,
    countUsers,
    hasUsers,
    countAdmins,
    isEnforcementActive,
    callSignUp,
    setupToken,
    setupTokenPath,
  };
}

export function createConsoleAuthBackend(options: AuthBackendOptions) {
  const core = createAuthCore(options);
  const sessions = createAuthSessions(core);
  const signIn = createAuthSignIn(core);
  const accounts = createAuthAccounts(core, sessions);
  return {
    status: sessions.status,
    setupAdmin: signIn.setupAdmin,
    handleAuth: signIn.handleAuth,
    usersCollection: accounts.usersCollection,
    mutateUser: accounts.mutateUser,
    revokeOtherSessions: accounts.revokeOtherSessions,
    requireSession: sessions.requireSession,
    signInEvents: signIn.signInEvents,
    close: () => core.db.close(),
  };
}
