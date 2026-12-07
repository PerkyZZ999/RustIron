// W855 (item 82): the helpers, types, and limits shared by the Console auth modules.
import { Database } from "bun:sqlite";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import {
  closeSync,
  constants,
  fchmodSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { twoFactor } from "better-auth/plugins/two-factor";
import { z } from "zod";
import { checkSameOriginMutation, jsonReply } from "./backend-server";
import { parseBody, readJsonBody } from "./request-body";
import { openPrivateDatabase } from "./sqlite-open";

/** W694: the part of Bun's server `handleAuth` reads: the connection's peer address. */
export type PeerSource = { requestIP(req: Request): { address: string } | null };

/** W694: the header the Console sets, replacing any client copy, for Better Auth's limiter. */
export const CLIENT_HEADER = "x-rustiron-client";
export const MAX_ACCOUNT_KEY = 254;

export type ConsoleRole = "admin" | "operator" | "viewer";

export type ConsoleAccountUser = {
  id: string;
  name: string;
  email: string;
  role: ConsoleRole;
  createdAt: string;
  activeSessions: number;
};

export type ConsoleAuthStatus = {
  auth_provider: "better-auth";
  auth_required: boolean;
  setup_required: boolean;
  /** Null unless the caller is signed in. */
  user_count: number | null;
  session: {
    sessionId: string;
    user: {
      id: string;
      name: string;
      email: string;
      role: ConsoleRole;
      /** W727: the account signs in with an authenticator app code too. */
      twoFactorEnabled: boolean;
    };
  } | null;
};

export type AuthBackendOptions = {
  dbPath?: string;
  secret?: string;
  setupToken?: string;
  /** W663-C1: production refuses first-run setup without a token; one is generated if unset. */
  requireSetupToken?: boolean;
  baseURL: string;
  trustedOrigins?: string[];
  forceRequired?: boolean;
  disableEnforcement?: boolean;
  /** Trust `X-Forwarded-For` from loopback peers (reverse proxy mode); defaults to true. */
  trustForwarded?: boolean;
  getAllowedHosts: () => Set<string>;
};

const VALID_ROLES = new Set<ConsoleRole>(["admin", "operator", "viewer"]);
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
export const MAX_AUTH_BODY_BYTES = 32_768;
export const MAX_PASSWORD_LENGTH = 128;
export const LOGIN_WINDOW_MS = 60_000;
export const LOGIN_MAX_FAILURES = 5;
/** W678: seconds a Console session stays valid without use. */
export const SESSION_LIFETIME_SECONDS = 12 * 60 * 60;

/** W727: the letters of a recovery code: no 0/O, 1/I/L, or other look-alikes. */
const RECOVERY_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";

/**
 * W727: ten recovery codes in the approved `XXXX-XXXX` form (owner, 2026-11-27):
 * 8 letters each from a 31-letter alphabet, from the system's secure random
 * source, with rejection sampling so every letter is equally likely.
 */
export function generateRecoveryCodes(count = 10): string[] {
  const limit = 256 - (256 % RECOVERY_ALPHABET.length);
  const alphabetLen = RECOVERY_ALPHABET.length;
  let pool = randomBytes(Math.max(count * 12, 64));
  let offset = 0;
  const pick = (): string => {
    for (;;) {
      if (offset >= pool.length) {
        pool = randomBytes(Math.max(count * 4, 32));
        offset = 0;
      }
      const byte = pool[offset++] ?? 0;
      if (byte < limit) {
        return RECOVERY_ALPHABET[byte % alphabetLen] ?? "";
      }
    }
  };
  return Array.from({ length: count }, () => {
    const letters = Array.from({ length: 8 }, pick).join("");
    return `${letters.slice(0, 4)}-${letters.slice(4)}`;
  });
}

/**
 * W727: the TOTP second factor (owner, 2026-11-27). The factor turns on only
 * after one verified code. Recovery codes are stored encrypted: the plugin's
 * default would store them as plain JSON.
 */
export function secondFactor() {
  return twoFactor({
    issuer: "Rustiron Console",
    backupCodeOptions: {
      storeBackupCodes: "encrypted",
      customBackupCodesGenerate: () => generateRecoveryCodes(),
    },
  });
}

/** W727: the two second-factor code checks of a sign-in. */
export function isCodeCheck(method: string, pathname: string): boolean {
  return (
    method === "POST" &&
    (pathname.endsWith("/two-factor/verify-totp") ||
      pathname.endsWith("/two-factor/verify-backup-code"))
  );
}

/** W727: a password sign-in or a code check, which the W694 limits count alike. */
export function isSignInAttempt(method: string, pathname: string): boolean {
  return method === "POST" && (pathname.includes("/sign-in") || isCodeCheck(method, pathname));
}

/**
 * W727: a code check that asks Better Auth to remember this browser is
 * refused, so every sign-in asks for a code (owner, 2026-11-27).
 */
export function trustedDeviceRefusal(
  method: string,
  pathname: string,
  parsedBody: unknown,
): Response | null {
  if (!isCodeCheck(method, pathname)) return null;
  if ((parsedBody as { trustDevice?: unknown } | null)?.trustDevice !== true) return null;
  return jsonReply(400, { error: "TRUSTED_DEVICES_DISABLED" });
}

export function parseRole(raw: unknown): ConsoleRole {
  return typeof raw === "string" && VALID_ROLES.has(raw as ConsoleRole)
    ? (raw as ConsoleRole)
    : "viewer";
}

export function defaultAuthDbPath(): string {
  return join(homedir(), ".config", "rustiron-console", "auth.sqlite");
}

function readPrivateSecretFile(secretPath: string): string | null {
  let fd: number;
  try {
    fd = openSync(secretPath, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return null;
    throw error;
  }
  try {
    const info = fstatSync(fd);
    if (!info.isFile()) {
      throw new Error(`Refusing non-regular secret file at ${secretPath}.`);
    }
    return readFileSync(fd, "utf8").trim();
  } finally {
    closeSync(fd);
  }
}

export function loadOrCreateSecret(dbPath: string, explicit?: string, suffix = ".secret"): string {
  if (explicit && explicit.length >= 32) return explicit;
  if (dbPath === ":memory:") return randomBytes(32).toString("hex");
  const secretPath = `${dbPath}${suffix}`;
  mkdirSync(dirname(secretPath), { recursive: true, mode: 0o700 });
  const existing = readPrivateSecretFile(secretPath);
  if (existing && existing.length >= 32) return existing;
  // Refuse to replace a symlink at the target path.
  try {
    if (!lstatSync(secretPath).isFile()) {
      throw new Error(`Refusing non-regular secret file at ${secretPath}.`);
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  const generated = randomBytes(32).toString("hex");
  const tmpPath = `${secretPath}.${randomBytes(8).toString("hex")}.tmp`;
  const fd = openSync(
    tmpPath,
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
    0o600,
  );
  try {
    fchmodSync(fd, 0o600);
    writeSync(fd, `${generated}\n`, null, "utf8");
    fsyncSync(fd);
  } catch (error) {
    closeSync(fd);
    try {
      unlinkSync(tmpPath);
    } catch {
      // Best-effort cleanup of temp secret file.
    }
    throw error;
  }
  closeSync(fd);
  renameSync(tmpPath, secretPath);
  return generated;
}

/**
 * Users before migrations ran: a missing `user` table means none. W722: any
 * other database error stops the start, so it never reads as "no users".
 */
export function countUsersIn(db: Database): number {
  try {
    const row = db.query("SELECT COUNT(*) as c FROM user").get() as { c: number } | null;
    return row?.c ?? 0;
  } catch (error) {
    if (error instanceof Error && error.message === "no such table: user") return 0;
    throw error;
  }
}

const AUTH_SCHEMA_VERSION = 1;

export function openAuthDatabase(dbPath: string): Database {
  const { db, currentVersion } = openPrivateDatabase(dbPath, "auth", AUTH_SCHEMA_VERSION);
  if (currentVersion < AUTH_SCHEMA_VERSION) {
    db.exec(`PRAGMA user_version = ${AUTH_SCHEMA_VERSION};`);
  }
  return db;
}

export function checkSameOriginWrite(req: Request, allowedHosts: Set<string>): Response | null {
  return checkSameOriginMutation(req, allowedHosts);
}

export function tokenEquals(expected: string, provided: string): boolean {
  const a = createHash("sha256").update(expected, "utf8").digest();
  const b = createHash("sha256").update(provided, "utf8").digest();
  return timingSafeEqual(a, b);
}

const ACCOUNT_REFUSAL = {
  error: "INVALID_ACCOUNT_INPUT",
  message: "Provide a name, valid email, and password between 10 and 128 characters.",
};

const roleSchema = z.enum(["admin", "operator", "viewer"]);

/** W681: setup and account creation; `role` is ignored by setup, which always makes an Admin. */
const accountBody = z.strictObject({
  name: z.string().trim().min(2).max(100),
  email: z.string().trim().toLowerCase().regex(EMAIL_RE),
  password: z.string().min(10).max(MAX_PASSWORD_LENGTH),
  role: roleSchema.default("viewer"),
  setupToken: z.string().trim().default(""),
});

/** W681: a role change must name a valid role; it no longer falls back to Viewer. */
export const roleBody = z.strictObject({ role: roleSchema });

export type ParsedAccount = z.infer<typeof accountBody>;

/** W744 (QA-13): name the field and its rule instead of one sentence for all. */
const ACCOUNT_FIELD_MESSAGES: Record<string, string> = {
  name: "Enter a name of 2 to 100 characters.",
  email: "Enter a valid email address.",
  password: "Enter a password of 10 to 128 characters.",
};

function accountRefusal(field: string | undefined) {
  const message = field === undefined ? undefined : ACCOUNT_FIELD_MESSAGES[field];
  return message ? { error: ACCOUNT_REFUSAL.error, field, message } : ACCOUNT_REFUSAL;
}

export async function parseAccountBody(req: Request): Promise<ParsedAccount | Response> {
  const payload = await readJsonBody(req, MAX_AUTH_BODY_BYTES);
  if (payload instanceof Response) return payload;
  return parseBody(accountBody, payload, accountRefusal);
}

export function parseUserId(url: string): string | null {
  const path = new URL(url).pathname;
  const match = /^\/api\/accounts\/users\/([A-Za-z0-9_-]{4,64})$/.exec(path);
  return match?.[1] ?? null;
}

/**
 * W729 (TOTP task 37): an Admin without a second factor may only finish its setup.
 * `/api/auth/*` stays open for the setup and for sign-out.
 */
export function secondFactorRefusal(
  session: NonNullable<ConsoleAuthStatus["session"]>,
): Response | null {
  if (session.user.role !== "admin" || session.user.twoFactorEnabled) return null;
  return jsonReply(403, {
    error: "SECOND_FACTOR_REQUIRED",
    message: "Set up a second factor to continue.",
  });
}

/** The refusal for a signed-in caller: no second factor yet, or a role outside `allowedRoles`. */
export function accessRefusal(
  session: NonNullable<ConsoleAuthStatus["session"]>,
  allowedRoles?: ConsoleRole[],
): Response | null {
  const refusal = secondFactorRefusal(session);
  if (refusal) return refusal;
  if (allowedRoles && !allowedRoles.includes(session.user.role)) {
    return jsonReply(403, { error: "INSUFFICIENT_ROLE" });
  }
  return null;
}
