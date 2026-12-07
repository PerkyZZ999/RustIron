// W631 (P29 Slice 11): what the mail routes share: the row types, the
// console-local SQLite catalog, its readers, the bundle export, and the
// request schemas and refusals. W889 (item 128): split from mail-backend.ts.
import { Database } from "bun:sqlite";
import { homedir } from "node:os";
import { join } from "node:path";
import { openPrivateDatabase } from "./sqlite-open";

import { z } from "zod";

import { checkSameOriginMutation, jsonReply } from "./backend-server";
import { parseBody, readJsonBody } from "./request-body";

export type MailDomainRow = {
  domain: string;
  enabled: boolean;
  dkimSelector: string;
  createdAt: string;
};

export type MailboxRow = {
  id: string;
  email: string;
  domain: string;
  localPart: string;
  quotaMb: number;
  enabled: boolean;
  createdAt: string;
  updatedAt: string;
};

export type MailAliasRow = {
  id: string;
  source: string;
  domain: string;
  destination: string;
  enabled: boolean;
  createdAt: string;
};

export type MailStatePayload = {
  domains: MailDomainRow[];
  mailboxes: MailboxRow[];
  aliases: MailAliasRow[];
};

const LOCAL_PART_RE = /^[a-z0-9][a-z0-9._+-]{0,62}$/i;
const DOMAIN_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const EMAIL_RE = /^[a-z0-9][a-z0-9._+-]{0,62}@[a-z0-9.-]+\.[a-z]{2,}$/i;
const ID_RE = /^[a-z0-9_-]{4,64}$/i;

export function defaultMailDbPath(): string {
  return join(homedir(), ".config", "rustiron-console", "mail.sqlite");
}

const MAIL_SCHEMA_VERSION = 1;

export function openMailDb(dbPath: string): Database {
  const { db, currentVersion } = openPrivateDatabase(dbPath, "mail", MAIL_SCHEMA_VERSION);
  db.exec(`
    CREATE TABLE IF NOT EXISTS mail_domains (
      domain TEXT PRIMARY KEY,
      enabled INTEGER NOT NULL DEFAULT 1,
      dkim_selector TEXT NOT NULL DEFAULT 'rustiron1',
      created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS mailboxes (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      domain TEXT NOT NULL,
      local_part TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      quota_mb INTEGER NOT NULL DEFAULT 1024,
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS mail_aliases (
      id TEXT PRIMARY KEY,
      source TEXT NOT NULL UNIQUE,
      domain TEXT NOT NULL,
      destination TEXT NOT NULL,
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS mailboxes_domain_local ON mailboxes (domain, local_part);
    CREATE INDEX IF NOT EXISTS mail_aliases_domain_source ON mail_aliases (domain, source);
  `);
  if (currentVersion < MAIL_SCHEMA_VERSION) {
    db.exec(`PRAGMA user_version = ${MAIL_SCHEMA_VERSION};`);
  }
  return db;
}

export const MAX_MAIL_BODY_BYTES = 32_768;
const MAX_MAIL_PASSWORD_LENGTH = 128;

export function checkWriteOrigin(
  req: Request,
  allowedHosts: ReadonlySet<string>,
  writesEnabled: boolean,
): Response | null {
  if (!writesEnabled) {
    return jsonReply(
      405,
      {
        error: "MAIL_WRITES_DISABLED",
        message: "Mail catalog writes are disabled under D-090 default read-only mode.",
      },
      { allow: "GET, HEAD" },
    );
  }
  return checkSameOriginMutation(req, allowedHosts);
}

export function extractTailId(url: string, prefix: string): string | null {
  const path = new URL(url).pathname;
  if (!path.startsWith(prefix)) return null;
  const id = path.slice(prefix.length);
  return ID_RE.test(id) ? id : null;
}

export function readStateFromDb(db: Database): MailStatePayload {
  const domains = (
    db
      .query("SELECT domain, enabled, dkim_selector, created_at FROM mail_domains ORDER BY domain")
      .all() as {
      domain: string;
      enabled: number;
      dkim_selector: string;
      created_at: string;
    }[]
  ).map((d) => ({
    domain: d.domain,
    enabled: d.enabled === 1,
    dkimSelector: d.dkim_selector,
    createdAt: d.created_at,
  }));

  const mailboxes = (
    db
      .query(
        "SELECT id, email, domain, local_part, quota_mb, enabled, created_at, updated_at FROM mailboxes ORDER BY domain, local_part",
      )
      .all() as {
      id: string;
      email: string;
      domain: string;
      local_part: string;
      quota_mb: number;
      enabled: number;
      created_at: string;
      updated_at: string;
    }[]
  ).map((m) => ({
    id: m.id,
    email: m.email,
    domain: m.domain,
    localPart: m.local_part,
    quotaMb: m.quota_mb,
    enabled: m.enabled === 1,
    createdAt: m.created_at,
    updatedAt: m.updated_at,
  }));

  const aliases = (
    db
      .query(
        "SELECT id, source, domain, destination, enabled, created_at FROM mail_aliases ORDER BY domain, source",
      )
      .all() as {
      id: string;
      source: string;
      domain: string;
      destination: string;
      enabled: number;
      created_at: string;
    }[]
  ).map((a) => ({
    id: a.id,
    source: a.source,
    domain: a.domain,
    destination: a.destination,
    enabled: a.enabled === 1,
    createdAt: a.created_at,
  }));

  return { domains, mailboxes, aliases };
}

export function renderPostfixDovecotBundle(state: MailStatePayload) {
  const activeDomains = state.domains
    .filter((d) => d.enabled && DOMAIN_RE.test(d.domain))
    .map((d) => d.domain);
  const activeBoxes = state.mailboxes.filter(
    (m) =>
      m.enabled &&
      DOMAIN_RE.test(m.domain) &&
      LOCAL_PART_RE.test(m.localPart) &&
      EMAIL_RE.test(m.email),
  );
  const activeAliases = state.aliases.filter(
    (a) => a.enabled && EMAIL_RE.test(a.source) && EMAIL_RE.test(a.destination),
  );

  const virtualDomains = activeDomains.map((d) => `${d} OK`).join("\n");
  const virtualMailboxes = activeBoxes
    .map((m) => `${m.email} ${m.domain}/${m.localPart}/`)
    .join("\n");
  const virtualAliases = activeAliases.map((a) => `${a.source} ${a.destination}`).join("\n");
  const dovecotUsers = activeBoxes
    .map(
      (m) =>
        `${m.email}:<hashed-on-host>:5000:5000::/var/vmail/${m.domain}/${m.localPart}::userdb_quota_rule=*:storage=${m.quotaMb}M`,
    )
    .join("\n");

  return {
    schema: "rustiron-mail-bundle/1",
    sync_state: "pending_host_sync",
    note: "Console-local mailbox catalog export. Passwords are stored Argon2id-hashed in console SQLite; transfer hashes through a reviewed host procedure before enabling Dovecot auth.",
    postfix_virtual_domains: virtualDomains,
    postfix_virtual_mailboxes: virtualMailboxes,
    postfix_virtual_aliases: virtualAliases,
    dovecot_users_preview: dovecotUsers,
  };
}

const MAILBOX_ADDRESS_REFUSAL = {
  error: "INVALID_MAILBOX_ADDRESS",
  message: "Provide a valid mailbox name and domain.",
};
const WEAK_PASSWORD_REFUSAL = {
  error: "WEAK_PASSWORD",
  message: "Mailbox password must be between 8 and 128 characters.",
};
const QUOTA_REFUSAL = { error: "INVALID_QUOTA", message: "Quota must be 50–102400 MiB." };
const MAIL_REQUEST_REFUSAL = {
  error: "INVALID_REQUEST",
  message: "Unexpected or malformed field.",
};

const mailPassword = z.string().min(8).max(MAX_MAIL_PASSWORD_LENGTH);
const quotaMbSchema = z.int().min(50).max(102400);
const mailAddress = z.string().trim().toLowerCase().regex(EMAIL_RE);

/** W681: unknown fields are refused; each field keeps its own refusal code. */
export const newMailboxBody = z.strictObject({
  localPart: z.string().trim().toLowerCase().regex(LOCAL_PART_RE),
  domain: z.string().trim().toLowerCase().regex(DOMAIN_RE),
  password: mailPassword,
  quotaMb: quotaMbSchema.default(1024),
});

/**
 * W681: a non-boolean `enabled` is now refused instead of ignored.
 * W981: a patch must change something; `{}` used to answer 200 and change nothing.
 */
export const mailboxPatchBody = z
  .strictObject({
    quotaMb: quotaMbSchema.optional(),
    enabled: z.boolean().optional(),
    password: mailPassword.optional(),
  })
  .refine((patch) => Object.values(patch).some((value) => value !== undefined));

export const aliasBody = z.strictObject({ source: mailAddress, destination: mailAddress });

function mailboxRefusal(field: string | undefined) {
  if (field === "localPart" || field === "domain") return MAILBOX_ADDRESS_REFUSAL;
  if (field === "password") return WEAK_PASSWORD_REFUSAL;
  if (field === "quotaMb") return QUOTA_REFUSAL;
  return MAIL_REQUEST_REFUSAL;
}

export async function readMailBody<T>(req: Request, schema: z.ZodType<T>): Promise<T | Response> {
  const payload = await readJsonBody(req, MAX_MAIL_BODY_BYTES);
  if (payload instanceof Response) return payload;
  return parseBody(schema, payload, mailboxRefusal);
}

/** W889: what the route modules share: the catalog, the write switch, and the hosts. */
export type MailCore = {
  db: Database;
  writesEnabled: boolean;
  getAllowedHosts: () => ReadonlySet<string>;
  ensureDomain: (domain: string, now: string) => void;
};
