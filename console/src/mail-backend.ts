// W631 (P29 Slice 11): Self-hosted Postfix + Dovecot virtual mailbox, alias/forwarder,
// and mail-domain management backed by Bun's built-in SQLite (bun:sqlite).
// Passwords are stored hashed only (never plaintext, never returned in read APIs).
// W889 (item 128): this file builds the shared core; mail-mailboxes and
// mail-aliases hold the write routes, and mail-shared the helpers and types.
import { checkD090Request, jsonReply } from "./backend-server";
import { createAliasRoutes } from "./mail-aliases";
import { createMailboxRoutes } from "./mail-mailboxes";
import {
  defaultMailDbPath,
  openMailDb,
  readStateFromDb,
  renderPostfixDovecotBundle,
} from "./mail-shared";
import type { MailCore } from "./mail-shared";

export type { MailAliasRow, MailboxRow, MailStatePayload } from "./mail-shared";

export function createMailBackend(options: {
  dbPath?: string;
  writesEnabled?: boolean;
  getAllowedHosts: () => ReadonlySet<string>;
}) {
  const db = openMailDb(options.dbPath ?? defaultMailDbPath());
  const writesEnabled = options.writesEnabled ?? false;

  function ensureDomain(domain: string, now: string) {
    db.query(
      "INSERT OR IGNORE INTO mail_domains (domain, enabled, dkim_selector, created_at) VALUES (?, 1, 'rustiron1', ?)",
    ).run(domain, now);
  }

  const core: MailCore = {
    db,
    writesEnabled,
    getAllowedHosts: options.getAllowedHosts,
    ensureDomain,
  };
  const { createMailbox, mutateMailbox } = createMailboxRoutes(core);
  const { createAlias, deleteAlias } = createAliasRoutes(core);

  async function getState(req: Request): Promise<Response> {
    const guard = checkD090Request(req, options.getAllowedHosts());
    if (guard) return guard;
    return jsonReply(200, { ...readStateFromDb(db), writesEnabled });
  }

  async function exportBundle(req: Request): Promise<Response> {
    const guard = checkD090Request(req, options.getAllowedHosts());
    if (guard) return guard;
    return jsonReply(200, renderPostfixDovecotBundle(readStateFromDb(db)));
  }

  async function mailboxesCollection(req: Request): Promise<Response> {
    if (req.method === "GET" || req.method === "HEAD") return getState(req);
    if (req.method === "POST") return createMailbox(req);
    return jsonReply(405, { error: "METHOD_NOT_ALLOWED" });
  }

  async function aliasesCollection(req: Request): Promise<Response> {
    if (req.method === "GET" || req.method === "HEAD") return getState(req);
    if (req.method === "POST") return createAlias(req);
    return jsonReply(405, { error: "METHOD_NOT_ALLOWED" });
  }

  return {
    getState,
    exportBundle,
    mailboxesCollection,
    mutateMailbox,
    aliasesCollection,
    deleteAlias,
    close: () => db.close(),
  };
}
