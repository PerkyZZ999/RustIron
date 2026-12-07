// W889 (item 128): the forwarder routes of the mail backend.
import { randomUUID } from "node:crypto";

import { jsonReply } from "./backend-server";
import { parseBody, readJsonBody } from "./request-body";
import { MAX_MAIL_BODY_BYTES, aliasBody, checkWriteOrigin, extractTailId } from "./mail-shared";
import type { MailAliasRow, MailCore } from "./mail-shared";

export function createAliasRoutes(core: MailCore) {
  const { db, writesEnabled, getAllowedHosts, ensureDomain } = core;

  async function createAlias(req: Request): Promise<Response> {
    const guard = checkWriteOrigin(req, getAllowedHosts(), writesEnabled);
    if (guard) return guard;
    const payload = await readJsonBody(req, MAX_MAIL_BODY_BYTES);
    if (payload instanceof Response) return payload;
    const body = parseBody(aliasBody, payload, {
      error: "INVALID_ALIAS",
      message: "Provide valid source and destination email addresses.",
    });
    if (body instanceof Response) return body;
    const { source, destination } = body;
    // W740 (QA-09): a forwarder to itself loops, and one over a mailbox takes its mail.
    if (source === destination) {
      return jsonReply(400, {
        error: "ALIAS_LOOP",
        message: "A forwarder cannot point to its own address. Choose another destination.",
      });
    }
    const domain = source.split("@")[1] ?? "";
    const now = new Date().toISOString();
    const id = `al_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
    const insertAlias = db.transaction((): Response | null => {
      if (db.query("SELECT id FROM mailboxes WHERE email = ?").get(source)) {
        return jsonReply(409, {
          error: "ADDRESS_IS_MAILBOX",
          message: `${source} is a mailbox. A forwarder with this address would take its mail; choose another source.`,
        });
      }
      if (db.query("SELECT id FROM mail_aliases WHERE source = ?").get(source)) {
        return jsonReply(409, {
          error: "ALIAS_EXISTS",
          message: `Forwarder for ${source} already exists.`,
        });
      }
      ensureDomain(domain, now);
      db.query(
        "INSERT INTO mail_aliases (id, source, domain, destination, enabled, created_at) VALUES (?, ?, ?, ?, 1, ?)",
      ).run(id, source, domain, destination, now);
      return null;
    });
    const conflict = insertAlias.immediate();
    if (conflict) return conflict;
    return jsonReply(201, {
      ok: true,
      alias: {
        id,
        source,
        domain,
        destination,
        enabled: true,
        createdAt: now,
      } satisfies MailAliasRow,
    });
  }

  async function deleteAlias(req: Request): Promise<Response> {
    if (req.method !== "DELETE") return jsonReply(405, { error: "METHOD_NOT_ALLOWED" });
    const guard = checkWriteOrigin(req, getAllowedHosts(), writesEnabled);
    if (guard) return guard;
    const id = extractTailId(req.url, "/api/mail/aliases/");
    if (!id) return jsonReply(400, { error: "INVALID_ID" });
    const deleted = db.query("DELETE FROM mail_aliases WHERE id = ?").run(id);
    if (deleted.changes === 0) {
      return jsonReply(404, { error: "NOT_FOUND" });
    }
    return jsonReply(200, { ok: true, deleted: id });
  }

  return { createAlias, deleteAlias };
}
