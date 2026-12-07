// W889 (item 128): the mailbox routes of the mail backend.
import { randomUUID } from "node:crypto";

import { jsonReply } from "./backend-server";
import {
  checkWriteOrigin,
  extractTailId,
  mailboxPatchBody,
  newMailboxBody,
  readMailBody,
} from "./mail-shared";
import type { MailCore, MailboxRow } from "./mail-shared";

export function createMailboxRoutes(core: MailCore) {
  const { db, writesEnabled, getAllowedHosts, ensureDomain } = core;

  function mailboxConflict(email: string): Response | null {
    if (db.query("SELECT id FROM mailboxes WHERE email = ?").get(email)) {
      return jsonReply(409, {
        error: "MAILBOX_EXISTS",
        message: `Mailbox ${email} already exists.`,
      });
    }
    // W740 (QA-09): Postfix delivers a virtual alias first, so the mailbox would get nothing.
    if (db.query("SELECT id FROM mail_aliases WHERE source = ?").get(email)) {
      return jsonReply(409, {
        error: "ADDRESS_IS_FORWARDER",
        message: `${email} is a forwarder. Remove the forwarder first, or choose another mailbox name.`,
      });
    }
    return null;
  }

  function buildMailboxPatch(
    fields: { quotaMb?: number; enabled?: boolean },
    nextHash: string | null,
    now: string,
    id: string,
  ): { sql: string; params: (string | number)[] } {
    const assignments = ["updated_at = ?"];
    const params: (string | number)[] = [now];
    if (fields.quotaMb !== undefined) {
      assignments.push("quota_mb = ?");
      params.push(fields.quotaMb);
    }
    if (fields.enabled !== undefined) {
      assignments.push("enabled = ?");
      params.push(fields.enabled ? 1 : 0);
    }
    if (nextHash !== null) {
      assignments.push("password_hash = ?");
      params.push(nextHash);
    }
    params.push(id);
    return { sql: `UPDATE mailboxes SET ${assignments.join(", ")} WHERE id = ?`, params };
  }

  async function createMailbox(req: Request): Promise<Response> {
    const guard = checkWriteOrigin(req, getAllowedHosts(), writesEnabled);
    if (guard) return guard;
    const parsed = await readMailBody(req, newMailboxBody);
    if (parsed instanceof Response) return parsed;
    const { localPart, domain, password, quotaMb } = parsed;

    const email = `${localPart}@${domain}`;
    const earlyConflict = mailboxConflict(email);
    if (earlyConflict) return earlyConflict;

    const now = new Date().toISOString();
    const id = `mb_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
    const hash = await Bun.password.hash(password, { algorithm: "argon2id" });
    // Re-check uniqueness inside an IMMEDIATE write transaction so concurrent creates
    // during async Argon2id hashing return 409 instead of a SQLite UNIQUE error.
    const insertMailbox = db.transaction((): Response | null => {
      const conflict = mailboxConflict(email);
      if (conflict) return conflict;
      ensureDomain(domain, now);
      db.query(
        "INSERT INTO mailboxes (id, email, domain, local_part, password_hash, quota_mb, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)",
      ).run(id, email, domain, localPart, hash, quotaMb, now, now);
      return null;
    });
    const conflict = insertMailbox.immediate();
    if (conflict) return conflict;

    return jsonReply(201, {
      ok: true,
      mailbox: {
        id,
        email,
        domain,
        localPart,
        quotaMb,
        enabled: true,
        createdAt: now,
        updatedAt: now,
      } satisfies MailboxRow,
    });
  }

  // W635 (M-03): validate every patch field and hash password BEFORE committing in one transaction.
  async function patchMailbox(req: Request, id: string): Promise<Response> {
    const body = await readMailBody(req, mailboxPatchBody);
    if (body instanceof Response) return body;
    const nextHash = body.password
      ? await Bun.password.hash(body.password, { algorithm: "argon2id" })
      : null;
    const { sql, params } = buildMailboxPatch(body, nextHash, new Date().toISOString(), id);
    const applyPatch = db.transaction(() => db.query(sql).run(...params));
    if (applyPatch.immediate().changes === 0) {
      return jsonReply(404, { error: "NOT_FOUND" });
    }
    return jsonReply(200, { ok: true, id });
  }

  async function mutateMailbox(req: Request): Promise<Response> {
    const guard = checkWriteOrigin(req, getAllowedHosts(), writesEnabled);
    if (guard) return guard;
    const id = extractTailId(req.url, "/api/mail/mailboxes/");
    if (!id) return jsonReply(400, { error: "INVALID_ID" });
    if (req.method === "PATCH") {
      if (!db.query("SELECT id FROM mailboxes WHERE id = ?").get(id)) {
        return jsonReply(404, { error: "NOT_FOUND" });
      }
      return patchMailbox(req, id);
    }
    if (req.method === "DELETE") {
      const deleted = db.query("DELETE FROM mailboxes WHERE id = ?").run(id);
      if (deleted.changes === 0) return jsonReply(404, { error: "NOT_FOUND" });
      return jsonReply(200, { ok: true, deleted: id });
    }
    return jsonReply(405, { error: "METHOD_NOT_ALLOWED" });
  }

  return { createMailbox, mutateMailbox };
}
