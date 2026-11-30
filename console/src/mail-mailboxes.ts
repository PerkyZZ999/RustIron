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

  async function createMailbox(req: Request): Promise<Response> {
    const guard = checkWriteOrigin(req, getAllowedHosts(), writesEnabled);
    if (guard) return guard;
    const parsed = await readMailBody(req, newMailboxBody);
    if (parsed instanceof Response) return parsed;
    const { localPart, domain, password, quotaMb } = parsed;

    const email = `${localPart}@${domain}`;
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

    const now = new Date().toISOString();
    const id = `mb_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
    const hash = await Bun.password.hash(password, { algorithm: "argon2id" });
    db.transaction(() => {
      ensureDomain(domain, now);
      db.query(
        "INSERT INTO mailboxes (id, email, domain, local_part, password_hash, quota_mb, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?)",
      ).run(id, email, domain, localPart, hash, quotaMb, now, now);
    })();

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
    const nextQuota = body.quotaMb ?? null;
    const nextEnabled = body.enabled ?? null;
    const nextPassword = body.password;
    const nextHash = nextPassword
      ? await Bun.password.hash(nextPassword, { algorithm: "argon2id" })
      : null;
    const now = new Date().toISOString();
    const applyPatch = db.transaction(() => {
      if (nextQuota !== null) {
        db.query("UPDATE mailboxes SET quota_mb = ?, updated_at = ? WHERE id = ?").run(
          nextQuota,
          now,
          id,
        );
      }
      if (nextEnabled !== null) {
        db.query("UPDATE mailboxes SET enabled = ?, updated_at = ? WHERE id = ?").run(
          nextEnabled ? 1 : 0,
          now,
          id,
        );
      }
      if (nextHash !== null) {
        db.query("UPDATE mailboxes SET password_hash = ?, updated_at = ? WHERE id = ?").run(
          nextHash,
          now,
          id,
        );
      }
    });
    applyPatch();
    return jsonReply(200, { ok: true, id });
  }

  async function mutateMailbox(req: Request): Promise<Response> {
    const guard = checkWriteOrigin(req, getAllowedHosts(), writesEnabled);
    if (guard) return guard;
    const id = extractTailId(req.url, "/api/mail/mailboxes/");
    if (!id) return jsonReply(400, { error: "INVALID_ID" });
    if (!db.query("SELECT id FROM mailboxes WHERE id = ?").get(id)) {
      return jsonReply(404, { error: "NOT_FOUND" });
    }
    if (req.method === "PATCH") return patchMailbox(req, id);
    if (req.method === "DELETE") {
      db.query("DELETE FROM mailboxes WHERE id = ?").run(id);
      return jsonReply(200, { ok: true, deleted: id });
    }
    return jsonReply(405, { error: "METHOD_NOT_ALLOWED" });
  }

  return { createMailbox, mutateMailbox };
}
