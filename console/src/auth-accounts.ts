// W855 (item 82): the Admin account routes: list, create, change role, remove, and revoke other sessions.
import { checkD090Request, jsonReply, withD090Headers } from "./backend-server";
import { parseBody, readJsonBody } from "./request-body";
import {
  type ConsoleRole,
  type ConsoleAccountUser,
  MAX_AUTH_BODY_BYTES,
  parseRole,
  checkSameOriginWrite,
  roleBody,
  parseAccountBody,
  parseUserId,
  secondFactorRefusal,
} from "./auth-shared";
import type { AuthCore, AuthSessions } from "./auth-backend";

export function createAuthAccounts(core: AuthCore, sessions: AuthSessions) {
  const { db, options, signInLog, ensureReady, countUsers, countAdmins, callSignUp } = core;
  const { readSession, requireAdminSession } = sessions;

  async function listUsers(req: Request): Promise<Response> {
    const guard = checkD090Request(req, options.getAllowedHosts());
    if (guard) return guard;
    await ensureReady();
    if (countUsers() === 0) {
      return jsonReply(200, { setup_required: true, users: [] });
    }
    const session = await readSession(req);
    if (!session) return jsonReply(401, { error: "AUTH_REQUIRED" });
    if (session.user.role !== "admin") return jsonReply(403, { error: "ADMIN_REQUIRED" });
    const refusal = secondFactorRefusal(session);
    if (refusal) return refusal;

    const rows = db
      .query(
        `SELECT u.id, u.name, u.email, u.role, u.createdAt,
          (SELECT COUNT(*) FROM session s WHERE s.userId = u.id) as activeSessions
         FROM user u ORDER BY u.createdAt ASC`,
      )
      .all() as {
      id: string;
      name: string;
      email: string;
      role: string;
      createdAt: string | number;
      activeSessions: number;
    }[];

    const users: ConsoleAccountUser[] = rows.map((r) => ({
      id: r.id,
      name: r.name,
      email: r.email,
      role: parseRole(r.role),
      createdAt: new Date(r.createdAt).toISOString(),
      activeSessions: Number(r.activeSessions) || 0,
    }));
    return jsonReply(200, { setup_required: false, users });
  }

  async function createUser(req: Request): Promise<Response> {
    const authCheck = await requireAdminSession(req);
    if ("error" in authCheck) return authCheck.error;
    const parsed = await parseAccountBody(req);
    if (parsed instanceof Response) return parsed;
    if (db.query("SELECT id FROM user WHERE email = ?").get(parsed.email)) {
      return jsonReply(409, {
        error: "EMAIL_EXISTS",
        message: "That email is already registered.",
      });
    }
    const res = await callSignUp(parsed);
    if (!res.ok) return withD090Headers(res);
    const created = (await res.json()) as { user?: { id?: string } };
    if (created.user?.id) {
      db.query("UPDATE user SET role = ? WHERE id = ?").run(parsed.role, created.user.id);
      db.query("DELETE FROM session WHERE userId = ?").run(created.user.id);
    }
    signInLog.record({
      kind: "user_added",
      ok: true,
      account: parsed.email,
      address: "",
      by: authCheck.session.user.email,
      detail: parsed.role,
    });
    return jsonReply(201, {
      ok: true,
      user: { id: created.user?.id, name: parsed.name, email: parsed.email, role: parsed.role },
    });
  }

  const roleRank: Record<ConsoleRole, number> = { viewer: 0, operator: 1, admin: 2 };

  async function patchUserRole(
    req: Request,
    target: { id: string; role: string; email: string },
    actorEmail: string,
  ): Promise<Response> {
    const payload = await readJsonBody(req, MAX_AUTH_BODY_BYTES);
    if (payload instanceof Response) return payload;
    const body = parseBody(roleBody, payload, {
      error: "INVALID_ROLE",
      message: "Choose Admin, Operator, or Viewer.",
    });
    if (body instanceof Response) return body;
    const nextRole = body.role;
    const applyRole = db.transaction((): Response | null => {
      if (target.role === "admin" && nextRole !== "admin" && countAdmins() <= 1) {
        return jsonReply(409, {
          error: "LAST_ADMIN",
          message: "Cannot demote the last remaining Admin account.",
        });
      }
      db.query("UPDATE user SET role = ? WHERE id = ?").run(nextRole, target.id);
      if (roleRank[nextRole] < roleRank[parseRole(target.role)]) {
        db.query("DELETE FROM session WHERE userId = ?").run(target.id);
      }
      return null;
    });
    const refusal = applyRole();
    if (refusal) return refusal;
    signInLog.record({
      kind: "role_changed",
      ok: true,
      account: target.email,
      address: "",
      by: actorEmail,
      detail: `${parseRole(target.role)} to ${nextRole}`,
    });
    return jsonReply(200, { ok: true, id: target.id, role: nextRole });
  }

  function deleteUserAccount(
    target: { id: string; role: string; email: string },
    actor: { id: string; email: string },
  ): Response {
    const actorUserId = actor.id;
    if (target.id === actorUserId) {
      return jsonReply(409, {
        error: "CANNOT_DELETE_SELF",
        message: "Sign in as another Admin to remove this account.",
      });
    }
    const removeUser = db.transaction((): Response | null => {
      if (target.role === "admin" && countAdmins() <= 1) {
        return jsonReply(409, {
          error: "LAST_ADMIN",
          message: "Cannot delete the last remaining Admin account.",
        });
      }
      db.query("DELETE FROM session WHERE userId = ?").run(target.id);
      db.query("DELETE FROM account WHERE userId = ?").run(target.id);
      db.query("DELETE FROM user WHERE id = ?").run(target.id);
      return null;
    });
    const refusal = removeUser();
    if (refusal) return refusal;
    signInLog.record({
      kind: "user_removed",
      ok: true,
      account: target.email,
      address: "",
      by: actor.email,
      detail: parseRole(target.role),
    });
    return jsonReply(200, { ok: true, deleted: target.id });
  }

  async function mutateUser(req: Request): Promise<Response> {
    const authCheck = await requireAdminSession(req);
    if ("error" in authCheck) return authCheck.error;
    const userId = parseUserId(req.url);
    if (!userId) return jsonReply(400, { error: "INVALID_USER_ID" });
    const target = db.query("SELECT id, role, email FROM user WHERE id = ?").get(userId) as {
      id: string;
      role: string;
      email: string;
    } | null;
    if (!target) return jsonReply(404, { error: "USER_NOT_FOUND" });
    const actor = authCheck.session.user;
    if (req.method === "PATCH") return patchUserRole(req, target, actor.email);
    if (req.method === "DELETE") return deleteUserAccount(target, actor);
    return jsonReply(405, { error: "METHOD_NOT_ALLOWED" });
  }

  async function revokeOtherSessions(req: Request): Promise<Response> {
    if (req.method !== "POST") return jsonReply(405, { error: "METHOD_NOT_ALLOWED" });
    const guard = checkSameOriginWrite(req, options.getAllowedHosts());
    if (guard) return guard;
    await ensureReady();
    const session = await readSession(req);
    if (!session) return jsonReply(401, { error: "AUTH_REQUIRED" });
    db.query("DELETE FROM session WHERE userId = ? AND id != ?").run(
      session.user.id,
      session.sessionId,
    );
    return jsonReply(200, { ok: true });
  }

  async function usersCollection(req: Request): Promise<Response> {
    if (req.method === "GET" || req.method === "HEAD") return listUsers(req);
    if (req.method === "POST") return createUser(req);
    return jsonReply(405, { error: "METHOD_NOT_ALLOWED" });
  }

  return { usersCollection, mutateUser, revokeOtherSessions };
}
