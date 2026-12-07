// W855 (item 82): reading and requiring a Console session, and the status route.
import { checkD090Request, jsonReply } from "./backend-server";
import {
  type ConsoleRole,
  type ConsoleAuthStatus,
  parseRole,
  checkSameOriginWrite,
  secondFactorRefusal,
  accessRefusal,
} from "./auth-shared";
import type { AuthCore } from "./auth-backend";

export function createAuthSessions(core: AuthCore) {
  const { db, auth, options, ensureReady, countUsers, hasUsers, isEnforcementActive } = core;

  async function readSession(req: Request): Promise<ConsoleAuthStatus["session"]> {
    await ensureReady();
    const res = await auth.api.getSession({ headers: req.headers });
    if (!res?.user || !res.session) return null;
    const row = db
      .query("SELECT role, twoFactorEnabled FROM user WHERE id = ?")
      .get(res.user.id) as { role?: string; twoFactorEnabled?: number | boolean | null } | null;
    return {
      sessionId: res.session.id,
      user: {
        id: res.user.id,
        name: res.user.name,
        email: res.user.email,
        role: parseRole(row?.role ?? (res.user as { role?: unknown }).role),
        twoFactorEnabled: Boolean(row?.twoFactorEnabled),
      },
    };
  }

  async function requireSession(
    req: Request,
    allowedRoles?: ConsoleRole[],
    opts?: { requireInitialized?: boolean },
  ): Promise<{ session: ConsoleAuthStatus["session"] } | { error: Response }> {
    await ensureReady();
    if (options.disableEnforcement) return { session: null };
    if (!hasUsers()) {
      if (opts?.requireInitialized || options.forceRequired) {
        return { error: jsonReply(401, { error: "SETUP_REQUIRED" }) };
      }
      return { session: null };
    }
    const session = await readSession(req);
    if (!session) {
      return { error: jsonReply(401, { error: "AUTH_REQUIRED" }) };
    }
    const refusal = accessRefusal(session, allowedRoles);
    return refusal ? { error: refusal } : { session };
  }

  async function status(req: Request): Promise<Response> {
    const guard = checkD090Request(req, options.getAllowedHosts());
    if (guard) return guard;
    await ensureReady();
    const userCount = countUsers();
    const session = await readSession(req);
    const body: ConsoleAuthStatus = {
      auth_provider: "better-auth",
      auth_required: isEnforcementActive(),
      setup_required: userCount === 0,
      // W721: the account count is for signed-in callers only.
      user_count: session ? userCount : null,
      session,
    };
    return jsonReply(200, body);
  }

  async function requireAdminSession(
    req: Request,
  ): Promise<{ session: NonNullable<ConsoleAuthStatus["session"]> } | { error: Response }> {
    const guard = checkSameOriginWrite(req, options.getAllowedHosts());
    if (guard) return { error: guard };
    await ensureReady();
    const session = await readSession(req);
    if (!session) return { error: jsonReply(401, { error: "AUTH_REQUIRED" }) };
    if (session.user.role !== "admin")
      return { error: jsonReply(403, { error: "ADMIN_REQUIRED" }) };
    const refusal = secondFactorRefusal(session);
    if (refusal) return { error: refusal };
    return { session };
  }

  return { readSession, requireSession, status, requireAdminSession };
}
