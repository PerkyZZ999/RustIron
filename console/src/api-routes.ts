// W712 (pass 33, fix 5): every Console API route with its access rule, in one
// table. The server and the browser gate both serve this table, so the gate
// runs the same route policy as production.
import type { ConsoleRole, createConsoleAuthBackend } from "./auth-backend";
import type { PeerSource } from "./auth-shared";
import { type createReadOnlyBackendHandlers, HSTS_HEADER } from "./backend-server";
import type { createMailBackend } from "./mail-backend";
import type { createWriteBackendHandlers } from "./write-backend";

type Handler = (req: Request) => Response | Promise<Response>;
type RouteHandler = (req: Request, server?: PeerSource) => Response | Promise<Response>;

/** The backends the route table serves. */
export type ApiBackends = {
  auth: Pick<
    ReturnType<typeof createConsoleAuthBackend>,
    | "handleAuth"
    | "status"
    | "setupAdmin"
    | "usersCollection"
    | "mutateUser"
    | "revokeOtherSessions"
    | "requireSession"
    | "signInEvents"
  >;
  readOnly: ReturnType<typeof createReadOnlyBackendHandlers>;
  write: ReturnType<typeof createWriteBackendHandlers>;
  mail: ReturnType<typeof createMailBackend>;
  hostLogs: Handler;
  agentSessions: Handler;
};

const WRITERS: ConsoleRole[] = ["admin", "operator"];

/**
 * The API routes. Account and auth routes check their own sessions. Every other
 * route needs a session once an Admin exists; writes need an Admin or Operator.
 * In production the observation and mail state also need the first Admin.
 */
export function consoleApiRoutes(
  backends: ApiBackends,
  options: { production: boolean; hsts?: boolean },
) {
  const { auth, readOnly, write, mail, hostLogs, agentSessions } = backends;
  const hsts = Boolean(options.hsts);

  function wrap(handler: RouteHandler): RouteHandler {
    if (!hsts) return handler;
    return async (req, server) => {
      const res = await handler(req, server);
      if (res.headers.has("strict-transport-security")) return res;
      const headers = new Headers(res.headers);
      headers.set("strict-transport-security", HSTS_HEADER);
      return new Response(res.body, {
        status: res.status,
        statusText: res.statusText,
        headers,
      });
    };
  }

  function protect(
    handler: Handler,
    roles?: ConsoleRole[],
    requireInitialized = true,
  ): RouteHandler {
    return wrap(async (req) => {
      const check = await auth.requireSession(req, roles, { requireInitialized });
      if ("error" in check) return check.error;
      return handler(req);
    });
  }

  // W635 (M-17): unauthenticated /api/backend/status returns capability flags only,
  // withholding Coordinator Doctor OS/kernel/profile metadata until authenticated.
  const backendStatus: RouteHandler = wrap(async (req) => {
    const check = await auth.requireSession(req, undefined, { requireInitialized: true });
    if ("error" in check) return readOnly.publicStatus(req);
    return readOnly.status(req);
  });

  return {
    "/api/auth/*": wrap(auth.handleAuth),
    "/api/accounts/status": wrap(auth.status),
    "/api/accounts/setup": wrap(auth.setupAdmin),
    "/api/accounts/users": wrap(auth.usersCollection),
    "/api/accounts/users/:userId": wrap(auth.mutateUser),
    "/api/accounts/sessions/revoke-others": wrap(auth.revokeOtherSessions),
    // v0.4 item 96 (owner): sign-ins carry emails and addresses, so Viewers do not see them.
    "/api/activity/sign-ins": protect(auth.signInEvents, WRITERS),
    "/api/activity/agent-sessions": protect(agentSessions, WRITERS),
    "/api/mail/state": protect(mail.getState, undefined, options.production),
    "/api/mail/export": protect(mail.exportBundle),
    "/api/mail/mailboxes": protect(mail.mailboxesCollection, WRITERS),
    "/api/mail/mailboxes/:id": protect(mail.mutateMailbox, WRITERS),
    "/api/mail/aliases": protect(mail.aliasesCollection, WRITERS),
    "/api/mail/aliases/:id": protect(mail.deleteAlias, WRITERS),
    "/api/host/logs": protect(hostLogs),
    // W663-C3: in production no host data is readable before the first Admin exists.
    "/api/observation": protect(readOnly.observation, undefined, options.production),
    "/api/host/update-check": protect(readOnly.updateCheck, undefined, options.production),
    "/api/backend/status": backendStatus,
    "/api/coordinator/live": protect(readOnly.coordinatorLive),
    "/api/coordinator/doctor": protect(readOnly.coordinatorDoctor),
    "/api/coordinator/sites": protect(readOnly.coordinatorSites),
    "/api/coordinator/drafts": protect(readOnly.coordinatorDrafts),
    "/api/coordinator/sites/:siteId": protect(readOnly.coordinatorSiteInspect),
    "/api/coordinator/operations/:operationId": protect(readOnly.coordinatorOperationStatus),
    "/api/coordinator/evidence/:operationId": protect(readOnly.coordinatorEvidenceExport),
    "/api/write/session": protect(write.session, WRITERS),
    "/api/write/plan/review": protect(write.review, WRITERS),
    "/api/write/plan/apply": protect(write.apply, WRITERS),
  } as const;
}
