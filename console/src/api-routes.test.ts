// W712: the route policy of the one Console API table, through stand-in backends.
import { describe, expect, it } from "bun:test";

import { type ApiBackends, consoleApiRoutes } from "./api-routes";
import type { ConsoleRole } from "./auth-backend";

/** Every handler answers 200 with its own name, so a test sees which one ran. */
function stub<T>(): T {
  return new Proxy(
    {},
    { get: (_, name) => () => new Response(String(name), { status: 200 }) },
  ) as T;
}

/** A session backend whose caller's role comes from the `x-role` header. */
function sessions(): ApiBackends["auth"] {
  const requireSession = async (req: Request, roles?: ConsoleRole[]) => {
    const role = req.headers.get("x-role") as ConsoleRole | null;
    if (!role) return { error: new Response("AUTH_REQUIRED", { status: 401 }) };
    if (roles && !roles.includes(role)) {
      return { error: new Response("INSUFFICIENT_ROLE", { status: 403 }) };
    }
    return { session: null };
  };
  return new Proxy(
    {},
    {
      get: (_, name) =>
        name === "requireSession" ? requireSession : () => new Response(String(name)),
    },
  ) as ApiBackends["auth"];
}

const routes = consoleApiRoutes(
  {
    auth: sessions(),
    readOnly: stub(),
    write: stub(),
    mail: stub(),
    hostLogs: () => new Response("hostLogs"),
    agentSessions: () => new Response("agentSessions"),
  },
  { production: true },
);

async function call(path: keyof typeof routes, role?: ConsoleRole): Promise<number> {
  const headers = role ? { "x-role": role } : undefined;
  const handler = routes[path] as (req: Request) => Response | Promise<Response>;
  return (await handler(new Request(`http://127.0.0.1${path}`, { headers }))).status;
}

const SELF_CHECKED = [
  "/api/auth/*",
  "/api/accounts/status",
  "/api/accounts/setup",
  "/api/accounts/users",
  "/api/accounts/users/:userId",
  "/api/accounts/sessions/revoke-others",
  "/api/backend/status",
] as const;
const WRITES = [
  "/api/mail/mailboxes",
  "/api/mail/mailboxes/:id",
  "/api/mail/aliases",
  "/api/mail/aliases/:id",
  "/api/write/session",
  "/api/write/plan/review",
  "/api/write/plan/apply",
] as const;
/** v0.4 item 96: reads that carry emails and addresses, for Admins and Operators only. */
const PRIVATE_READS = ["/api/activity/sign-ins", "/api/activity/agent-sessions"] as const;
const paths = Object.keys(routes) as (keyof typeof routes)[];
const reads = paths.filter(
  (path) =>
    !(SELF_CHECKED as readonly string[]).includes(path) &&
    !(WRITES as readonly string[]).includes(path) &&
    !(PRIVATE_READS as readonly string[]).includes(path),
);

describe("Console API route policy (W712)", () => {
  it("lists every API route once, each in exactly one access class", () => {
    expect(paths.length).toBe(28);
    expect(paths).toContain("/api/host/update-check");
    expect(reads.length).toBe(
      paths.length - SELF_CHECKED.length - WRITES.length - PRIVATE_READS.length,
    );
    for (const path of [...SELF_CHECKED, ...WRITES, ...PRIVATE_READS]) {
      expect(paths).toContain(path);
    }
  });

  it("refuses every protected route without a session", async () => {
    for (const path of [...reads, ...WRITES]) expect(await call(path)).toBe(401);
  });

  it("lets a Viewer read but not write", async () => {
    for (const path of reads) expect(await call(path, "viewer")).toBe(200);
    for (const path of WRITES) expect(await call(path, "viewer")).toBe(403);
  });

  it("shows the sign-in log to Admins and Operators, never to a Viewer (item 96)", async () => {
    for (const path of PRIVATE_READS) {
      expect(await call(path)).toBe(401);
      expect(await call(path, "viewer")).toBe(403);
      expect(await call(path, "operator")).toBe(200);
      expect(await call(path, "admin")).toBe(200);
    }
  });

  it("lets an Operator and an Admin write", async () => {
    for (const role of ["operator", "admin"] as const) {
      for (const path of WRITES) expect(await call(path, role)).toBe(200);
    }
  });

  it("leaves the account routes and the public status to their own checks", async () => {
    for (const path of SELF_CHECKED) expect(await call(path)).toBe(200);
  });

  it("emits Strict-Transport-Security on API routes when hsts is enabled", async () => {
    const hstsRoutes = consoleApiRoutes(
      {
        auth: sessions(),
        readOnly: stub(),
        write: stub(),
        mail: stub(),
        hostLogs: () => new Response("hostLogs"),
        agentSessions: () => new Response("agentSessions"),
      },
      { production: true, hsts: true },
    );
    const statusRes = await hstsRoutes["/api/accounts/status"](
      new Request("https://console.example.test/api/accounts/status"),
    );
    expect(statusRes.headers.get("strict-transport-security")).toContain("max-age=31536000");
    const obsRes = await hstsRoutes["/api/observation"](
      new Request("https://console.example.test/api/observation", {
        headers: { "x-role": "viewer" },
      }),
    );
    expect(obsRes.headers.get("strict-transport-security")).toContain("max-age=31536000");
  });
});
