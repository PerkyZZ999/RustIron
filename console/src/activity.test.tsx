// v0.4 item 96 (W834): the Activity page shows only what each record holds.
import { afterEach, describe, expect, it } from "bun:test";
import { cleanup, render, screen } from "@testing-library/react";
import { createMemoryHistory, createRouter, RouterProvider } from "@tanstack/react-router";

import { agentActivity, byDay, changeEvents, csvRows, signInActivity } from "./activity-data";
import type { OperationRow } from "./fixture";
import { routeTree } from "./router";

const realFetch = globalThis.fetch;
afterEach(() => {
  cleanup();
  globalThis.fetch = realFetch;
});

const row = (id: string): OperationRow =>
  ({
    id,
    action: "Backup capture",
    outcome: "Succeeded",
    kind: "ok",
    icon: () => null,
    resources: "cp02",
    requester: "rustiron_coordinator (signed plan)",
    started: "—",
    duration: "—",
    linked: true,
  }) as unknown as OperationRow;

describe("activity data", () => {
  it("never invents a signer or a time for a change", () => {
    const [event] = changeEvents([row("op_1")], null);
    expect(event).toMatchObject({
      at: null,
      detail: "signer not in this record",
      link: { operationId: "op_1" },
      result: { word: "Succeeded", tone: "ok" },
    });
    expect(changeEvents([row("op_1")], null, () => 1_700_000_000)[0]?.at).toBe(1_700_000_000);
  });

  it("prefers the time the executor admitted a change (journal v46)", () => {
    const observation = {
      admissions: [
        {
          operation_id: "op_1",
          plan_digest: "a".repeat(64),
          grant_digest: "b".repeat(64),
          signed: null,
          admitted_at: 1_800_000_000,
        },
        {
          operation_id: "op_2",
          plan_digest: "a".repeat(64),
          grant_digest: "b".repeat(64),
          signed: null,
          admitted_at: "soon",
        },
      ],
    } as unknown as Parameters<typeof changeEvents>[1];
    const [first, second] = changeEvents(
      [row("op_1"), row("op_2")],
      observation,
      () => 1_700_000_000,
    );
    expect(first?.at).toBe(1_800_000_000);
    // A value that is not a whole time falls back to the next record.
    expect(second?.at).toBe(1_700_000_000);
  });

  it("words sign-in steps and user changes, and marks failures", () => {
    const events = signInActivity([
      {
        at: 10,
        kind: "password",
        ok: false,
        account: "a@x.test",
        address: "1.2.3.4",
        by: "",
        detail: "",
      },
      {
        at: 20,
        kind: "code",
        ok: true,
        account: "a@x.test",
        address: "1.2.3.4",
        by: "",
        detail: "",
      },
      {
        at: 30,
        kind: "role_changed",
        ok: true,
        account: "b@x.test",
        address: "",
        by: "a@x.test",
        detail: "viewer to operator",
      },
    ]);
    expect(events.map((e) => [e.what, e.who, e.result?.word ?? ""])).toEqual([
      ["Wrong password", "a@x.test", "Failed"],
      ["Signed in with a code", "a@x.test", ""],
      ["Role changed: b@x.test (viewer to operator)", "a@x.test", ""],
    ]);
    expect(events[0]?.detail).toBe("from 1.2.3.4");
  });

  it("shows agent session starts, refusals, and drafts with a link", () => {
    const events = agentActivity(
      [
        { at: 5, account: "agentops", tier: "read", agentId: "", allowed: true },
        { at: 6, account: "mallory", tier: "read", agentId: "", allowed: false },
      ],
      [
        {
          draft_id: "d".repeat(64),
          agent_id: "claude_lab",
          reason: "r",
          stored_at: 7,
          expires_at: 9,
          plan: '{"verb":"site_quota","site_id":"cp02"}',
        },
      ],
    );
    expect(events.map((e) => e.what)).toEqual([
      "Agent session started (read-only tools)",
      "Agent session refused by the server",
      "Proposed a draft: Change storage limits · cp02",
    ]);
    expect(events[2]?.link).toEqual({ draftId: "d".repeat(64) });
  });

  it("groups by day, newest first, with untimed changes last, and exports CSV", () => {
    const now = Date.UTC(2026, 10, 29, 12) / 1000;
    const groups = byDay(
      [
        ...changeEvents([row("op_old")], null),
        ...signInActivity([
          {
            at: now - 60,
            kind: "code",
            ok: true,
            account: "a@x.test",
            address: "",
            by: "",
            detail: "",
          },
          {
            at: now - 86_400,
            kind: "code",
            ok: true,
            account: "a@x.test",
            address: "",
            by: "",
            detail: "",
          },
        ]),
      ],
      now,
    );
    expect(groups.map((g) => g.label)).toEqual(["Today", "Yesterday", "Time not recorded"]);
    const csv = csvRows(groups.flatMap((g) => g.events));
    expect(csv[0]).toEqual(["time_utc", "kind", "what", "who", "detail", "result"]);
    expect(csv[1]?.[0]).toBe("2026-11-29T11:59:00.000Z");
  });
});

function show(path: string) {
  const router = createRouter({
    routeTree,
    history: createMemoryHistory({ initialEntries: [path] }),
  });
  render(<RouterProvider router={router} />);
}

function serve(role: "admin" | "viewer", signIns = 1) {
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.endsWith("/api/backend/status")) {
      return Response.json({
        schema: "rustiron-console-backend/1",
        mode: "read_only",
        d090_hardened: true,
        write_workflows_enabled: false,
        observation_configured: false,
        coordinator_configured: false,
        coordinator_reachable: false,
        doctor: null,
      });
    }
    if (url.includes("/api/activity/")) {
      if (role === "viewer") return Response.json({ error: "INSUFFICIENT_ROLE" }, { status: 403 });
      return url.endsWith("sign-ins")
        ? Response.json({
            keep_days: 90,
            events: Array.from({ length: signIns }, (_, i) => ({
              at: Math.floor(Date.now() / 1000) - 60 - i,
              kind: "password",
              ok: false,
              account: "owner@x.test",
              address: "100.64.0.9",
              by: "",
              detail: "",
            })),
          })
        : Response.json({
            available: true,
            sessions: [
              {
                at: Math.floor(Date.now() / 1000) - 120,
                account: "agentops",
                tier: "read",
                agentId: "",
                allowed: true,
              },
            ],
          });
    }
    return Response.json({ error: "DEPENDENCY_UNAVAILABLE" }, { status: 503 });
  }) as unknown as typeof fetch;
}

describe("the Activity page", () => {
  it("shows the sample activity with its filters and sources", async () => {
    show("/activity");
    expect(await screen.findByRole("heading", { level: 1, name: "Activity" })).toBeTruthy();
    expect(screen.getByRole("button", { name: /AI agents/ })).toBeTruthy();
    expect(screen.getByText("Where this comes from")).toBeTruthy();
    expect(screen.getByRole("link", { name: /Config activation · shop.lab.test/ })).toBeTruthy();
  });

  it("shows a server's sign-ins and agent sessions to an Admin, and warns about failures", async () => {
    serve("admin");
    show("/activity");
    expect(await screen.findByText(/owner@x.test · from 100.64.0.9/)).toBeTruthy();
    expect(screen.getByText("Agent session started (read-only tools)")).toBeTruthy();
    expect(screen.getByText(/Failed sign-ins in the last day/)).toBeTruthy();
  });

  it("shows a long history in pages, like the other lists (item 181)", async () => {
    serve("admin", 120);
    show("/activity");
    expect(await screen.findByText("Showing 1–50 of 121 events")).toBeTruthy();
    expect(screen.getAllByText(/owner@x.test · from 100.64.0.9/)).toHaveLength(50);
    expect(screen.getByRole("navigation", { name: "events pages" })).toBeTruthy();
  });

  it("shows a Viewer the changes only, with a note", async () => {
    serve("viewer");
    show("/activity");
    expect(await screen.findByText(/shown to Admins and Operators/)).toBeTruthy();
    expect(screen.queryByText(/owner@x.test/)).toBeNull();
    expect(screen.queryByRole("button", { name: /Sign-ins & users/ })).toBeNull();
  });
});
