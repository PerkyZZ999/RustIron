// W829 (item 99, D-109): agent drafts are shown as the agent's words, with the exact plan.
import { afterEach, describe, expect, it } from "bun:test";
import { cleanup, render, screen } from "@testing-library/react";
import { createMemoryHistory, createRouter, RouterProvider } from "@tanstack/react-router";

import { type AgentDraft, draftView } from "./agent-drafts";
import { routeTree } from "./router";

const realFetch = globalThis.fetch;
afterEach(() => {
  cleanup();
  globalThis.fetch = realFetch;
});

const restart =
  '{"action":"restart","expires_at":2,"host_id":"lab-01","plan_id":"plan_x","site_id":"emdash1","valid_from":1,"verb":"app_lifecycle"}';

function show(path: string) {
  const router = createRouter({
    routeTree,
    history: createMemoryHistory({ initialEntries: [path] }),
  });
  render(<RouterProvider router={router} />);
}

describe("agent drafts", () => {
  it("names the change and its risk from the plan, and calls an unreadable plan High", () => {
    const draft: AgentDraft = {
      draft_id: "d".repeat(64),
      agent_id: "claude-pilot",
      reason: "why",
      stored_at: 1,
      expires_at: 2,
      plan: restart,
    };
    expect(draftView(draft)).toMatchObject({
      label: "Start, stop, or restart an app",
      risk: "medium",
      target: "emdash1",
      planId: "plan_x",
    });
    expect(draftView({ ...draft, plan: "not json" })).toMatchObject({
      risk: "high",
      target: "this server",
    });
  });

  it("lists the sample drafts on Operations and counts them in the answer", async () => {
    show("/operations");
    expect(await screen.findByRole("heading", { name: "Drafts from AI agents" })).toBeTruthy();
    expect(
      screen.getByRole("link", { name: "Start, stop, or restart an app · emdash1" }),
    ).toBeTruthy();
    expect(screen.getByText(/2 drafts from AI agents wait for your signature\./)).toBeTruthy();
  });

  it("shows a draft with the agent's reason, the exact plan, and the way to sign", async () => {
    show("/plans/drafts/df741da9a0d1965a3d8b2c0f3bd50d5b905b1afb0598a1adb44fe32765605863");
    expect(
      await screen.findByRole("heading", { name: "Start, stop, or restart an app: emdash1" }),
    ).toBeTruthy();
    expect(screen.getByText("The agent's reason, not checked by RustIron")).toBeTruthy();
    expect(screen.getByText(/The agent cannot make this change/)).toBeTruthy();
    expect(screen.getByRole("button", { name: /Download plan.json/ })).toBeTruthy();
    expect(screen.getByRole("link", { name: /Submit the signed files/ }).getAttribute("href")).toBe(
      "/plans/submit",
    );
    expect(screen.getAllByText(/rustiron plan grant \.\/plan\.json/).length).toBeGreaterThan(0);
  });

  it("says a missing draft may have expired", async () => {
    show(`/plans/drafts/${"0".repeat(64)}`);
    expect(await screen.findByRole("heading", { name: "Draft not found" })).toBeTruthy();
    expect(screen.getByText(/its plan may have expired/)).toBeTruthy();
  });

  it("reads a server's drafts from the coordinator, read-only", async () => {
    const asked: string[] = [];
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      asked.push(`${init?.method ?? "GET"} ${new URL(url, "http://x").pathname}`);
      if (url.endsWith("/api/backend/status")) {
        return Response.json({
          schema: "rustiron-console-backend/1",
          mode: "read_only",
          d090_hardened: true,
          write_workflows_enabled: false,
          observation_configured: false,
          coordinator_configured: true,
          coordinator_reachable: true,
          doctor: null,
        });
      }
      if (url.endsWith("/api/coordinator/drafts")) {
        return Response.json({
          schema_version: 1,
          request_id: "r",
          status: "ok",
          error: null,
          data: {
            kind: "draft_list",
            value: {
              drafts: [
                {
                  draft_id: "e".repeat(64),
                  agent_id: "agent_live",
                  reason: "Live reason.",
                  stored_at: Math.floor(Date.now() / 1000) - 60,
                  expires_at: Math.floor(Date.now() / 1000) + 600,
                  plan: restart,
                },
              ],
            },
          },
        });
      }
      return Response.json({ error: "DEPENDENCY_UNAVAILABLE" }, { status: 503 });
    }) as unknown as typeof fetch;
    show("/operations");
    expect(await screen.findByText(/agent_live/)).toBeTruthy();
    expect(screen.getByText(/1 draft from an AI agent waits for your signature\./)).toBeTruthy();
    expect(asked.filter((call) => call.includes("/api/coordinator/drafts"))).toEqual([
      "GET /api/coordinator/drafts",
    ]);
  });

  // W1009 (item 180): an older coordinator has no draft inbox (502 INVALID_RESPONSE).
  it("says when the coordinator's drafts could not be read", async () => {
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/api/backend/status")) {
        return Response.json({
          schema: "rustiron-console-backend/1",
          mode: "read_only",
          d090_hardened: true,
          write_workflows_enabled: false,
          observation_configured: false,
          coordinator_configured: true,
          coordinator_reachable: true,
          doctor: null,
        });
      }
      if (url.endsWith("/api/coordinator/drafts")) {
        return Response.json({ error: "INVALID_RESPONSE" }, { status: 502 });
      }
      return Response.json({ error: "DEPENDENCY_UNAVAILABLE" }, { status: 503 });
    }) as unknown as typeof fetch;
    show("/operations");
    expect(
      await screen.findByText("Drafts from AI agents could not be read from the coordinator."),
    ).toBeTruthy();
    cleanup();
    show(`/plans/drafts/${"e".repeat(64)}`);
    expect(
      await screen.findByText("The drafts could not be read from the coordinator."),
    ).toBeTruthy();
    expect(screen.queryByText(/may have expired/)).toBeNull();
  });
});
