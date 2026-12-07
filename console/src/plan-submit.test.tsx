// Item 94 (W825): the guided submit flow says only what the server's replies prove.
import { afterEach, describe, expect, it } from "bun:test";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { createMemoryHistory, createRouter, RouterProvider } from "@tanstack/react-router";

import { describeVerb } from "./plan-verbs";
import { refusalOf, resultOf, resultWording, retryKeys, slotForName } from "./plan-submit";
import { routeTree } from "./router";
import type { PlanReviewSummary } from "./write-backend";

const realFetch = globalThis.fetch;
afterEach(() => {
  cleanup();
  globalThis.fetch = realFetch;
});

const GRANT_SHA = "ab12".repeat(16);
const summary: PlanReviewSummary = {
  schema: "rustiron-console-plan-review/1",
  verb: "backup_capture",
  plan_id: "plan_w825",
  host_id: "lab-01",
  host_epoch: "epoch_1",
  site_ids: ["blog.lab.test"],
  issuer: "lab_agent",
  risk_class: "lab_only",
  plan_bytes: 100,
  plan_digest: "sha256:aa",
  grant_bytes: 80,
  grant_sha256: GRANT_SHA,
  grant_plan_digest: "sha256:aa",
  digest_matches: true,
  valid_from: 1,
  expires_at: 2,
  stale: false,
  global_ols_impact: false,
  offline_sign_command: "",
};
const reply = (r: object) => ({
  ok: true as const,
  data: {
    schema: "rustiron-console-apply/1" as const,
    operation_id: "op_x",
    outcome: { kind: "executor_reply", reply: { operation_id: "op_x", ...r } },
  },
});

describe("submit flow helpers", () => {
  it("sorts dropped files into their slots", () => {
    expect(slotForName("grant.json.sig")).toBe("signature");
    expect(slotForName("grant.json")).toBe("grant");
    expect(slotForName("plan-2.json")).toBe("plan");
  });

  it("names known plan types and calls an unknown one High risk", () => {
    expect(describeVerb("backup_capture").risk).toBe("low");
    expect(describeVerb("config_activate").risk).toBe("high");
    expect(describeVerb("something_new")).toMatchObject({ label: "something_new", risk: "high" });
  });

  it("refuses a grant for another plan or outside its window", () => {
    expect(refusalOf(summary)).toBeNull();
    expect(refusalOf({ ...summary, digest_matches: false })?.code).toBe("DIGEST_MISMATCH");
    expect(refusalOf({ ...summary, stale: true })?.code).toBe("GRANT_STALE");
  });

  it("makes the same valid retry keys from the same approval", () => {
    const keys = retryKeys(GRANT_SHA);
    expect(keys).toEqual(retryKeys(GRANT_SHA));
    expect(retryKeys(`sha256:${GRANT_SHA}`)).toEqual(keys);
    expect(keys.operationId).toMatch(/^op_g[a-f0-9]{24}$/);
    expect(keys.idempotencyKey).toMatch(/^idem_g[a-f0-9]{24}$/);
  });

  it("claims a start only from a correlated executor reply", () => {
    expect(resultOf(reply({ state: "running", replay: false }), "op_x")).toEqual({
      kind: "started",
      operationId: "op_x",
      state: "running",
      replay: false,
    });
    expect(resultOf(reply({ error: "SIGNATURE_INVALID" }), "op_x")).toEqual({
      kind: "refused",
      operationId: "op_x",
      code: "SIGNATURE_INVALID",
    });
    const notSent = {
      ok: true as const,
      data: {
        schema: "rustiron-console-apply/1" as const,
        operation_id: "op_x",
        outcome: { kind: "not_sent", reason: "busy" },
      },
    };
    expect(resultOf(notSent, "op_x")).toEqual({ kind: "not_sent", reason: "busy" });
    expect(resultOf({ ...notSent, data: { ...notSent.data, outcome: null } }, "op_x").kind).toBe(
      "unknown",
    );
    expect(
      resultOf({ ok: false, code: "CONSOLE_UNREACHABLE", outcomeUnknown: true }, "op_x"),
    ).toEqual({ kind: "unknown", operationId: "op_x", code: "CONSOLE_UNREACHABLE" });
    expect(resultOf({ ok: false, code: "GRANT_STALE", outcomeUnknown: false }, "op_x")).toEqual({
      kind: "refused",
      operationId: null,
      code: "GRANT_STALE",
    });
  });

  it("offers a retry only when nothing is known or nothing was sent", () => {
    const label = "Back up · blog.lab.test";
    expect(resultWording({ kind: "unknown", operationId: "op_x", code: "X" }, label).retry).toBe(
      true,
    );
    expect(resultWording({ kind: "not_sent", reason: "busy" }, label).retry).toBe(true);
    const refused = resultWording({ kind: "refused", operationId: null, code: "X" }, label);
    expect([refused.retry, refused.follow]).toEqual([false, null]);
    const replay = resultWording(
      { kind: "started", operationId: "op_x", state: null, replay: true },
      label,
    );
    expect(replay.title).toBe("Already submitted");
  });
});

function serve(apply: object, operation?: (url: string) => Response) {
  const sent: Record<string, unknown>[] = [];
  const answer = fakeServer(apply, sent);
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    if (operation && url.includes("/api/coordinator/operations/")) return operation(url);
    return answer(url, init);
  }) as unknown as typeof fetch;
  return sent;
}

function fakeServer(apply: object, sent: Record<string, unknown>[]) {
  return (url: string, init?: RequestInit) => {
    if (url.endsWith("/api/backend/status")) {
      return Response.json({
        schema: "rustiron-console-backend/1",
        mode: "write_opt_in",
        d090_hardened: true,
        write_workflows_enabled: true,
        observation_configured: false,
        coordinator_configured: false,
        coordinator_reachable: false,
        doctor: null,
      });
    }
    if (url.endsWith("/api/observation")) return Response.json({ source: "fixture" });
    if (url.endsWith("/api/write/session")) {
      return Response.json({ write_workflows_enabled: true, csrf_token: "t" });
    }
    if (init?.body) sent.push(JSON.parse(String(init.body)) as Record<string, unknown>);
    if (url.endsWith("/api/write/plan/review")) return Response.json(summary);
    if (url.endsWith("/api/write/plan/apply")) return Response.json(apply);
    return Response.json({}, { status: 404 });
  };
}

async function addFiles() {
  const files: [string, string][] = [
    ["plan.json", '{"verb":"backup_capture"}'],
    ["grant.json", '{"plan_digest":"sha256:aa"}'],
    ["grant.json.sig", "-----BEGIN SSH SIGNATURE-----\nx\n-----END SSH SIGNATURE-----"],
  ];
  for (const [name, text] of files) {
    const input = (await screen.findByLabelText(
      new RegExp(`Choose file ${name.replace(/\./g, "\\.")}$`),
    )) as HTMLInputElement;
    fireEvent.change(input, { target: { files: [new File([text], name)] } });
    await screen.findByText(new RegExp(`Added: ${name.replace(/\./g, "\\.")} `));
  }
}

it("walks add, check, and submit, and sends the exact files with the approval's keys", async () => {
  const sent = serve({
    schema: "rustiron-console-apply/1",
    operation_id: retryKeys(GRANT_SHA).operationId,
    outcome: {
      kind: "executor_reply",
      reply: { operation_id: retryKeys(GRANT_SHA).operationId, state: "running", replay: false },
    },
  });
  const router = createRouter({
    routeTree,
    history: createMemoryHistory({ initialEntries: ["/plans/submit"] }),
  });
  render(<RouterProvider router={router} />);
  await addFiles();
  fireEvent.click(screen.getByRole("button", { name: "Check the files" }));
  expect(await screen.findByText("The approval matches this plan.")).toBeTruthy();
  expect(screen.getByRole("heading", { name: "Back up: blog.lab.test" })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
  fireEvent.click(await screen.findByRole("button", { name: "Submit and start" }));
  expect(await screen.findByRole("heading", { name: "Change started" })).toBeTruthy();
  expect(screen.getByRole("link", { name: /Follow the change/ })).toBeTruthy();
  const apply = sent.find((body) => "signature_text" in body);
  expect(apply).toMatchObject({
    operation_id: retryKeys(GRANT_SHA).operationId,
    idempotency_key: retryKeys(GRANT_SHA).idempotencyKey,
    plan_json: '{"verb":"backup_capture"}',
    grant_json: '{"plan_digest":"sha256:aa"}',
  });
});

it("empties a slot when its replacement file cannot be read", async () => {
  serve({});
  const router = createRouter({
    routeTree,
    history: createMemoryHistory({ initialEntries: ["/plans/submit"] }),
  });
  render(<RouterProvider router={router} />);
  await addFiles();
  const input = (await screen.findByLabelText(/Replace plan\.json$/)) as HTMLInputElement;
  const read = File.prototype.text;
  File.prototype.text = () => Promise.reject(new Error("NotReadableError"));
  try {
    await act(async () => {
      fireEvent.change(input, { target: { files: [new File(["x"], "plan.json")] } });
    });
  } finally {
    File.prototype.text = read;
  }
  expect(screen.queryByText(/Added: plan\.json /)).toBeNull();
  expect(screen.getByText(/Added: grant\.json /)).toBeTruthy();
});

async function submitToResult() {
  const router = createRouter({
    routeTree,
    history: createMemoryHistory({ initialEntries: ["/plans/submit"] }),
  });
  render(<RouterProvider router={router} />);
  await addFiles();
  fireEvent.click(screen.getByRole("button", { name: "Check the files" }));
  fireEvent.click(await screen.findByRole("button", { name: "Continue" }));
  fireEvent.click(await screen.findByRole("button", { name: "Submit and start" }));
}

it("reads the recorded state when the reply took too long (item 181)", async () => {
  const operationId = retryKeys(GRANT_SHA).operationId;
  const asked: string[] = [];
  serve(
    {
      schema: "rustiron-console-apply/1",
      operation_id: operationId,
      outcome: { kind: "outcome_unknown" },
    },
    (url) => {
      asked.push(url);
      return Response.json({
        status: "ok",
        data: { value: { operation_id: operationId, state: "succeeded" } },
      });
    },
  );
  await submitToResult();
  expect(await screen.findByRole("heading", { name: "Recorded: succeeded" })).toBeTruthy();
  expect(screen.getByRole("link", { name: /Follow the change/ })).toBeTruthy();
  expect(screen.queryByRole("button", { name: /Ask the server again/ })).toBeNull();
  expect(asked[0]).toEndWith(`/api/coordinator/operations/${operationId}`);
});

it("says nothing was recorded when the server refused an unknown operation (item 181)", async () => {
  const operationId = retryKeys(GRANT_SHA).operationId;
  serve(
    {
      schema: "rustiron-console-apply/1",
      operation_id: operationId,
      outcome: {
        kind: "executor_reply",
        reply: { operation_id: operationId, error: "INVALID_SIGNATURE" },
      },
    },
    () => Response.json({ error: "NOT_FOUND" }, { status: 404 }),
  );
  await submitToResult();
  expect(
    await screen.findByText("The server has no record of this operation, so nothing changed."),
  ).toBeTruthy();
  expect(screen.queryByRole("link", { name: /Follow the change/ })).toBeNull();
});
