// Item 169: the signed release check on the Updates page.
import { afterEach, expect, test } from "bun:test";
import { mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { cleanup, render, screen } from "@testing-library/react";
import { createMemoryHistory, createRouter, RouterProvider } from "@tanstack/react-router";
import { updateCheckResponse } from "./observation-route";
import { routeTree } from "./router";
import { parseUpdateCheck, releaseSummary } from "./update-check";

afterEach(cleanup);

const CHECK = {
  schema: "rustiron-update-check/1",
  channel: "stable",
  current_version: "0.5.0",
  latest_version: "0.6.0",
  update_available: true,
  journal_migration_required: false,
  release: { version: "0.6.0" },
};

test("the parser accepts a signed check and a recorded failure", () => {
  expect(parseUpdateCheck(200, { checked_at: 5, check: CHECK })).toEqual({
    kind: "checked",
    installed: "0.5.0",
    latest: "0.6.0",
    channel: "stable",
    updateAvailable: true,
    migrationRequired: false,
    checkedAt: 5,
  });
  expect(
    parseUpdateCheck(200, {
      checked_at: 5,
      check: { schema: "rustiron-update-check-failure/1", reason: "check_refused" },
    }),
  ).toEqual({
    kind: "failed",
    reason: "The updater refused the release index or could not fetch it.",
    checkedAt: 5,
  });
  expect(parseUpdateCheck(200, { source: "fixture" })).toMatchObject({
    kind: "checked",
    installed: "0.6.0",
    updateAvailable: false,
  });
  expect(parseUpdateCheck(200, { checked_at: null, check: null })).toEqual({ kind: "not_run" });
  expect(parseUpdateCheck(404, null)).toEqual({ kind: "unavailable" });
});

test("the summary names the release state in one line", () => {
  const checked = parseUpdateCheck(200, { checked_at: 5, check: CHECK });
  expect(releaseSummary(checked)).toEqual({
    tone: "warn",
    text: "RustIron 0.6.0 is available; this server runs 0.5.0.",
  });
  const current = parseUpdateCheck(200, {
    checked_at: 5,
    check: { ...CHECK, latest_version: "0.5.0", update_available: false },
  });
  expect(releaseSummary(current)).toEqual({
    tone: "ok",
    text: "RustIron 0.5.0 is the latest signed release.",
  });
  const empty = parseUpdateCheck(200, {
    checked_at: 5,
    check: { ...CHECK, latest_version: null, update_available: false },
  });
  expect(releaseSummary(empty).text).toBe("The stable channel names no release.");
  expect(releaseSummary({ kind: "loading" }).tone).toBe("unknown");
});

test("the parser refuses checks it does not recognise", () => {
  for (const check of [
    { ...CHECK, schema: "rustiron-update-check/2" },
    { ...CHECK, latest_version: "<b>9</b>" },
    { ...CHECK, update_available: "yes" },
    { ...CHECK, channel: 7 },
  ]) {
    expect(parseUpdateCheck(200, { checked_at: 5, check })).toEqual({ kind: "unavailable" });
  }
  expect(parseUpdateCheck(200, { check: CHECK })).toEqual({ kind: "unavailable" });
  expect(parseUpdateCheck(503, { error: "UPDATE_CHECK_UNAVAILABLE" })).toEqual({
    kind: "unavailable",
  });
  expect(parseUpdateCheck(null, null)).toEqual({ kind: "unavailable" });
});

test("the route reads the check beside the observation and never follows a link", async () => {
  const dir = await mkdtemp(join(tmpdir(), "rustiron-update-check-"));
  try {
    const observation = join(dir, "observation.json");
    expect((await updateCheckResponse(undefined)).status).toBe(200);
    expect((await updateCheckResponse(undefined, { allowFixture: false })).status).toBe(503);
    const missing = await updateCheckResponse(observation);
    // Not an error: a browser logs every 4xx as a console error (W999 browser gate).
    expect(missing.status).toBe(200);
    expect(await missing.json()).toEqual({ checked_at: null, check: null });

    await writeFile(join(dir, "real.json"), JSON.stringify(CHECK));
    await symlink(join(dir, "real.json"), join(dir, "update-check.json"));
    expect((await updateCheckResponse(observation)).status).toBe(503);
    await rm(join(dir, "update-check.json"));

    await writeFile(join(dir, "update-check.json"), JSON.stringify(CHECK));
    const reply = await updateCheckResponse(observation);
    expect(reply.status).toBe(200);
    expect(reply.headers.get("cache-control")).toBe("no-store");
    const body = (await reply.json()) as { checked_at: number; check: unknown };
    expect(body.check).toEqual(CHECK);
    expect(typeof body.checked_at).toBe("number");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

async function updatesPage(reply: (url: string) => Response) {
  const original = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request) =>
    reply(String(input instanceof Request ? input.url : input))) as typeof fetch;
  const router = createRouter({
    routeTree,
    history: createMemoryHistory({ initialEntries: ["/host/updates"] }),
  });
  render(<RouterProvider router={router} />);
  return () => {
    globalThis.fetch = original;
  };
}

test("the Updates page shows an available signed release", async () => {
  const restore = await updatesPage((url) =>
    url.endsWith("/api/host/update-check")
      ? Response.json({ checked_at: Date.now() - 3_600_000, check: CHECK })
      : Response.json({ source: "fixture" }),
  );
  try {
    expect(
      await screen.findByText("RustIron 0.6.0 is available; this server runs 0.5.0."),
    ).toBeTruthy();
    expect(screen.getByText("0.6.0 (stable)")).toBeTruthy();
    expect(screen.getByText(/1 h ago, every 6 h/)).toBeTruthy();
    expect(screen.getByText("rustiron-host updater plan")).toBeTruthy();
  } finally {
    restore();
  }
});

test("the Updates page explains a check that has not run or failed", async () => {
  let restore = await updatesPage((url) =>
    url.endsWith("/api/host/update-check")
      ? Response.json({ checked_at: null, check: null })
      : Response.json({ source: "fixture" }),
  );
  try {
    expect(await screen.findByText("The signed release check has not run yet.")).toBeTruthy();
  } finally {
    restore();
    cleanup();
  }
  restore = await updatesPage((url) =>
    url.endsWith("/api/host/update-check")
      ? Response.json({
          checked_at: Date.now(),
          check: { schema: "rustiron-update-check-failure/1", reason: "no_release_signers" },
        })
      : Response.json({ source: "fixture" }),
  );
  try {
    expect(
      await screen.findByText(/The last signed release check failed\. No release signers/),
    ).toBeTruthy();
    expect(screen.getByText(/it retries hourly/)).toBeTruthy();
  } finally {
    restore();
  }
});
