// W893 (item 132): split from live.test.tsx. Live sites, operations, recovery, and the observation route.
import { afterEach, expect, test } from "bun:test";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { createMemoryHistory, createRouter, RouterProvider } from "@tanstack/react-router";
import {
  liveCaptureExposure,
  liveHostHistory,
  liveOperation,
  liveOperations,
  liveReceipt,
  liveRecovery,
  liveSiteSnapshots,
  liveSnapshot,
  liveSites,
  type Observation,
  packagePins,
} from "./live";
import { packageRows } from "./settings-pages";
import { observationResponse, observationRoute } from "./observation-route";
import { routeTree } from "./router";
import { observation, only } from "./live-test-fixture";

afterEach(cleanup);

test("host history needs two timed samples and keeps them in order", () => {
  const machine = observation.machine;
  if (!machine) throw new Error("test observation must include host status");
  expect(liveHostHistory({ ...machine, samples: [{ t: 10, cpu: 1, mem: 1, disk: 1 }] })).toBeNull();
  const history = liveHostHistory(machine);
  expect(history?.samples).toHaveLength(4);
  expect(history?.from).toBe(1793046325);
  expect(history?.to).toBe(1793046400);
});

test("live sites show only what the journal records", () => {
  const sites = liveSites(observation);
  const blog13 = only(sites, 0);
  expect([blog13.serving, blog13.http, blog13.operation]).toEqual([
    "Not observed",
    "200",
    "Backup capture",
  ]);
  // A later failed probe without fields does not erase the last recorded evidence.
  expect(blog13.marks).toEqual(["pass", "pass", "pass", "pass", "pass", "pass", "fail"]);
  const blog7 = only(sites, 1);
  expect(blog7.serving).toBe("Quarantined");
  expect(blog7.ownership).toBe("No account or directory");
  expect(blog7.runtime).toBe("Not observed");
  expect(blog13.http).toBe("200");
  expect(blog7.http).toBe("Not observed");
  expect(new Set(blog7.marks)).toEqual(new Set(["not_run"]));
  expect(blog13.operationHref).toBe("/operations/op_cap2");
});

test("live operations keep running, failed and compensated outcomes distinct", () => {
  const rows = liveOperations(observation);
  const outcome = (id: string) => rows.find((row) => row.id === id)?.outcome;
  expect([only(rows, 0).id, only(rows, 0).outcome, only(rows, 0).duration]).toEqual([
    "op_cap2",
    "Running",
    "—",
  ]);
  expect(outcome("op_pr2")).toBe("Failed · probe did not pass");
  expect(outcome("op_ej1")).toBe("Failed, compensated");
  expect(outcome("prov_blog7")).toBe("Failed · partial effects");
  expect(rows.every((row) => row.linked)).toBe(true);
});

test("a finished capture shows its seven derived evidence marks", () => {
  const finished = liveOperation(observation, "op_cap1");
  expect(finished?.marks).toEqual([
    "unknown",
    "pass",
    "not_run",
    "unknown",
    "not_run",
    "not_run",
    "unknown",
  ]);
  expect(finished?.observed).toContain("Seven-field capture evidence is recorded");
  expect(finished?.facts).toContainEqual({
    label: "Evidence recorded",
    value: "26 Oct, 20:25 UTC",
  });
  expect(finished?.unknown).toContain("No evidence refs are recorded for these fields");
  const running = liveOperation(observation, "op_cap2");
  expect(running?.unknown).toContain("Seven-field capture evidence is not in this observation");
});

test("live operation detail records journal facts and omits plans", () => {
  expect(liveOperation(observation, "missing")).toBeNull();
  const capture = liveOperation(observation, "op_cap2");
  expect(capture?.title).toBe("Backup capture · blog13.example.test");
  expect(capture?.observed).toContain("Backup capture running");
  expect(capture?.unknown).toContain("No snapshot id is recorded yet");
  expect(capture?.unknown).toContain(
    "The detached signature and any approval review are not in this observation",
  );
  const probe = liveOperation(observation, "op_pr1");
  expect(probe?.marks).toEqual(["pass", "pass", "pass", "pass", "pass", "pass", "fail"]);
  expect(probe?.observed).toContain("Seven-field restore evidence is recorded");
  const eject = liveOperation(observation, "op_ej1");
  expect(eject?.title).toBe("Site eject · blog9");
  expect(eject?.hostname).toBeNull();
});

test("live recovery never counts the lab store as an independent copy", () => {
  const recovery = liveRecovery(observation);
  const recovery13 = only(recovery, 0);
  const recovery7 = only(recovery, 1);
  expect(recovery13.snapshot).toStartWith("05810d14 ·");
  expect(recovery13.exposure).toContain("within the 24 h D-010 target");
  expect(recovery13.exposure).toContain("not an independent-copy RPO");
  expect(liveCaptureExposure(observation, "blog13").seconds).toBe(0);
  expect(liveCaptureExposure(observation, "blog7").withinTarget).toBeNull();
  expect(recovery7.exposure).toContain("unmeasured");
  expect(recovery13.copy).toEqual({ label: "Not independent (lab store)", kind: "err" });
  expect(recovery13.receipt).toBe("op_pr1");
  expect(recovery7.receipt).toBeNull();
  expect(liveReceipt(observation, "op_pr2")).toBeNull();
  expect(liveReceipt(observation, "op_pr1")?.fields.at(-1)).toEqual({
    name: "Independent copy confirmed",
    mark: "fail",
    scope: "local-PC lab destination, not an independent off-host copy",
  });
  expect(recovery7.snapshot).toBeNull();

  const snapshots = liveSiteSnapshots(observation);
  const snap13 = only(snapshots.blog13 ?? [], 0);
  expect(snap13.id).toBe("05810d14");
  expect(snap13.artifactId).toStartWith("05810d14");
  const snapshot = liveSnapshot(observation, "05810d14");
  expect(snapshot?.hostname).toBe("blog13.example.test");
  expect(snapshot?.receiptId).toBe("op_pr1");
  expect(snapshot?.repository).toBe("lab_pc_store · not independent");
  expect(liveSnapshot(observation, "missing")).toBeNull();
  expect(snap13.repository).toBe("lab_pc_store · not independent");
  expect(snap13.marks).toEqual(["pass", "pass", "pass", "pass", "pass", "pass", "fail"]);
  expect(snap13.restore.kind).toBe("err");
  expect(snapshots.blog7).toEqual([]);
});

test("the observation route serves the file read-only and says when there is none", async () => {
  const none = await observationResponse(undefined);
  expect(await none.json()).toEqual({ source: "fixture" });
  const directory = await mkdtemp(join(tmpdir(), "ri-observation-"));
  try {
    const path = join(directory, "observation.json");
    expect((await observationResponse(path)).status).toBe(503);
    await writeFile(path, "{not json");
    expect((await observationResponse(path)).status).toBe(503);
    await writeFile(path, JSON.stringify(observation));
    const response = await observationResponse(path);
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    const etag = response.headers.get("etag") ?? "";
    expect(etag.length).toBeGreaterThan(2);
    const cached = await observationResponse(
      path,
      undefined,
      new Request("http://127.0.0.1/api/observation", { headers: { "if-none-match": etag } }),
    );
    expect(cached.status).toBe(304);
    expect(cached.headers.get("cache-control")).toBe("no-store");
    const body = (await response.json()) as { observed_at: number; observation: Observation };
    expect(body.observation.sites).toHaveLength(2);
    expect(body.observed_at).toBeGreaterThan(0);
  } finally {
    await rm(directory, { recursive: true });
  }
});

test("package pins are shown only when every observed pin is well formed", () => {
  const pins = [
    { name: "openlitespeed", version: "0:1.9.3-1.el10.x86_64", signing_key: null },
    {
      name: "mariadb-server",
      version: "3:10.11.18-1.el10_2.alma.2.x86_64",
      signing_key: "dee5c11cc2a1e572",
    },
    { name: "restic", version: null, signing_key: null },
  ];
  const host = { ...observation.host, packages: pins };
  expect(packagePins(host)).toEqual(pins);
  expect(packagePins(observation.host)).toBeNull();
  expect(packagePins({ ...host, packages: null })).toBeNull();
  expect(packagePins({ ...host, packages: [] })).toBeNull();
  expect(packagePins({ ...host, packages: [{ ...pins[0], version: "1.9 3;rm" }] })).toBeNull();
  expect(packagePins({ ...host, packages: [{ ...pins[1], signing_key: "zz" }] })).toBeNull();
  expect(
    packagePins({ ...host, packages: [{ name: "<b>", version: null, signing_key: null }] }),
  ).toBeNull();
  expect(packageRows(packagePins(host))).toEqual([
    ["openlitespeed", "0:1.9.3-1.el10.x86_64 · unsigned", "Observed"],
    [
      "mariadb-server",
      "3:10.11.18-1.el10_2.alma.2.x86_64 · signed, key dee5c11cc2a1e572",
      "Observed",
    ],
    ["restic", "Not installed", "Not checked"],
  ]);
  expect(packageRows(null)).toEqual([["Package pins", "Not in this observation", "Not checked"]]);
});

test("the observation route refuses every method that is not a read", async () => {
  const route = observationRoute(undefined);
  for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
    const response = await route(new Request("http://127.0.0.1/api/observation", { method }));
    expect(response.status).toBe(405);
    expect(response.headers.get("allow")).toBe("GET, HEAD");
  }
  expect((await route(new Request("http://127.0.0.1/api/observation"))).status).toBe(200);
});

test("with a live source the sites screen shows the host and labels sample screens", async () => {
  const original = globalThis.fetch;
  globalThis.fetch = (async () =>
    Response.json({ observed_at: Date.now(), observation })) as unknown as typeof fetch;
  try {
    const router = createRouter({
      routeTree,
      history: createMemoryHistory({ initialEntries: ["/sites"] }),
    });
    render(<RouterProvider router={router} />);
    expect(await screen.findByRole("link", { name: "blog13.example.test" })).toBeTruthy();
    expect(screen.queryByRole("link", { name: "shop.lab.test" })).toBeNull();
    expect(screen.getByRole("status").textContent).toContain("Live · rustiron_alma10_lab");
    expect(screen.queryByText(/Sample screen/)).toBeNull();
    await act(() => router.navigate({ to: "/" }));
    expect(await screen.findByRole("heading", { level: 1, name: "Host overview" })).toBeTruthy();
    expect(screen.queryByText(/Sample screen/)).toBeNull();
    expect(screen.queryByText(/Operation needs attention/)).toBeNull();
    expect(screen.getAllByRole("link", { name: /Normal\s*25%/ })).toHaveLength(3);
    expect(screen.getByText(/5-min load 1\.00 · 4 vCPU/)).toBeTruthy();
    expect(screen.getByText(/2\.0 GiB of 8\.0 GiB in use/)).toBeTruthy();
    expect(screen.getByText(/10\.0 GiB of 40\.0 GiB in use/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Server details/ }));
    expect(await screen.findByText(/OpenLiteSpeed web server/)).toBeTruthy();
    expect(screen.getAllByRole("link", { name: "Backup capture" }).length).toBeGreaterThan(0);

    await act(() =>
      router.navigate({ to: "/sites/$siteId/recovery", params: { siteId: "blog13" } }),
    );
    expect(await screen.findByRole("heading", { level: 2, name: "Snapshots" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "05810d14" })).toBeTruthy();
    expect(screen.getByText("lab_pc_store · not independent")).toBeTruthy();
    await act(() =>
      router.navigate({
        to: "/recovery/artifacts/$artifactId",
        params: { artifactId: "05810d14" },
      }),
    );
    expect(
      await screen.findByRole("heading", { level: 1, name: "Snapshot 05810d14" }),
    ).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "Snapshot snap_P8Q1" })).toBeNull();
    expect(screen.queryByText(/1\.9 GiB/)).toBeNull();
    expect(screen.getByText("Artifact manifest is not in this observation")).toBeTruthy();
    expect(screen.getByRole("link", { name: "op_pr1" })).toBeTruthy();

    await act(() => router.navigate({ to: "/host/metrics" }));
    expect(screen.queryByText(/Sample screen/)).toBeNull();
    expect(await screen.findByText(/4 samples/)).toBeTruthy();
    expect(screen.getByRole("img", { name: "Live CPU samples from the host" })).toBeTruthy();
    expect(screen.getByRole("heading", { level: 2, name: "Disk /" })).toBeTruthy();
    // W1010 (item 180): "Sample data" read as the Console's sample (fixture) data.
    expect(screen.getByText("Collected samples (4 observations)")).toBeTruthy();
    expect(screen.queryByText(/Sample data/)).toBeNull();

    await act(() => router.navigate({ to: "/operations" }));
    expect(screen.queryByText(/Sample screen/)).toBeNull();
    expect(screen.getAllByRole("link", { name: "Backup capture" }).length).toBeGreaterThan(0);

    await act(() =>
      router.navigate({ to: "/operations/$operationId", params: { operationId: "op_pr1" } }),
    );
    expect(
      await screen.findByRole("heading", { level: 1, name: "Restore probe · blog13.example.test" }),
    ).toBeTruthy();
    expect(screen.queryByText(/Sample screen/)).toBeNull();
    expect(screen.getByText("Seven-field restore evidence is recorded")).toBeTruthy();
    expect(screen.getByRole("link", { name: "Open blog13.example.test" })).toBeTruthy();

    await act(() =>
      router.navigate({ to: "/operations/$operationId", params: { operationId: "op_7Q2KX9" } }),
    );
    expect(
      await screen.findByRole("heading", { level: 1, name: "Not in this observation" }),
    ).toBeTruthy();
    expect(screen.queryByRole("heading", { name: "Config activation · shop.lab.test" })).toBeNull();

    await act(() => router.navigate({ to: "/recovery" }));
    expect(await screen.findByRole("link", { name: "op_pr1" })).toBeTruthy();
    await act(() =>
      router.navigate({ to: "/recovery/evidence/$receiptId", params: { receiptId: "op_pr1" } }),
    );
    expect(
      await screen.findByRole("heading", { level: 1, name: "Recovery receipt op_pr1" }),
    ).toBeTruthy();
    expect(
      screen.getByText("local-PC lab destination, not an independent off-host copy"),
    ).toBeTruthy();
    expect(screen.queryByText(/portfolio\.lab\.test/)).toBeNull();
    expect(screen.queryByText(/lab-02/)).toBeNull();
    expect(screen.getByText("Signed receipt bytes are not in this observation")).toBeTruthy();

    await act(() =>
      router.navigate({ to: "/recovery/evidence/$receiptId", params: { receiptId: "op_pr2" } }),
    );
    expect(
      await screen.findByRole("heading", { level: 1, name: "Not in this observation" }),
    ).toBeTruthy();
    expect(screen.getByRole("link", { name: "Back to recovery" })).toBeTruthy();

    await act(() => router.navigate({ to: "/settings" }));
    expect(screen.queryByText(/Sample screen/)).toBeNull();
    expect((await screen.findAllByText("rustiron_alma10_lab")).length).toBeGreaterThan(0);
    expect(screen.getByText("lab_agent")).toBeTruthy();
    expect(
      screen.getByText(
        "30 days enrolled on the backup policy. D-010 target is 30 days. Older captures do not gain this number.",
      ),
    ).toBeTruthy();
    expect(screen.getByText("policy_3")).toBeTruthy();
    expect(screen.getByText(/Package pins are not in this observation/)).toBeTruthy();
    expect(screen.getByText("Package pins")).toBeTruthy();
    expect(screen.queryByText(/sha256:a2f0/)).toBeNull();
    expect(screen.getByText("AlmaLinux 10.2")).toBeTruthy();
    expect(screen.getByText("enforcing")).toBeTruthy();
    expect(screen.queryByText("maint-bot")).toBeNull();
    expect(screen.getByText(/Local session/).textContent).toContain("rustiron_alma10_lab");
    expect(screen.getByRole("button", { name: /Notifications, \d+ need attention/ })).toBeTruthy();
    const liveBody = document.body.textContent ?? "";
    expect(liveBody).not.toContain("shop.lab.test");
    expect(liveBody).not.toContain("Operation op_7Q2KX9");

    await act(() => router.navigate({ to: "/help" }));
    expect(screen.queryByText(/Sample screen/)).toBeNull();
    expect(
      await screen.findByText(/Runbooks for the current state of rustiron_alma10_lab/),
    ).toBeTruthy();
    const helpMain = document.querySelector("#main")?.textContent ?? "";
    expect(helpMain).toContain("Quarantined site blog7.example.test");
    expect(helpMain).not.toContain("lab-01");
    expect(helpMain).not.toContain("op_7Q2KX9");
    expect(helpMain).not.toContain("portfolio.lab.test");

    await act(() => router.navigate({ to: "/states" }));
    expect(screen.queryByText(/Sample screen/)).toBeNull();
    expect(await screen.findByRole("heading", { level: 1, name: "Shared states" })).toBeTruthy();

    await act(() => router.navigate({ to: "/plans/$planId", params: { planId: "plan_3HV8RA" } }));
    expect(await screen.findByRole("heading", { level: 1, name: "Plan plan_3HV8RA" })).toBeTruthy();
    expect(screen.queryByText(/Sample screen/)).toBeNull();
    expect(screen.getByText(/Plans are not listed by plan ID in this observation/)).toBeTruthy();
    expect(screen.queryByRole("heading", { name: /shop\.lab\.test/ })).toBeNull();

    await act(() =>
      router.navigate({ to: "/sites/$siteId/configuration", params: { siteId: "blog7" } }),
    );
    expect(
      await screen.findByRole("heading", { level: 1, name: "blog7.example.test" }),
    ).toBeTruthy();
    expect(screen.queryByText("Blocked by operation")).toBeNull();
    expect(screen.queryByText("LSPHP 8.4")).toBeNull();
    expect(screen.getAllByText("Quarantined").length).toBeGreaterThan(0);
    expect(
      screen.getByText(/Managed OLS and PHP settings are not in this observation/),
    ).toBeTruthy();

    await act(() => router.navigate({ to: "/plans/new" }));
    expect(await screen.findByRole("heading", { level: 1, name: "New plan" })).toBeTruthy();
    expect(screen.queryByText(/Sample screen/)).toBeNull();
    expect(screen.getAllByText(/blog13\.example\.test/).length).toBeGreaterThan(0);
    expect(screen.queryByText(/shop\.lab\.test/)).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: /Notifications, \d+ need attention/ }));
    expect(await screen.findByRole("heading", { name: "Needs attention" })).toBeTruthy();
    expect(screen.getByRole("link", { name: "Quarantined site blog7.example.test" })).toBeTruthy();
  } finally {
    globalThis.fetch = original;
  }
});
