// W893 (item 132): split from live.test.tsx. Journal records, captures, probes, and site states.
import { afterEach, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CircleCheck, RotateCcw } from "lucide-react";
import { act, cleanup, render, screen } from "@testing-library/react";
import { createMemoryHistory, createRouter, RouterProvider } from "@tanstack/react-router";
import {
  serviceFactLines,
  signerFacts,
  captureRetentionEvidence,
  consistencyText,
  isExecutorRefusal,
  quotaLimitText,
  liveOperation,
  liveOperations,
  liveReceipt,
  liveRecovery,
  liveSearchTargets,
  liveSiteSnapshots,
  liveSnapshot,
  liveSites,
  type Observation,
} from "./live";
import { signerRows } from "./settings-pages";
import { observationRoute } from "./observation-route";
import { routeTree } from "./router";
import { fixtureMachine, observation } from "./live-test-fixture";

afterEach(cleanup);

test("live search lists observed sites and omits fixture shop stories", () => {
  const targets = liveSearchTargets(observation);
  expect(targets.some((item) => item.label === "blog13.example.test")).toBe(true);
  expect(targets.some((item) => item.href === "/operations/op_pr1")).toBe(true);
  expect(targets.some((item) => item.label === "Receipt op_pr1")).toBe(true);
  expect(targets.every((item) => !item.label.includes("shop.lab.test"))).toBe(true);
  expect(targets.every((item) => !item.href.includes("plan_3HV8RA"))).toBe(true);
  expect(targets.every((item) => !item.href.includes("snap_P8Q1"))).toBe(true);
});

test("signer facts are shown only when the observed shape is exact", () => {
  const signer = {
    principal: "lab_agent",
    namespace: "rustiron-plan-v1",
    algorithm: "ssh-ed25519",
    fingerprint: "SHA256:1qxNSGzuxAUJztinl6g7k5tlkJccQie3h6fdhLFn05U",
    revocations_bytes: 0,
    revocations_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  };
  const host = { ...observation.host, signer };
  expect(signerFacts(host)).toEqual(signer);
  expect(signerFacts(observation.host)).toBeNull();
  expect(signerFacts({ ...host, signer: null })).toBeNull();
  expect(signerFacts({ ...host, signer: { ...signer, fingerprint: "MD5:aa" } })).toBeNull();
  expect(signerFacts({ ...host, signer: { ...signer, principal: "<b>" } })).toBeNull();
  expect(signerFacts({ ...host, signer: { ...signer, revocations_bytes: -1 } })).toBeNull();
  expect(signerFacts({ ...host, signer: { ...signer, extra: 1 } })).toBeNull();
  expect(signerRows(signerFacts(host))).toEqual([
    ["Key", "ssh-ed25519 SHA256:1qxNSGzuxAUJztinl6g7k5tlkJccQie3h6fdhLFn05U"],
    ["Namespace", "rustiron-plan-v1"],
    ["Revocations", "Empty list"],
  ]);
  expect(
    signerRows(signerFacts({ ...host, signer: { ...signer, revocations_bytes: 120 } }))[2],
  ).toEqual(["Revocations", "120 bytes · sha256 e3b0c44298fc"]);
  expect(signerRows(null)).toEqual([["Signer key", "Not in this observation"]]);
});

/** W379: the synthetic state observation the browser gate also renders. */
const states = JSON.parse(
  readFileSync(new URL("../e2e/states/w391-observation.json", import.meta.url), "utf8"),
) as Observation;

function must<T>(value: T | null | undefined): T {
  if (value === null || value === undefined) throw new Error("expected a value");
  return value;
}

function journalOf(source: Observation, id: string) {
  return must(must(liveSites(source).find((item) => item.id === id)).journal);
}

function rowOf(source: Observation, id: string) {
  return must(liveOperations(source).find((row) => row.id === id));
}

function detailOf(source: Observation, id: string) {
  return must(liveOperation(source, id));
}

test("an adopted site says adopted, links its re-adoption and is not a provision", () => {
  const site = must(liveSites(states).find((item) => item.id === "w379c"));
  expect(site.ownership).toBe("Adopted");
  expect(site.operation).toBe("Site re-adoption");
  expect(journalOf(states, "w379c").adoption).toEqual({
    operationId: "op_w379_readopt",
    previousEpoch: "epoch_w379_0",
    evidence: "sha256 cccccccccccc",
  });
  expect(journalOf(states, "w379c").quotaLimit).toBe(
    "256 MiB, 20,000 inodes · verified by re-adoption",
  );
  expect(liveOperations(states).filter((row) => row.id === "op_w379_readopt")).toHaveLength(1);
  expect(rowOf(states, "op_w379_readopt").action).toBe("Site re-adoption");
  expect(rowOf(states, "op_w379_readopt").outcome).toBe("Succeeded");
  expect(rowOf(states, "op_w379_readopt_gen").outcome).toBe("Failed · refused READOPT_MISMATCH");
  expect(detailOf(states, "op_w379_readopt_gen").facts).toContainEqual({
    label: "First failed rule",
    value: "generation",
  });
  // An older observation without the re-adoption list still labels the provision.
  const older = { ...states, readoptions: undefined };
  expect(rowOf(older, "op_w379_readopt").outcome).toBe("Succeeded");
});

test("page-cache changes are their own operations and each site states its latest", () => {
  expect(journalOf(states, "w379a").pageCache).toBe("Opted in");
  expect(journalOf(states, "w379b").pageCache).toBe("Opted out");
  expect(journalOf(states, "w379d").pageCache).toBe("Not opted in (no change recorded)");
  expect(rowOf(states, "op_w379_pc_out").action).toBe("Page cache opt-out");
  expect(rowOf(states, "op_w379_pc_in").resources).toBe("w379a · global OLS");
  const pending = {
    ...states,
    operations: states.operations.map((item) =>
      item.operation_id === "op_w379_pc_out" ? { ...item, state: "needs_attention" } : item,
    ),
  };
  expect(journalOf(pending, "w379b").pageCache).toBe(
    "Opted out · latest change op_w379_pc_out is needs_attention",
  );
  const older = {
    ...states,
    sites: states.sites.map((site) => ({ ...site, page_cache: undefined })),
  };
  expect(journalOf(older, "w379a").pageCache).toBe("Not in this observation");
  // W395: an opt-in with the cache-on recipe states that the cache is on.
  const cacheOn = {
    ...states,
    sites: states.sites.map((site) =>
      site.site_id === "w379a" ? { ...site, page_cache: "cache_on" as const } : site,
    ),
  };
  expect(journalOf(cacheOn, "w379a").pageCache).toBe(
    "Opted in · page cache on for anonymous visitors",
  );
});

test("recorded quota limits are stated and usage is never guessed", () => {
  expect(journalOf(states, "w379a").quotaLimit).toBe("5 GiB, 500,000 inodes · signed site plan");
  expect(journalOf(states, "w379a").quotaUsage).toContain("export SITE");
  expect(quotaLimitText(undefined)).toBe("Not in this observation");
  expect(quotaLimitText({ state: "not_enforced", source: "policy" })).toContain("Not enforced");
  expect(quotaLimitText({ state: "not_recorded" })).toContain("before per-site quotas");
  expect(quotaLimitText({ state: "not_attempted" })).toContain("never began");
  expect(quotaLimitText({ state: "malformed" })).toContain("malformed");
  expect(quotaLimitText({ state: "enforced", block_hard_kib: 0, inode_hard: 1 })).toContain(
    "malformed",
  );
  expect(quotaLimitText({ state: "enforced", block_hard_kib: 512, inode_hard: 9 })).toBe(
    "512 KiB, 9 inodes",
  );
});

test("a capture's label, refusal and running state say what the journal records", () => {
  const matched = detailOf(states, "op_w379_cap_1");
  expect(matched.facts).toContainEqual({
    label: "Consistency label",
    value:
      "Matched: the database marker read before the dump equals the one after the snapshot check",
  });
  expect(matched.notice).toBeNull();
  const refused = detailOf(states, "op_w379_cap_2");
  expect(refused.outcome).toBe("Failed · no snapshot");
  expect(refused.facts).toContainEqual({
    label: "Refusal code",
    value: "Not recorded in the journal",
  });
  const running = detailOf(states, "op_w379_cap_4");
  expect(running.notice).toContain("Outcome uncertain");
  expect(running.unknown).toContain("No snapshot id is recorded yet");
  expect(consistencyText(undefined)).toBeNull();
  expect(consistencyText(null)).toBe("Not recorded for this capture");
  expect(consistencyText({ label: "unmatched", reason: "not_checked" })).toBe(
    "Unmatched: no marker check is recorded",
  );
  expect(consistencyText({ label: "unmatched", reason: "freeze_not_held" })).toBe(
    "Unmatched: the freeze was not proved to hold",
  );
  expect(consistencyText({ label: "other", reason: null })).toContain("not recognised");
});

test("W391: stored retention evidence and a refusal code are stated as recorded", () => {
  const evidenced = detailOf(states, "op_w391_cap_1");
  expect(evidenced.facts).toContainEqual({
    label: "Retention evidence",
    value: "7 object versions read back, COMPLIANCE",
  });
  expect(evidenced.facts).toContainEqual({
    label: "Bucket lock",
    value: "COMPLIANCE 30 days before, 30 days after",
  });
  expect(evidenced.facts.find((fact) => fact.label === "Retained until")?.value).toContain(" to ");
  expect(
    evidenced.unknown.some((line) => line.includes("after the postcheck is not observed")),
  ).toBe(true);
  const coded = detailOf(states, "op_w391_cap_2");
  expect(coded.outcome).toBe("Failed · no snapshot");
  expect(coded.facts).toContainEqual({ label: "Refusal code", value: "RETENTION_LOCK_UNVERIFIED" });
  expect(coded.observed).toContain(
    "Refused with RETENTION_LOCK_UNVERIFIED before the snapshot step; no snapshot was written",
  );
  // An older succeeded row without the field shows nothing new; a null reads not recorded.
  const base = must(states.captures.find((item) => item.operation_id === "op_w379_cap_1"));
  expect(captureRetentionEvidence(base)).toBeNull();
  expect(captureRetentionEvidence({ ...base, retention: null })?.facts).toContainEqual({
    label: "Retention evidence",
    value: "Not recorded on this capture",
  });
  // A malformed summary is never shown as recorded.
  const recorded = must(
    states.captures.find((item) => item.operation_id === "op_w391_cap_1")?.retention,
  );
  expect(
    captureRetentionEvidence({ ...base, retention: { ...recorded, objects: 0 } })?.facts[0]?.value,
  ).toBe("Not recorded on this capture");
});

test("an unclaimed snapshot is named as evidence and never as a backup of record", () => {
  const settled = detailOf(states, "op_w379_cap_3");
  expect(settled.outcome).toBe("Failed · unclaimed snapshot");
  expect(settled.notice).toContain("is not a backup of record");
  expect(settled.facts).toContainEqual({
    label: "Unclaimed snapshot",
    value: "f184d11a · not a backup of record",
  });
  expect(settled.facts).toContainEqual({ label: "Snapshot", value: "None recorded" });
  const recovery = must(liveRecovery(states).find((row) => row.siteId === "w379d"));
  expect(recovery.snapshot).toBeNull();
  expect(recovery.snapshotNote).toBe("No snapshot of record · 1 unclaimed, not a backup of record");
  expect(liveSiteSnapshots(states).w379d).toEqual([]);
  expect(liveSnapshot(states, "f184d11a")).toBeNull();
});

test("a refused probe names its code and a passed probe explains D-026", () => {
  expect(detailOf(states, "op_w379_probe_2").facts).toContainEqual({
    label: "Refusal code",
    value: "NOT_ADMITTED_FOR_EFFECT",
  });
  expect(liveReceipt(states, "op_w379_probe_2")).toBeNull();
  const receipt = must(liveReceipt(states, "op_w379_probe_1"));
  expect(receipt.stateLabel).toBe("Passed");
  expect(receipt.fields).toHaveLength(7);
  expect(receipt.fields[6]).toEqual({
    name: "Independent copy confirmed",
    mark: "not_run",
    scope:
      "D-026: the probe restores from the enrolled store only; no independent or off-site copy is checked",
  });
  expect(receipt.independence).toContain("D-026 defers independent and off-site copies");
});

test("only the exact not-enrolled refusal document is recognised", () => {
  const document = JSON.parse(
    readFileSync(new URL("../e2e/states/not-enrolled.json", import.meta.url), "utf8"),
  ) as unknown;
  expect(isExecutorRefusal(document)).toBe(true);
  expect(isExecutorRefusal({ schema: "rustiron-executor-refusal/1", error: "OTHER" })).toBe(false);
  expect(
    isExecutorRefusal({
      schema: "rustiron-executor-refusal/1",
      error: "EXECUTOR_NOT_ENROLLED",
      sites: [],
    }),
  ).toBe(false);
  expect(isExecutorRefusal(null)).toBe(false);
});

test("a not-enrolled executor is its own empty state, not a fault or stale data", async () => {
  const directory = await mkdtemp(join(tmpdir(), "ri-not-enrolled-"));
  const file = join(directory, "observation.json");
  await writeFile(
    file,
    JSON.stringify({ schema: "rustiron-executor-refusal/1", error: "EXECUTOR_NOT_ENROLLED" }),
  );
  const route = observationRoute(file);
  const original = globalThis.fetch;
  globalThis.fetch = (async () =>
    route(new Request("http://console.test/api/observation"))) as unknown as typeof fetch;
  try {
    const router = createRouter({
      routeTree,
      history: createMemoryHistory({ initialEntries: ["/sites"] }),
    });
    render(<RouterProvider router={router} />);
    expect(await screen.findByText("Executor not enrolled")).toBeDefined();
    expect(screen.getByText("Live · executor not enrolled")).toBeDefined();
    expect(screen.queryByText("shop.lab.test")).toBeNull();
    expect(screen.queryByText(/Live data unavailable/)).toBeNull();
  } finally {
    globalThis.fetch = original;
    await rm(directory, { recursive: true });
  }
});

test("a site's last capture says what the journal records, the unclaimed snapshot included", () => {
  // W382: a settled capture (W366) keeps an unclaimed snapshot. The site row
  // names it as W379 does on the operations page, never as "no snapshot".
  const sites = liveSites(states);
  const settled = must(sites.find((site) => site.id === "w379d"));
  expect(settled.operation).toBe("Backup capture");
  expect(settled.operationDetail).toMatch(/^Failed · unclaimed snapshot · .+ UTC$/);
  expect(settled.operationHref).toBe("/operations/op_w379_cap_3");
  const running = must(sites.find((site) => site.id === "w379b"));
  expect(running.operationDetail).toMatch(/^Running · .+ UTC$/);
  const probed = must(sites.find((site) => site.id === "w379a"));
  expect(probed.operation).toBe("Restore probe");
  expect(probed.operationDetail).toMatch(/^Succeeded · .+ UTC$/);
});

test("a site with only an unclaimed snapshot says so in its snapshot table", async () => {
  // W382: the empty snapshot table of a settled capture's site names the
  // unclaimed snapshot instead of "No snapshots recorded".
  const directory = await mkdtemp(join(tmpdir(), "ri-unclaimed-"));
  const file = join(directory, "observation.json");
  await writeFile(file, JSON.stringify(states));
  const route = observationRoute(file);
  const original = globalThis.fetch;
  globalThis.fetch = (async () =>
    route(new Request("http://console.test/api/observation"))) as unknown as typeof fetch;
  try {
    const router = createRouter({
      routeTree,
      history: createMemoryHistory({ initialEntries: ["/sites/w379d/recovery"] }),
    });
    render(<RouterProvider router={router} />);
    await screen.findByText("Newest first · retention follows repository policy");
    const table = must(document.querySelector('[role="region"][aria-label="Snapshots"]'));
    expect(table.textContent).toContain(
      "No snapshot of record · 1 unclaimed, not a backup of record",
    );
    expect(table.textContent).not.toContain("No snapshots recorded for this site.");
  } finally {
    globalThis.fetch = original;
    await rm(directory, { recursive: true });
  }
});

test("W702: the Services fact lines keep their order and skip unreported facts", () => {
  const machine = {
    ...fixtureMachine(),
    tls: { listeners_443: 2 },
    firewall: { readable: true, state: "running", default_zone: "public", services: ["ssh"] },
    failed_units: { readable: true, units: [] },
  };
  expect(serviceFactLines(machine, observation.sites)).toEqual([
    "2 TLS listeners on port 443. Certificate expiry was not read.",
    "Firewall running · zone public · services ssh",
    "No failed units",
  ]);
  expect(serviceFactLines({ ...machine, firewall: undefined }, observation.sites)).toEqual([
    "2 TLS listeners on port 443. Certificate expiry was not read.",
    "No failed units",
  ]);
  expect(serviceFactLines(null, observation.sites)).toEqual([]);
});

test("W737 (QA-06): a live site's HTTP card names its observation, not a fixed time", async () => {
  const directory = await mkdtemp(join(tmpdir(), "ri-http-time-"));
  const file = join(directory, "observation.json");
  await writeFile(file, JSON.stringify(observation));
  const route = observationRoute(file);
  const original = globalThis.fetch;
  globalThis.fetch = (async () =>
    route(new Request("http://console.test/api/observation"))) as unknown as typeof fetch;
  try {
    const router = createRouter({
      routeTree,
      history: createMemoryHistory({ initialEntries: ["/sites/blog13"] }),
    });
    render(<RouterProvider router={router} />);
    const card = await screen.findByLabelText("Site HTTP observation");
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 50));
    });
    expect(card.textContent).toMatch(/HTTP 200 · observed \d\d:\d\d UTC · \d+ (s|min|h) ago/);
    expect(document.body.textContent).not.toContain("16:41 UTC");
    expect(document.body.textContent).toContain("HTTP comes from the host status");
  } finally {
    globalThis.fetch = original;
    await rm(directory, { recursive: true });
  }
});

test("W750 (QA-19): the site header chips name their facts", async () => {
  const directory = await mkdtemp(join(tmpdir(), "ri-site-chips-"));
  const file = join(directory, "observation.json");
  await writeFile(file, JSON.stringify(observation));
  const route = observationRoute(file);
  const original = globalThis.fetch;
  globalThis.fetch = (async () =>
    route(new Request("http://console.test/api/observation"))) as unknown as typeof fetch;
  try {
    const router = createRouter({
      routeTree,
      history: createMemoryHistory({ initialEntries: ["/sites/blog13"] }),
    });
    render(<RouterProvider router={router} />);
    expect(await screen.findByText(/^Serving: /)).toBeDefined();
    expect(screen.getByText(/^Runtime: /)).toBeDefined();
  } finally {
    globalThis.fetch = original;
    await rm(directory, { recursive: true });
  }
});

test("W751 (QA-20): a compensated failure is not shown with a check mark", () => {
  const row = must(liveOperations(observation).find((item) => item.id === "op_ej1"));
  expect(row.outcome).toBe("Failed, compensated");
  expect(row.icon).toBe(RotateCcw);
  expect(row.icon).not.toBe(CircleCheck);
});

test("W752 (QA-21): an unknown domain gets a not-found state, a served one renders", async () => {
  const directory = await mkdtemp(join(tmpdir(), "ri-domain-404-"));
  const file = join(directory, "observation.json");
  await writeFile(file, JSON.stringify(observation));
  const route = observationRoute(file);
  const original = globalThis.fetch;
  globalThis.fetch = (async () =>
    route(new Request("http://console.test/api/observation"))) as unknown as typeof fetch;
  try {
    const router = createRouter({
      routeTree,
      history: createMemoryHistory({ initialEntries: ["/domains/nope.example.org"] }),
    });
    render(<RouterProvider router={router} />);
    expect(await screen.findByText("Domain not found on this host")).toBeDefined();
    expect(screen.queryByRole("button", { name: /Manage DNS records/ })).toBeNull();
    await act(() =>
      router.navigate({ to: "/domains/$hostname", params: { hostname: "blog13.example.test" } }),
    );
    expect(
      await screen.findByRole("heading", { level: 1, name: "blog13.example.test" }),
    ).toBeDefined();
    expect(screen.queryByText("Domain not found on this host")).toBeNull();
  } finally {
    globalThis.fetch = original;
    await rm(directory, { recursive: true });
  }
});

test("W754 (QA-23): pages ask the coordinator for evidence and site records only on demand", async () => {
  const directory = await mkdtemp(join(tmpdir(), "ri-on-demand-"));
  const file = join(directory, "observation.json");
  await writeFile(file, JSON.stringify(observation));
  const route = observationRoute(file);
  const asked: string[] = [];
  const original = globalThis.fetch;
  globalThis.fetch = (async (input: string | URL | Request) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (url.includes("/api/backend/status")) {
      return Response.json({
        schema: "rustiron-console-backend/1",
        mode: "read_only",
        d090_hardened: true,
        write_workflows_enabled: false,
        observation_configured: true,
        coordinator_configured: true,
        coordinator_reachable: true,
        doctor: null,
      });
    }
    if (url.includes("/api/coordinator/")) {
      asked.push(new URL(url, "http://console.test").pathname);
      return Response.json({ schema_version: 1, status: "ok", data: null });
    }
    return route(new Request("http://console.test/api/observation"));
  }) as unknown as typeof fetch;
  try {
    const router = createRouter({
      routeTree,
      history: createMemoryHistory({ initialEntries: ["/operations/op_ej1"] }),
    });
    render(<RouterProvider router={router} />);
    await screen.findByRole("button", { name: /Query coordinator/ });
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 50));
    });
    expect(asked.some((path) => path.startsWith("/api/coordinator/evidence/"))).toBe(false);
    expect(asked).toContain("/api/coordinator/operations/op_ej1");
    await act(() => router.navigate({ to: "/sites/$siteId", params: { siteId: "blog13" } }));
    await screen.findByText(/Live coordinator record/);
    expect(asked.some((path) => path.startsWith("/api/coordinator/sites/"))).toBe(false);
  } finally {
    globalThis.fetch = original;
    await rm(directory, { recursive: true });
  }
});
