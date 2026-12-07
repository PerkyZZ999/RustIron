// Real-browser gate: every route, both themes, desktop and phone widths.
// Fails on axe WCAG 2.2 AA violations, horizontal page scroll, console
// errors, a missing h1, or a broken keyboard path. W379 adds two synthetic
// passes (console/e2e/states): every new journal state, and EXECUTOR_NOT_ENROLLED.
import { readFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import AxeBuilder from "@axe-core/playwright";
import { type Browser, chromium, type Page } from "playwright";

import index from "../index.html";
import { consoleApiRoutes } from "../src/api-routes";
import { createConsoleAuthBackend } from "../src/auth-backend";
import {
  allowedLoopbackHosts,
  createReadOnlyBackendHandlers,
  D090_CSP,
} from "../src/backend-server";
import { isObservation, type Observation } from "../src/live";
import { createAgentSessionsHandler } from "../src/agent-sessions";
import { createHostLogsHandler } from "../src/logs-backend";
import { createMailBackend } from "../src/mail-backend";
import { observationRoute } from "../src/observation-route";
import { createWriteBackendHandlers } from "../src/write-backend";

function liveObservation(): Observation | undefined {
  const path = process.env.RUSTIRON_OBSERVATION;
  if (!path) return undefined;
  try {
    const value = JSON.parse(readFileSync(path, "utf8")) as unknown;
    return isObservation(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

const live = liveObservation();
const siteId = live?.sites[0]?.site_id ?? "site_8KD2QW";
const domainHost = live?.sites[0]?.hostname ?? "blog.lab.test";
const operationId =
  live?.captures[0]?.operation_id ??
  live?.probes[0]?.operation_id ??
  live?.operations[0]?.operation_id ??
  live?.sites[0]?.operation_id ??
  "op_7Q2KX9";
const receiptId =
  live?.probes.find((probe) => probe.fields && Object.keys(probe.fields).length > 0)
    ?.operation_id ?? "rcpt_2YB7";
const artifactId =
  live?.captures.find((capture) => capture.snapshot_id)?.snapshot_id ?? "snap_P8Q1";

const routes = [
  "/",
  "/host/metrics",
  "/host/services",
  "/host/diagnoses",
  "/host/updates",
  "/host/alerts",
  "/host/firewall",
  "/host/cron",
  "/host/logs",
  "/sites",
  "/sites/new",
  `/sites/${siteId}`,
  `/sites/${siteId}/configuration`,
  `/sites/${siteId}/maintenance`,
  `/sites/${siteId}/operations`,
  `/sites/${siteId}/recovery`,
  "/sites/site_4HX9KC",
  "/apps",
  "/databases",
  "/apps/app_emdash",
  "/domains",
  "/domains/new",
  `/domains/${domainHost}`,
  `/domains/${domainHost}/dns`,
  "/mail",
  "/migration",
  "/migration/emdash/wxr_emdash_01",
  "/operations",
  "/activity",
  `/operations/${operationId}`,
  "/plans/plan_3HV8RA",
  "/plans/new",
  "/plans/new/review",
  "/plans/submit",
  "/plans/drafts/df741da9a0d1965a3d8b2c0f3bd50d5b905b1afb0598a1adb44fe32765605863",
  "/recovery",
  "/recovery/schedules",
  "/recovery/store",
  `/recovery/artifacts/${artifactId}`,
  `/recovery/evidence/${receiptId}`,
  "/users",
  "/login",
  "/settings",
  "/help",
  "/help/how-rustiron-works",
  "/help/fullstack-caddy",
  "/help/postgresql-18",
  "/help/updates-and-releases",
  "/states",
];

const viewports = [
  { name: "desktop", width: 1440, height: 900 },
  // W1002: 320 CSS px is the WCAG 2.2 reflow width (1.4.10); 375 missed pill overflow.
  { name: "phone", width: 320, height: 812 },
] as const;

const themes = ["light", "dark"] as const;

let serverHosts = allowedLoopbackHosts(0);
const backendApi = createReadOnlyBackendHandlers({
  observationPath: process.env.RUSTIRON_OBSERVATION,
  coordinatorSocket: process.env.RUSTIRON_COORDINATOR_SOCKET,
  getAllowedHosts: () => serverHosts,
});

const authApi = createConsoleAuthBackend({
  dbPath: ":memory:",
  baseURL: "http://127.0.0.1:4319",
  disableEnforcement: true,
  getAllowedHosts: () => serverHosts,
});

const writeApi = createWriteBackendHandlers({
  enabled: false,
  coordinatorSocket: process.env.RUSTIRON_COORDINATOR_SOCKET,
  getAllowedHosts: () => serverHosts,
});
const mailApi = createMailBackend({
  dbPath: ":memory:",
  getAllowedHosts: () => serverHosts,
});
const hostLogsHandler = createHostLogsHandler({
  getAllowedHosts: () => serverHosts,
  disableSpawn: true,
});

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  routes: {
    ...consoleApiRoutes(
      {
        auth: authApi,
        readOnly: backendApi,
        write: writeApi,
        mail: mailApi,
        hostLogs: hostLogsHandler,
        agentSessions: createAgentSessionsHandler({
          getAllowedHosts: () => serverHosts,
          disableSpawn: true,
        }),
      },
      { production: false },
    ),
    "/*": index,
  },
  development: false,
});
serverHosts = allowedLoopbackHosts(server.port ?? 0);

/** With RUSTIRON_OBSERVATION the gate checks the live console, otherwise the fixture one. */
const expectedSource = process.env.RUSTIRON_OBSERVATION ? "Live" : "Fixture data";
const failures: string[] = [];
let checks = 0;

/** Names the outermost elements that stick out, skipping content inside scroll containers. */
function overflowCulprits() {
  const limit = document.documentElement.clientWidth;
  const extra = document.documentElement.scrollWidth - limit;
  if (extra <= 0) return null;
  const sticksOut = (element: Element | null) =>
    element !== null && element.getBoundingClientRect().right > limit + 1;
  const culprits = [...document.querySelectorAll("main *")]
    .filter((element) => sticksOut(element) && !sticksOut(element.parentElement))
    .filter((element) => !element.closest(".table-scroll, .chart, .tabs, pre"))
    .slice(0, 3)
    .map((element) => `${element.tagName.toLowerCase()}.${[...element.classList].join(".")}`);
  return { extra, culprits: culprits.join(", ") };
}

type Violation = Awaited<ReturnType<AxeBuilder["analyze"]>>["violations"][number];

function describeViolation(violation: Violation) {
  const targets = violation.nodes
    .slice(0, 3)
    .map((node) => node.target.join(" "))
    .join(", ");
  const data = violation.nodes[0]?.any[0]?.data as { contrastRatio?: number } & Record<
    string,
    unknown
  >;
  const contrast = data?.contrastRatio
    ? ` ${data.fgColor} on ${data.bgColor} = ${data.contrastRatio}:1`
    : "";
  return `${violation.id} (${violation.impact}) ${targets}${contrast}`;
}

/**
 * Owner report (2026-11-28): two site tabs lit at once. The router marks a link
 * "current page" when the address is under it, so a link with aria-current="page"
 * must point at this exact address. The sidebar may keep a section lit on its
 * sub-pages.
 */
function staleCurrentLinks(): string[] {
  const here = location.pathname + location.search;
  const current = [...document.querySelectorAll<HTMLAnchorElement>('a[aria-current="page"]')];
  const sidebar = current.filter((a) => a.closest('nav[aria-label="Primary"]'));
  const stale = current
    .filter((a) => !a.closest('nav[aria-label="Primary"]'))
    .filter((a) => new URL(a.href).pathname + new URL(a.href).search !== here)
    .map((a) => `"${(a.textContent ?? "").trim()}" → ${new URL(a.href).pathname}`);
  // The logo and Overview both link to "/": count the sections, not the links.
  const sections = new Set(sidebar.map((a) => new URL(a.href).pathname));
  if (sections.size > 1)
    stale.push(`${sections.size} sidebar sections (${[...sections].join(", ")})`);
  return stale;
}

async function checkCurrentLinks(page: Page, label: string) {
  const stale = await page.evaluate(staleCurrentLinks);
  if (stale.length > 0) failures.push(`${label}: marked current but not here: ${stale.join(", ")}`);
}

/** W1006: an image is one stop for assistive technology; a tab stop inside it is unreachable. */
async function checkImageFocus(page: Page, label: string) {
  const trapped = await page
    .locator(
      '[role="img"] :is(a[href], button, input, select, textarea, [tabindex]:not([tabindex="-1"]))',
    )
    .count();
  if (trapped > 0) failures.push(`${label}: ${trapped} focusable element(s) inside role="img"`);
}

async function checkPage(page: Page, label: string) {
  await checkCurrentLinks(page, label);
  const h1 = await page.locator("h1").count();
  if (h1 !== 1) failures.push(`${label}: expected one h1, found ${h1}`);
  const overflow = await page.evaluate(overflowCulprits);
  if (overflow) {
    failures.push(
      `${label}: page scrolls horizontally by ${overflow.extra}px (${overflow.culprits})`,
    );
  }
  await checkImageFocus(page, label);
  const result = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  for (const violation of result.violations)
    failures.push(`${label}: ${describeViolation(violation)}`);
}

/** The global reduced-motion rule uses a 1 µs duration; "none" also means still. */
function meterIsStill(m: { width: string; value: string; property: string; duration: string }) {
  const settled = m.width === `${m.value}%`;
  const still =
    m.property === "none" || m.duration.split(",").every((d) => Number.parseFloat(d) < 0.01);
  return settled && still;
}

/** W792 (v0.3 item 62): with reduced motion on, meters sit at their value with no transition. */
async function checkReducedMotion(page: Page) {
  checks += 1;
  await page.goto(`${server.url}`);
  await page.locator("h1").waitFor();
  try {
    await page.locator('[role="meter"]').first().waitFor();
  } catch {
    const seen = (await page.locator("main").innerText()).slice(0, 300).replace(/\s+/g, " ");
    failures.push(`reduced motion: no meter on / (page shows: ${seen})`);
    return;
  }
  await page.waitForTimeout(100);
  const meters = await page.evaluate(() =>
    [...document.querySelectorAll<HTMLElement>('[role="meter"] [data-slot="meter-indicator"]')].map(
      (bar) => {
        const meter = bar.closest('[role="meter"]') as HTMLElement;
        const style = getComputedStyle(bar);
        return {
          label: String(meter.getAttribute("aria-label")),
          width: bar.style.width,
          value: String(meter.getAttribute("aria-valuenow")),
          property: style.transitionProperty,
          duration: style.transitionDuration,
        };
      },
    ),
  );
  const moving = meters.filter((m) => !meterIsStill(m)).map((m) => m.label);
  if (moving.length > 0)
    failures.push(`reduced motion: meters still animate (${moving.join(", ")})`);
}

/**
 * Item 64: choosing several websites opens the bar and the plan-command dialog;
 * both pass axe and the page does not scroll sideways, in each theme and width.
 * Item 91: the same for "Renew HTTPS" on Domains.
 */
const bulkDialogs = [
  {
    path: "sites",
    action: "Back up now",
    heading: "Back up 2 websites now?",
    shows: (text: string) => text.includes("> ./plan-2.json"),
    problem: "the dialog does not show one plan per website",
  },
  {
    path: "domains",
    action: "Renew HTTPS",
    heading: "Renew HTTPS for 2 domains?",
    shows: (text: string) => (text.match(/plan create certificate-issue /g) ?? []).length === 2,
    problem: "the dialog does not show one certificate plan per domain",
  },
] as const;

/** Chooses the first two entries (fixture or live) and opens the action; false if fewer than two. */
async function openBulkDialog(
  page: Page,
  label: string,
  dialog: (typeof bulkDialogs)[number],
): Promise<boolean> {
  await page.goto(`${server.url}${dialog.path}`);
  await page.locator("h1").waitFor();
  const rows = page.locator('[role="checkbox"][aria-label^="Choose "]');
  await page.waitForTimeout(300);
  if ((await rows.count()) < 2) return false;
  await rows.nth(0).click();
  await rows.nth(1).click();
  await page.getByRole("button", { name: dialog.action }).click();
  await page.getByRole("heading", { name: dialog.heading }).waitFor();
  // Let the dialog finish fading in, so contrast is measured on its final colors.
  await page.waitForTimeout(400);
  const text = (await page.locator("pre").first().textContent()) ?? "";
  if (!dialog.shows(text)) failures.push(`${label}: ${dialog.problem}`);
  return true;
}

async function checkBulkDialogIn(
  browser: Browser,
  theme: (typeof themes)[number],
  viewport: (typeof viewports)[number],
) {
  const label = `bulk dialog [${theme}, ${viewport.name}]`;
  const context = await browser.newContext({
    viewport: { width: viewport.width, height: viewport.height },
    colorScheme: theme,
  });
  try {
    const page = await context.newPage();
    for (const dialog of bulkDialogs) {
      const named = `${label} ${dialog.path}`;
      if (await openBulkDialog(page, named, dialog)) {
        await checkPage(page, named);
        checks += 1;
      }
    }
  } catch (error) {
    failures.push(`${label}: ${String(error).split("\n")[0]}`);
  } finally {
    await context.close();
  }
}

/**
 * Item 64: choosing several websites opens the bar and the plan-command dialog;
 * both pass axe and the page does not scroll sideways, in each theme and width.
 */
async function checkBulkDialog(browser: Browser) {
  const combos = themes.flatMap((theme) => viewports.map((viewport) => ({ theme, viewport })));
  for (const { theme, viewport } of combos) await checkBulkDialogIn(browser, theme, viewport);
}

async function checkKeyboard(page: Page) {
  await page.goto(`${server.url}plans/new`);
  // W847: the loading screen has its own h1, so wait for the shell's skip link.
  await page.getByText("Skip to content").waitFor({ state: "attached" });
  await page.locator("h1").waitFor();
  await page.keyboard.press("Tab");
  const skip = await page.evaluate(() => document.activeElement?.textContent?.trim());
  if (skip !== "Skip to content") failures.push(`keyboard: first Tab reached "${skip}"`);
  await page.getByRole("radio", { name: /Config activation/ }).focus();
  await page.keyboard.press("ArrowDown");
  const checked = await page.getByRole("radio", { name: /Backup capture/ }).isChecked();
  if (!checked) failures.push("keyboard: arrow key did not move the plan action selection");
  const ring = await page.evaluate(() => {
    const card = document.activeElement?.closest(".radio-card");
    return card ? getComputedStyle(card).outlineStyle : "none";
  });
  if (ring === "none") failures.push("keyboard: focused action card has no visible focus ring");
  checks += 1;
}

/** W1002 (item 180): a long value typed into a form must not widen the page. */
async function checkLongInput(page: Page) {
  const long = "a".repeat(300);
  for (const [route, field] of [
    ["sites/new", "#ws-host"],
    ["mail", "#mb-local"],
    ["mail", "#mb-domain"],
    ["domains/new", "#dom-name"],
  ] as const) {
    await page.goto(`${server.url}${route}`);
    await page.locator("h1").waitFor();
    await page.locator(field).first().fill(long);
    await page.locator(field).first().blur();
    const overflow = await page.evaluate(overflowCulprits);
    if (overflow) {
      failures.push(
        `long input ${field} on /${route}: page scrolls horizontally by ${overflow.extra}px (${overflow.culprits})`,
      );
    }
    checks += 1;
  }
}

/**
 * Item 181: in forced colors (Windows High Contrast) the system replaces every
 * color, so a selected state needs a shape: an outline, a border, or a mark
 * drawn in a system color. Each selected control must differ from an unselected
 * one in that shape, and a radio dot or switch thumb must not take its
 * background's color.
 */
function selectedLooksUnselected(): string[] {
  const shape = (el: Element) => {
    const s = getComputedStyle(el);
    const outline = s.outlineStyle === "none" ? "0" : s.outlineWidth;
    const borders = [s.borderTopWidth, s.borderRightWidth, s.borderBottomWidth, s.borderLeftWidth];
    return [outline, ...borders, s.fontWeight, s.textDecorationLine].join(" ");
  };
  const name = (el: Element) =>
    `${el.tagName.toLowerCase()} "${(el.textContent ?? "").trim().slice(0, 24)}"`;
  const pairs: [string, string][] = [
    ['nav a[aria-current="page"]', "nav a:not([aria-current])"],
    ['main a[aria-current="page"]', "main a:not([aria-current])"],
    ['button[aria-pressed="true"]', 'button[aria-pressed="false"]'],
    [".radio-card.selected", ".radio-card:not(.selected)"],
  ];
  return pairs.flatMap(([on, off]) =>
    [...document.querySelectorAll(on)].flatMap((selected) => {
      const other = selected.parentElement?.parentElement?.querySelector(off);
      return other && shape(selected) === shape(other)
        ? [`${name(selected)} looks like ${name(other)}`]
        : [];
    }),
  );
}

/** A radio dot or switch thumb drawn in its background's color cannot be seen. */
function marksTakeBackground(): string[] {
  const bg = (el: Element | null, pseudo?: string) =>
    el ? getComputedStyle(el, pseudo).backgroundColor : "";
  const dots = [...document.querySelectorAll(".radio-card.selected .rc-dot")]
    .filter((dot) => bg(dot, "::after") === bg(dot.closest(".radio-card")))
    .map(() => "the selected radio dot takes its card's color");
  const thumbs = [...document.querySelectorAll('[data-slot="switch-thumb"]')]
    .filter((thumb) => bg(thumb) === bg(thumb.parentElement))
    .map(() => "a switch thumb takes its track's color");
  return [...dots, ...thumbs];
}

async function checkForcedColors(page: Page) {
  for (const route of ["sites", "sites/new", "settings", `sites/${siteId}/configuration`]) {
    await page.goto(`${server.url}${route}`);
    await page.locator("h1").waitFor();
    const gaps = [
      ...(await page.evaluate(selectedLooksUnselected)),
      ...(await page.evaluate(marksTakeBackground)),
    ];
    for (const gap of gaps) {
      failures.push(`forced colors /${route}: ${gap}`);
    }
    checks += 1;
  }
}

type Pass = {
  name: string;
  url: URL;
  routes: string[];
  badge: string;
  /** Text each route must show; a state the console fails to render is a failure. */
  expect: Record<string, string[]>;
};

async function checkRoute(page: Page, pass: Pass, route: string, theme: string, label: string) {
  await page.goto(`${pass.url}${route.slice(1)}`);
  await page.locator("h1").first().waitFor();
  await page
    .locator(".sidebar-foot .fixture")
    .filter({ hasText: pass.badge })
    .waitFor({ timeout: 5000 })
    .catch(() => {
      failures.push(`${label}: data source badge is not "${pass.badge}"`);
    });
  const applied = await page.evaluate(() => document.documentElement.dataset.theme);
  if (applied !== theme) failures.push(`${label}: theme applied as ${applied}`);
  // W396: the browser hashes signed bytes asynchronously; check the settled page.
  await page
    .waitForFunction(() => !document.querySelector("main")?.textContent?.includes("Checking…"), {
      timeout: 5000,
    })
    .catch(() => {
      failures.push(`${label}: signed-byte check did not settle`);
    });
  const text = await page.locator("main").innerText();
  const absent = (pass.expect[route] ?? []).filter((wanted) => !text.includes(wanted));
  for (const wanted of absent) failures.push(`${label}: state text "${wanted}" absent`);
  await checkPage(page, label);
}

/** Console errors and page errors raised since the last drain. */
function errorLog(page: Page): string[] {
  const errors: string[] = [];
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(message.text());
  });
  page.on("pageerror", (error) => errors.push(error.message));
  return errors;
}

const PAGES_PER_CONTEXT = Math.max(
  1,
  Math.min(4, Number.parseInt(process.env.RUSTIRON_BROWSER_CONCURRENCY ?? "2", 10) || 2),
);

async function checkWorkerRoutes(
  page: Page,
  pass: Pass,
  theme: string,
  width: string,
  nextIndex: () => number,
) {
  const errors = errorLog(page);
  for (;;) {
    const idx = nextIndex();
    const route = pass.routes[idx];
    if (!route) break;
    const label = `${pass.name}${route} [${theme}, ${width}]`;
    await checkRoute(page, pass, route, theme, label);
    failures.push(...errors.splice(0).map((error) => `${label}: console error ${error}`));
    checks += 1;
  }
}

async function checkContextPass(
  browser: Browser,
  pass: Pass,
  theme: (typeof themes)[number],
  viewport: (typeof viewports)[number],
) {
  const context = await browser.newContext({
    viewport: { width: viewport.width, height: viewport.height },
    colorScheme: theme,
  });
  let cursor = 0;
  const nextIndex = () => cursor++;
  const workerCount = Math.min(PAGES_PER_CONTEXT, Math.max(1, pass.routes.length));
  try {
    const pages = await Promise.all(Array.from({ length: workerCount }, () => context.newPage()));
    await Promise.all(
      pages.map((page) => checkWorkerRoutes(page, pass, theme, viewport.name, nextIndex)),
    );
  } finally {
    await context.close();
  }
}

async function checkPass(browser: Browser, pass: Pass) {
  const pairs = themes.flatMap((theme) => viewports.map((viewport) => ({ theme, viewport })));
  await Promise.all(
    pairs.map(({ theme, viewport }) => checkContextPass(browser, pass, theme, viewport)),
  );
}

/** W379: synthetic observations of the states the backend produces, checked in every mode. */
const STATES = new URL("./states/", import.meta.url).pathname;

function stateServer(file: string) {
  return Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    routes: { "/api/observation": observationRoute(`${STATES}${file}`), "/*": index },
    development: false,
  });
}

const statesExpect: Record<string, string[]> = {
  "/": ["Adopted (serving not observed)"],
  "/sites": ["Adopted", "Failed · unclaimed snapshot"],
  // W382: the empty snapshot table of a settled capture names its unclaimed snapshot.
  "/sites/w379d/recovery": ["0 recorded in journal", "1 unclaimed, not a backup of record"],
  "/sites/w379a": ["Opted in", "5 GiB, 500,000 inodes", "export SITE"],
  "/sites/w379a/configuration": ["Page cache", "Disk quota usage"],
  "/sites/w379b": ["Opted out", "1 GiB, 100,000 inodes"],
  "/sites/w379c": ["Adopted by re-adoption", "op_w379_readopt", "256 MiB"],
  "/sites/w379c/configuration": ["Adopted by re-adoption", "Re-adoption"],
  "/operations": [
    "Page cache opt-out",
    "Site re-adoption",
    "Failed · unclaimed snapshot",
    "Failed · refused READOPT_MISMATCH",
    "17 recorded",
  ],
  "/operations/op_w379_cap_1": [
    "Matched: the database marker",
    "30 days recorded",
    "Digest mismatch",
    "do not match the recorded SHA-256",
  ],
  "/operations/op_w379_cap_2": [
    "Refusal code",
    "Not recorded in the journal",
    "Not recorded: admitted before journal v20",
  ],
  "/operations/op_w379_cap_3": ["is not a backup of record", "Unclaimed snapshot"],
  "/operations/op_w379_cap_4": ["Outcome uncertain"],
  // W391 (journal v18): per-version retention evidence and a stored refusal code.
  "/operations/op_w391_cap_1": [
    "7 object versions read back, COMPLIANCE",
    "Retained until",
    "COMPLIANCE 30 days before, 30 days after",
    "Digests match",
    "Self-attested, signed",
  ],
  "/operations/op_w391_cap_2": ["Refusal code", "RETENTION_LOCK_UNVERIFIED"],
  // W396 (journal v20): signed bytes hashed in the browser, and the receipt attestation.
  "/operations/op_w379_act": ["Signed plan and grant", "Digests match", "SSHSIG verified"],
  "/operations/op_w379_probe_1": ["Digests match", "Self-attested, signed", "SHA256:W396"],
  "/operations/op_w379_probe_2": ["NOT_ADMITTED_FOR_EFFECT"],
  "/operations/op_w379_readopt": ["Re-adoption adopted", "Bytes not kept"],
  "/operations/op_w379_readopt_gen": ["READOPT_MISMATCH", "generation", "Not in this observation"],
  "/recovery": ["unclaimed, not a backup of record"],
  "/recovery/evidence/op_w379_probe_1": ["D-026 defers independent"],
};

const notEnrolledRoutes = ["/", "/sites", "/operations", "/recovery", "/host/metrics"];

const browser = await chromium.launch({
  executablePath: process.env.RUSTIRON_CHROMIUM ?? "/usr/bin/chromium",
});
const states = stateServer("w396-observation.json");
const notEnrolled = stateServer("not-enrolled.json");
try {
  await checkPass(browser, {
    name: "",
    url: server.url,
    routes,
    badge: expectedSource,
    expect: {},
  });
  await checkPass(browser, {
    name: "states:",
    url: states.url,
    routes: Object.keys(statesExpect),
    badge: "Live",
    expect: statesExpect,
  });
  await checkPass(browser, {
    name: "not-enrolled:",
    url: notEnrolled.url,
    routes: notEnrolledRoutes,
    badge: "executor not enrolled",
    expect: Object.fromEntries(
      notEnrolledRoutes.map((route) => [route, ["Executor not enrolled"]]),
    ),
  });
  await checkBulkDialog(browser);
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  await checkKeyboard(await context.newPage());
  await context.close();
  const phone = await browser.newContext({ viewport: { width: 320, height: 812 } });
  await checkLongInput(await phone.newPage());
  await phone.close();
  const calm = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    reducedMotion: "reduce",
  });
  await checkReducedMotion(await calm.newPage());
  await calm.close();
  const forced = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    forcedColors: "active",
  });
  await checkForcedColors(await forced.newPage());
  await forced.close();

  // W612 (CP04 / D-090): verify loopback Host allowlist, zero CORS, GET/HEAD-only, and CSP live.
  const rawGet = (method: string, headers?: Record<string, string>) =>
    new Promise<{ status: number; headers: Record<string, string | string[] | undefined> }>(
      (resolve, reject) => {
        const req = httpRequest(
          {
            host: "127.0.0.1",
            port: server.port ?? 0,
            path: "/api/backend/status",
            method,
            headers,
          },
          (res) => {
            res.resume();
            res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers }));
          },
        );
        req.on("error", reject);
        req.end();
      },
    );
  checks += 1;
  const statusRes = await rawGet("GET");
  if (
    statusRes.status !== 200 ||
    statusRes.headers["content-security-policy"] !== D090_CSP ||
    statusRes.headers["x-frame-options"] !== "DENY" ||
    statusRes.headers["access-control-allow-origin"] !== undefined
  ) {
    failures.push(`d090 /api/backend/status headers/status invalid (${statusRes.status})`);
  }
  checks += 1;
  const badHost = await rawGet("GET", { host: "evil.example:4319" });
  if (badHost.status !== 421) {
    failures.push(`d090 DNS-rebinding host expected 421, got ${badHost.status}`);
  }
  checks += 1;
  const badOrigin = await rawGet("GET", { origin: "https://evil.example" });
  if (badOrigin.status !== 403 || badOrigin.headers["access-control-allow-origin"] !== undefined) {
    failures.push(`d090 cross-origin expected 403 without CORS, got ${badOrigin.status}`);
  }
  checks += 1;
  const badMethod = await rawGet("POST");
  if (badMethod.status !== 405 || badMethod.headers.allow !== "GET, HEAD") {
    failures.push(`d090 POST expected 405 Allow: GET, HEAD, got ${badMethod.status}`);
  }
  // W613 (P15): verify write endpoints stay disabled (405) under D-090 default mode.
  checks += 1;
  const writeDisabled = await new Promise<{ status: number }>((resolve, reject) => {
    const req = httpRequest(
      {
        host: "127.0.0.1",
        port: server.port ?? 0,
        path: "/api/write/plan/apply",
        method: "POST",
        headers: { "content-type": "application/json" },
      },
      (res) => {
        res.resume();
        res.on("end", () => resolve({ status: res.statusCode ?? 0 }));
      },
    );
    req.on("error", reject);
    req.end("{}");
  });
  if (writeDisabled.status !== 405) {
    failures.push(
      `p15 default-disabled POST /api/write/plan/apply expected 405, got ${writeDisabled.status}`,
    );
  }
} finally {
  await browser.close();
  await server.stop(true);
  await states.stop(true);
  await notEnrolled.stop(true);
}

const stateRoutes = Object.keys(statesExpect).length + notEnrolledRoutes.length;
for (const failure of failures) console.error(`FAIL ${failure}`);
console.log(
  `${checks} browser checks on ${expectedSource.toLowerCase()} and W379 states, ${failures.length} failures ((${routes.length} routes + ${stateRoutes} state routes) × ${themes.length} themes × ${viewports.length} widths + bulk dialog + keyboard + long input + reduced motion + forced colors)`,
);
process.exit(failures.length ? 1 : 0);
