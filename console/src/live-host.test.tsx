// W893 (item 132): split from live.test.tsx. Host facts and attention.
import { cleanup } from "@testing-library/react";
import { afterEach, expect, test } from "bun:test";
import {
  enrolledRetentionText,
  liveAttention,
  liveCaptureExposure,
  clockSyncText,
  sshPolicyText,
  databaseText,
  stackText,
  executorSelinuxText,
  failedUnitsText,
  olsMapText,
  firewallText,
  tlsListenerText,
  inodeUseText,
  liveHelpItems,
  liveOperation,
  resourcePressure,
  liveServices,
} from "./live";
import { fixtureMachine, observation } from "./live-test-fixture";

afterEach(cleanup);

test("help items come from quarantined sites and failed operations", () => {
  const items = liveHelpItems(observation);
  expect(items[0]?.title).toBe("Quarantined site blog7.example.test");
  expect(items[0]?.detail).toContain("Stopped at account");
  expect(items.some((item) => item.href.startsWith("/operations/"))).toBe(true);
});

test("attention groups quarantined sites and failed operations", () => {
  const attention = liveAttention(observation);
  expect(attention.count).toBeGreaterThan(1);
  expect(attention.items.some((item) => item.label.includes("blog7.example.test"))).toBe(true);
  expect(
    attention.items.some(
      (item) => item.href === "/operations" || item.href.startsWith("/operations/"),
    ),
  ).toBe(true);
});

test("a capture older than 24 h is attention, still not an independent-copy RPO", () => {
  const stale = {
    ...observation,
    journal_last_time: 1793046321 + 90_000,
  };
  const exposure = liveCaptureExposure(stale, "blog13");
  expect(exposure.withinTarget).toBe(false);
  expect(exposure.seconds).toBe(90_000);
  expect(exposure.text).toContain("past the 24 h D-010 target");
  expect(exposure.text).toContain("not an independent-copy RPO");
  const attention = liveAttention(stale);
  expect(
    attention.items.some((item) => item.label.includes("past the 24 h local capture gap")),
  ).toBe(true);
  const early = { ...observation, journal_last_time: 1793046321 - 10 };
  expect(liveCaptureExposure(early, "blog13").text).toContain("Age is not computed");
});

test("a log timer shows its last trigger and an unset trigger stays unrecorded", () => {
  const timer = liveServices({
    ...fixtureMachine(),
    services: [
      {
        unit: "logrotate.timer",
        label: "Log rotation",
        active: "active",
        sub: "waiting",
        since: 1793040000,
        last_trigger: 1793228407,
      },
    ],
  });
  expect(timer[0]?.since).toBe("Last trigger 28 Oct, 23:00 UTC");
  expect(timer[0]?.role).toBe("Log rotation");
  const unset = liveServices({
    ...fixtureMachine(),
    services: [
      {
        unit: "logrotate.timer",
        label: "Log rotation",
        active: "active",
        sub: "waiting",
        since: 1793040000,
        last_trigger: null,
      },
    ],
  });
  expect(unset[0]?.since).toBe("No trigger recorded");
});

test("an unconfined executor type is attention and a missing context stays unread", () => {
  expect(executorSelinuxText(undefined)).toBe("Executor SELinux context was not read");
  expect(
    executorSelinuxText({
      unit: "rustiron-s02-lab-executor.service",
      readable: false,
      context: null,
    }),
  ).toBe("Executor SELinux context is not readable by this observer");
  const unconfined = {
    ...observation,
    machine: observation.machine
      ? {
          ...observation.machine,
          selinux: "enforcing",
          executor_selinux: {
            unit: "rustiron-s02-lab-executor.service",
            readable: true,
            context: "system_u:system_r:unconfined_service_t:s0",
          },
        }
      : observation.machine,
  };
  expect(executorSelinuxText(unconfined.machine?.executor_selinux)).toContain(
    "unconfined_service_t",
  );
  expect(
    liveAttention(unconfined).items.some(
      (item) => item.label === "Executor SELinux type is unconfined",
    ),
  ).toBe(true);
  const permissive = {
    ...observation,
    machine: observation.machine
      ? { ...observation.machine, selinux: "permissive" }
      : observation.machine,
  };
  expect(
    liveAttention(permissive).items.some((item) => item.label === "SELinux is permissive"),
  ).toBe(true);
});

test("a site PHP pool outside rustiron_php_t is attention and a matching type is quiet", () => {
  const confined = {
    ...observation,
    machine: observation.machine
      ? {
          ...observation.machine,
          services: [
            ...observation.machine.services,
            {
              unit: "rustiron-site-php@rs_blog13.service",
              label: "Site PHP pool",
              active: "active",
              sub: "running",
              since: 1793040000,
              selinux_context: "system_u:system_r:rustiron_php_t:s0:c201",
            },
          ],
        }
      : observation.machine,
  };
  expect(liveAttention(confined).items.some((item) => item.label.includes("PHP pool"))).toBe(false);
  const drifted = {
    ...observation,
    machine: observation.machine
      ? {
          ...observation.machine,
          services: [
            {
              unit: "rustiron-site-php@rs_blog13.service",
              label: "Site PHP pool",
              active: "active",
              sub: "running",
              since: 1793040000,
              selinux_context: "system_u:system_r:unconfined_service_t:s0",
            },
            {
              unit: "rustiron-site-php@site_a.service",
              label: "Site PHP pool",
              active: "active",
              sub: "running",
              since: 1793040000,
              selinux_context: "system_u:system_r:unconfined_service_t:s0",
            },
          ],
        }
      : observation.machine,
  };
  const attention = liveAttention(drifted);
  expect(
    attention.items.some((item) => item.label === "2 PHP pools are outside rustiron_php_t"),
  ).toBe(true);
  expect(attention.count).toBeGreaterThanOrEqual(2);
});

test("stack versions omit anything that was not read", () => {
  expect(stackText(undefined)).toBe("Stack versions were not read");
  expect(stackText({ openlitespeed: null, mariadb: null, php: [] })).toBe(
    "Stack versions were not read",
  );
  expect(
    stackText({ openlitespeed: "1.9.3", mariadb: "10.11.18", php: ["8.4.27", "8.3.36"] }),
  ).toBe("OpenLiteSpeed 1.9.3 · MariaDB 10.11.18 · PHP 8.4.27, 8.3.36");
});

test("a MariaDB response is not a query and silence is attention", () => {
  expect(databaseText(undefined)).toBe("MariaDB ping was not run");
  expect(databaseText({ socket: "/var/lib/mysql/mysql.sock", ping: "unknown" })).toBe(
    "MariaDB ping was not run",
  );
  expect(databaseText({ socket: "/var/lib/mysql/mysql.sock", ping: "responding" })).toContain(
    "not a query",
  );
  const down = {
    ...observation,
    machine: observation.machine
      ? {
          ...observation.machine,
          database: {
            socket: "/var/lib/mysql/mysql.sock",
            ping: "not_responding" as const,
          },
        }
      : observation.machine,
  };
  expect(liveAttention(down).items.some((item) => item.label === "MariaDB did not respond")).toBe(
    true,
  );
});

test("an unreadable firewall stays unknown and a stopped firewall is attention", () => {
  expect(firewallText(undefined)).toBe("Firewall policy was not read");
  expect(firewallText({ readable: false, state: null, default_zone: null, services: null })).toBe(
    "Firewall policy not readable by this observer",
  );
  expect(
    firewallText({
      readable: true,
      state: "running",
      default_zone: "public",
      services: ["ssh"],
    }),
  ).toBe("Firewall running · zone public · services ssh");
  const stopped = {
    ...observation,
    machine: observation.machine
      ? {
          ...observation.machine,
          firewall: {
            readable: true,
            state: "not running",
            default_zone: "public",
            services: [],
          },
        }
      : observation.machine,
  };
  expect(
    liveAttention(stopped).items.some((item) => item.label === "Firewall is not running"),
  ).toBe(true);
});

test("resource pressure starts at 90 percent and ignores a missing count", () => {
  expect(resourcePressure(observation.machine)).toEqual([]);
  const tight = observation.machine
    ? {
        ...observation.machine,
        memory: { total_bytes: 100, available_bytes: 5 },
        disk: {
          ...observation.machine.disk,
          total_bytes: 100,
          available_bytes: 11,
          inode_total: 100,
          inode_available: 4,
        },
      }
    : undefined;
  expect(resourcePressure(tight).map((item) => item.resource)).toEqual(["Memory", "Inodes"]);
  const pressured = { ...observation, machine: tight };
  expect(liveAttention(pressured).items.some((item) => item.label.includes("past 90%"))).toBe(true);
});

test("a missing port 443 listener does not claim a certificate expiry", () => {
  expect(tlsListenerText(undefined)).toBe(
    "TLS listeners not observed. Certificate expiry was not read.",
  );
  expect(tlsListenerText({ listeners_443: null })).toBe(
    "TLS listeners not observed. Certificate expiry was not read.",
  );
  expect(tlsListenerText({ listeners_443: 0 })).toBe(
    "No TLS listener on port 443. Certificate expiry was not read.",
  );
  expect(tlsListenerText({ listeners_443: 2 })).toBe(
    "2 TLS listeners on port 443. Certificate expiry was not read.",
  );
});

test("an unreadable SSH policy stays unknown and a password yes is attention", () => {
  expect(sshPolicyText(undefined)).toBe("SSH policy was not read");
  expect(sshPolicyText({ ...unreadSsh(), readable: false })).toBe(
    "SSH policy not readable by this observer",
  );
  const open = {
    ...observation,
    machine: observation.machine
      ? {
          ...observation.machine,
          ssh: {
            readable: true,
            permit_root_login: "no",
            password_authentication: "yes",
            pubkey_authentication: "yes",
            kbd_interactive_authentication: "no",
          },
        }
      : observation.machine,
  };
  expect(sshPolicyText(open.machine?.ssh)).toContain("password yes");
  expect(
    liveAttention(open).items.some(
      (item) => item.label === "SSH password authentication is enabled",
    ),
  ).toBe(true);
});

function unreadSsh() {
  return {
    readable: false,
    permit_root_login: null,
    password_authentication: null,
    pubkey_authentication: null,
    kbd_interactive_authentication: null,
  };
}

test("clock sync stays unobserved until timedatectl says yes or no", () => {
  expect(clockSyncText(undefined)).toBe("Clock sync not observed");
  expect(clockSyncText({ synchronized: null })).toBe("Clock sync not observed");
  expect(clockSyncText({ synchronized: true })).toBe("NTP synchronized");
  expect(clockSyncText({ synchronized: false })).toBe("NTP not synchronized");
  const unsynced = {
    ...observation,
    machine: observation.machine
      ? { ...observation.machine, clock: { synchronized: false } }
      : observation.machine,
  };
  expect(
    liveAttention(unsynced).items.some((item) => item.label === "NTP is not synchronized"),
  ).toBe(true);
});

test("a succeeded site missing from the OLS map is attention and an ejected mapped site stays quiet", () => {
  const sites = [
    {
      site_id: "blog13",
      hostname: "blog13.example.test",
      operation_id: "prov_blog13",
      state: "succeeded" as const,
      steps_done: 8,
      steps_recorded: 8,
      ejected: false,
    },
    {
      site_id: "blog9",
      hostname: "blog9.example.test",
      operation_id: "op_eject9",
      state: "succeeded" as const,
      steps_done: 8,
      steps_recorded: 8,
      ejected: true,
    },
  ];
  const map = { readable: true, hosts: ["blog9.example.test", "blog5.example.test"] };
  expect(olsMapText(map, sites)).toBe("Not in the active OLS map: blog13.example.test");
  const drifted = {
    ...observation,
    sites,
    machine: observation.machine ? { ...observation.machine, ols_map: map } : observation.machine,
  };
  const labels = liveAttention(drifted).items.map((item) => item.label);
  expect(labels).toContain("blog13.example.test is not in the active OLS map");
  expect(labels).not.toContain("blog9.example.test is ejected but still mapped");
  expect(olsMapText({ readable: false, hosts: null }, sites)).toBe(
    "Active OLS map was not readable",
  );
});

test("a failed unit is attention and an empty list stays quiet", () => {
  expect(failedUnitsText(undefined)).toBe("Failed units were not read");
  expect(failedUnitsText({ readable: false, units: null })).toBe(
    "Failed units were not readable by this observer",
  );
  expect(failedUnitsText({ readable: true, units: [] })).toBe("No failed units");
  const failed = {
    ...observation,
    machine: observation.machine
      ? {
          ...observation.machine,
          failed_units: { readable: true, units: ["rustiron-observe-local.service"] },
        }
      : observation.machine,
  };
  expect(failedUnitsText(failed.machine?.failed_units)).toBe(
    "Failed unit rustiron-observe-local.service",
  );
  expect(
    liveAttention(failed).items.some(
      (item) => item.label === "rustiron-observe-local.service failed",
    ),
  ).toBe(true);
  const quiet = {
    ...observation,
    machine: observation.machine
      ? { ...observation.machine, failed_units: { readable: true, units: [] } }
      : observation.machine,
  };
  expect(
    liveAttention(quiet).items.some(
      (item) => item.label.endsWith(" units failed") || item.label.endsWith(".service failed"),
    ),
  ).toBe(false);
});

test("a chrony offset is shown and a 1 s gap is attention", () => {
  expect(clockSyncText({ synchronized: true, offset_us: -302 })).toBe(
    "NTP synchronized · 302 µs slow of NTP",
  );
  expect(clockSyncText({ synchronized: true, offset_us: 0 })).toBe(
    "NTP synchronized · offset 0 µs",
  );
  expect(clockSyncText({ synchronized: true, offset_us: null })).toBe("NTP synchronized");
  const skewed = {
    ...observation,
    machine: observation.machine
      ? { ...observation.machine, clock: { synchronized: true, offset_us: -1_000_000 } }
      : observation.machine,
  };
  expect(
    liveAttention(skewed).items.some((item) => item.label === "Clock offset is at least 1 s"),
  ).toBe(true);
  const small = {
    ...observation,
    machine: observation.machine
      ? { ...observation.machine, clock: { synchronized: true, offset_us: 999_999 } }
      : observation.machine,
  };
  expect(
    liveAttention(small).items.some((item) => item.label === "Clock offset is at least 1 s"),
  ).toBe(false);
});

test("inode use stays unobserved until both counts are consistent", () => {
  const disk = observation.machine?.disk;
  if (!disk) throw new Error("missing disk");
  expect(inodeUseText(disk)).toBeNull();
  expect(inodeUseText({ ...disk, inode_total: 1000, inode_available: 750 })).toBe(
    "250 of 1000 inodes in use (25%)",
  );
  expect(inodeUseText({ ...disk, inode_total: 10, inode_available: 11 })).toBeNull();
  expect(inodeUseText({ ...disk, inode_total: 0, inode_available: 0 })).toBeNull();
});

test("a capture stores its own retention and a blank row stays blank", () => {
  const stored = {
    ...observation,
    captures: observation.captures.map((item, index) =>
      index === 0 ? { ...item, retention_days: 30 } : { ...item, retention_days: null },
    ),
  };
  const first = liveOperation(stored, stored.captures[0]?.operation_id ?? "");
  const second = liveOperation(stored, stored.captures[1]?.operation_id ?? "");
  expect(first?.facts.some((fact) => fact.value === "30 days recorded on this capture")).toBe(true);
  expect(second?.facts.some((fact) => fact.value === "Not recorded on this capture")).toBe(true);
});

test("a capture shows its artifact manifest as recorded or not recorded", () => {
  const sha = "ab".repeat(32);
  const shaped = (manifest: unknown) => ({
    ...observation,
    captures: observation.captures.map((item, index) =>
      index === 0 ? { ...item, manifest } : item,
    ),
  });
  const fact = (manifest: unknown) => {
    const stored = shaped(manifest);
    const view = liveOperation(stored, stored.captures[0]?.operation_id ?? "");
    return view?.facts.find((item) => item.label === "Artifact manifest")?.value;
  };
  expect(fact({ sha256: sha, entries: 12, regular_bytes: 3400, truncated: false })).toBe(
    `Recorded: sha256 ${sha.slice(0, 12)}, 12 entries, 3400 bytes`,
  );
  expect(fact({ sha256: sha, entries: 5, regular_bytes: 9, truncated: true })).toBe(
    `Recorded (truncated at a bound): sha256 ${sha.slice(0, 12)}, 5 entries, 9 bytes`,
  );
  const missing = "Not recorded (captured before schema 10 or the listing was refused)";
  for (const bad of [
    null,
    undefined,
    { sha256: "short", entries: 1, regular_bytes: 1, truncated: false },
    { sha256: sha, entries: -1, regular_bytes: 1, truncated: false },
    { sha256: sha, entries: 1, regular_bytes: 1.5, truncated: false },
    { sha256: sha, entries: 1, regular_bytes: 1, truncated: "no" },
    "recorded",
  ]) {
    expect(fact(bad)).toBe(missing);
  }
});

test("missing retention stays unobserved", () => {
  expect(enrolledRetentionText(undefined)).toBe("Target 30 days (D-010). Not in this observation.");
  expect(enrolledRetentionText(0)).toBe("Target 30 days (D-010). Not in this observation.");
});
