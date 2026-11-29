// v0.4 item 96: the sign-in log keeps 90 days and a bounded number of rows.
import { Database } from "bun:sqlite";
import { describe, expect, it } from "bun:test";

import { createSignInLog, KEEP_DAYS, MAX_ENTRIES } from "./sign-in-log";

describe("sign-in log", () => {
  it("records events newest first and drops what is older than 90 days", () => {
    let now = 1_000_000;
    const log = createSignInLog(new Database(":memory:"), () => now);
    log.record({ kind: "password", ok: false, account: "a@x.test", address: "100.64.0.5" });
    now += 10;
    log.record({ kind: "code", ok: true, account: "a@x.test", address: "100.64.0.5" });
    now += 10;
    log.record({
      kind: "role_changed",
      ok: true,
      account: "b@x.test",
      address: "",
      by: "a@x.test",
      detail: "viewer to operator",
    });
    expect(log.list().map((e) => [e.kind, e.ok])).toEqual([
      ["role_changed", true],
      ["code", true],
      ["password", false],
    ]);
    expect(log.list()[0]).toMatchObject({ by: "a@x.test", detail: "viewer to operator" });
    now += KEEP_DAYS * 86_400 + 5;
    log.record({ kind: "password", ok: true, account: "a@x.test", address: "127.0.0.1" });
    expect(log.list().map((e) => e.at)).toEqual([now]);
  });

  it("keeps at most MAX_ENTRIES rows and clips long values", () => {
    const db = new Database(":memory:");
    const log = createSignInLog(db, () => 2_000_000);
    for (let i = 0; i < MAX_ENTRIES + 3; i += 1) {
      log.record({ kind: "password", ok: false, account: `u${i}@x.test`, address: "1.2.3.4" });
    }
    const count = db.query("SELECT COUNT(*) AS c FROM console_sign_in_log").get() as { c: number };
    expect(count.c).toBe(MAX_ENTRIES);
    log.record({ kind: "password", ok: false, account: "z".repeat(999), address: "" });
    expect(log.list(1)[0]?.account.length).toBe(254);
  });

  it("never throws when the database cannot be written", () => {
    const db = new Database(":memory:");
    const log = createSignInLog(db);
    db.close();
    expect(() =>
      log.record({ kind: "password", ok: true, account: "a@x.test", address: "" }),
    ).not.toThrow();
  });
});
