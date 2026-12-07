// v0.4 item 96 (owner, 2026-11-29: "I agree with your recommendations"): the
// Console's sign-in log for the Activity page. Every sign-in step, refusal,
// and user change, with the account and the address it came from. Kept 90
// days and at most MAX_ENTRIES rows, in the Console's own auth database.
import type { Database } from "bun:sqlite";

export const KEEP_DAYS = 90;
export const MAX_ENTRIES = 10_000;
const DAY_SECONDS = 86_400;

export type SignInEventKind =
  | "password"
  | "code"
  | "rate_limited"
  | "setup"
  | "user_added"
  | "role_changed"
  | "user_removed"
  | "password_changed";

export type SignInEvent = {
  /** Unix seconds. */
  at: number;
  kind: SignInEventKind;
  ok: boolean;
  /** The account it is about; empty when the request did not name one. */
  account: string;
  /** The client address the Console derived (W694); empty for user changes. */
  address: string;
  /** Who made a user change; empty for sign-ins. */
  by: string;
  /** A short fixed detail, such as the new role. */
  detail: string;
};

const MAX_FIELD = 254;
const clip = (value: string) => value.slice(0, MAX_FIELD);

export function createSignInLog(
  db: Database,
  now: () => number = () => Math.floor(Date.now() / 1000),
) {
  db.run(`CREATE TABLE IF NOT EXISTS console_sign_in_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    kind TEXT NOT NULL,
    ok INTEGER NOT NULL CHECK (ok IN (0, 1)),
    account TEXT NOT NULL,
    address TEXT NOT NULL,
    by TEXT NOT NULL,
    detail TEXT NOT NULL
  ) STRICT`);
  db.run("CREATE INDEX IF NOT EXISTS console_sign_in_log_at ON console_sign_in_log (at)");
  const insert = db.query(
    "INSERT INTO console_sign_in_log (at, kind, ok, account, address, by, detail) VALUES (?, ?, ?, ?, ?, ?, ?)",
  );
  const pruneOld = db.query("DELETE FROM console_sign_in_log WHERE at < ?");
  const pruneMany = db.query(
    "DELETE FROM console_sign_in_log WHERE id <= (SELECT id FROM console_sign_in_log ORDER BY id DESC LIMIT 1 OFFSET ?)",
  );
  const countRows = db.query("SELECT COUNT(*) AS c FROM console_sign_in_log");
  let rowCount = ((countRows.get() as { c?: number } | null)?.c ?? 0) | 0;

  const recordTx = db.transaction(
    (
      at: number,
      kind: SignInEventKind,
      ok: number,
      account: string,
      address: string,
      by: string,
      detail: string,
    ) => {
      insert.run(at, kind, ok, account, address, by, detail);
      rowCount += 1;
      const droppedOld = pruneOld.run(at - KEEP_DAYS * DAY_SECONDS).changes;
      rowCount = Math.max(0, rowCount - droppedOld);
      if (rowCount > MAX_ENTRIES) {
        const droppedMany = pruneMany.run(MAX_ENTRIES).changes;
        rowCount = Math.max(0, rowCount - droppedMany);
      }
    },
  );

  /** Records one event and drops what is older than KEEP_DAYS or past MAX_ENTRIES. Never throws. */
  function record(
    event: Omit<SignInEvent, "at" | "by" | "detail"> & Partial<Pick<SignInEvent, "by" | "detail">>,
  ) {
    const at = now();
    try {
      recordTx(
        at,
        event.kind,
        event.ok ? 1 : 0,
        clip(event.account),
        clip(event.address),
        clip(event.by ?? ""),
        clip(event.detail ?? ""),
      );
    } catch (error) {
      // A full or read-only disk must not stop a sign-in; the server log says so.
      console.error("sign-in log write failed", error instanceof Error ? error.message : error);
    }
  }

  /** The kept events, newest first. */
  function list(limit = 500): SignInEvent[] {
    const rows = db
      .query(
        "SELECT at, kind, ok, account, address, by, detail FROM console_sign_in_log WHERE at >= ? ORDER BY id DESC LIMIT ?",
      )
      .all(now() - KEEP_DAYS * DAY_SECONDS, Math.min(Math.max(limit, 1), 2000)) as (Omit<
      SignInEvent,
      "ok"
    > & { ok: number })[];
    return rows.map((row) => ({ ...row, ok: row.ok === 1 }));
  }

  return { record, list };
}
