// Item 169: the signed release check for the Updates page. The root
// observation feed runs `rustiron-host updater check` at most every 6 h and
// the server serves the result read-only at /api/host/update-check.
import { useEffect, useState } from "react";
import type { Tone } from "@/components/console/simple";
import { consoleRequest } from "./console-request";

export type UpdateCheck =
  | { kind: "loading" }
  | { kind: "not_run" }
  | { kind: "unavailable" }
  | { kind: "failed"; reason: string; checkedAt: number }
  | {
      kind: "checked";
      installed: string | null;
      latest: string | null;
      channel: string;
      updateAvailable: boolean;
      migrationRequired: boolean;
      checkedAt: number;
    };

/** The sample host shows the state of a current release. */
const FIXTURE_CHECK = {
  kind: "checked",
  installed: "0.6.0",
  latest: "0.6.0",
  channel: "stable",
  updateAvailable: false,
  migrationRequired: false,
} as const;

const VERSION = /^\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[0-9A-Za-z.-]{1,32})?$/;

const FAILURES: Record<string, string> = {
  no_updater: "The installed updater was not found.",
  no_release_signers: "No release signers are installed at /etc/rustiron/release-allowed-signers.",
  no_release_signer: "The install record names no release signer.",
  check_refused: "The updater refused the release index or could not fetch it.",
};

function version(value: unknown): string | null | undefined {
  if (value === null) return null;
  return typeof value === "string" && VERSION.test(value) ? value : undefined;
}

/** Turns a reply body into a state; anything it does not recognise is unavailable. */
export function parseUpdateCheck(status: number | null, body: unknown): UpdateCheck {
  if (status !== 200 || typeof body !== "object" || body === null) return { kind: "unavailable" };
  const reply = body as { source?: unknown; checked_at?: unknown; check?: unknown };
  if (reply.check === null && reply.checked_at === null) return { kind: "not_run" };
  if (reply.source === "fixture")
    return { ...FIXTURE_CHECK, checkedAt: Date.now() - 2 * 3_600_000 };
  const check = reply.check as Record<string, unknown> | null;
  const checkedAt = reply.checked_at;
  if (typeof checkedAt !== "number" || typeof check !== "object" || check === null) {
    return { kind: "unavailable" };
  }
  if (check.schema === "rustiron-update-check-failure/1") {
    const reason = typeof check.reason === "string" ? FAILURES[check.reason] : undefined;
    return { kind: "failed", reason: reason ?? "The signed check failed.", checkedAt };
  }
  const installed = version(check.current_version ?? null);
  const latest = version(check.latest_version ?? null);
  if (
    check.schema !== "rustiron-update-check/1" ||
    installed === undefined ||
    latest === undefined ||
    typeof check.channel !== "string" ||
    typeof check.update_available !== "boolean"
  ) {
    return { kind: "unavailable" };
  }
  return {
    kind: "checked",
    installed,
    latest,
    channel: check.channel,
    updateAvailable: check.update_available,
    migrationRequired: check.journal_migration_required === true,
    checkedAt,
  };
}

export function useUpdateCheck(): UpdateCheck {
  const [state, setState] = useState<UpdateCheck>({ kind: "loading" });
  useEffect(() => {
    let live = true;
    void consoleRequest("/api/host/update-check").then((reply) => {
      if (live) setState(parseUpdateCheck(reply.status, reply.data));
    });
    return () => {
      live = false;
    };
  }, []);
  return state;
}

const PENDING: Record<"loading" | "not_run" | "unavailable", string> = {
  loading: "Reading the signed release check…",
  not_run: "The signed release check has not run yet.",
  unavailable: "The signed release check is unavailable.",
};

/** The one-line answer for the release panel. */
export function releaseSummary(check: UpdateCheck): { tone: Tone; text: string } {
  if (check.kind === "failed") {
    return { tone: "warn", text: `The last signed release check failed. ${check.reason}` };
  }
  if (check.kind !== "checked") return { tone: "unknown", text: PENDING[check.kind] };
  if (check.latest === null) {
    return { tone: "unknown", text: `The ${check.channel} channel names no release.` };
  }
  if (!check.updateAvailable) {
    return {
      tone: "ok",
      text: `RustIron ${check.installed ?? check.latest} is the latest signed release.`,
    };
  }
  const running = check.installed ?? "an untracked release";
  return {
    tone: "warn",
    text: `RustIron ${check.latest} is available; this server runs ${running}.`,
  };
}
