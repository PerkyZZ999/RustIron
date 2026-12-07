// v0.4 item 96 (owner-approved prototype W831): one event list from four
// records. Changes and their signer come from the executor journal; sign-ins
// from the Console's sign-in log (W832); agent sessions from sudo's journal
// (W833); drafts from the coordinator inbox (W828). Nothing here is guessed:
// a value a record does not hold is shown as missing.
import type { AgentSession } from "./agent-sessions";
import type { AgentDraft } from "./agent-drafts";
import type { OperationRow } from "./fixture";
import type { Observation } from "./live";
import { describeVerb } from "./plan-verbs";
import { admittedAt, signedBytes } from "./signed";
import type { SignInEvent } from "./sign-in-log";

export type ActivityKind = "change" | "sign-in" | "agent";
export type ActivityTone = "ok" | "warn" | "err" | "muted";

export type ActivityEvent = {
  id: string;
  kind: ActivityKind;
  /** Unix seconds; null when the record holds no time. */
  at: number | null;
  /** One plain sentence: what happened. */
  what: string;
  /** Who did it, as recorded. */
  who: string;
  detail: string;
  result?: { word: string; tone: ActivityTone };
  link?: { operationId: string } | { draftId: string };
};

const toneOf: Record<OperationRow["kind"], ActivityTone> = {
  ok: "ok",
  info: "muted",
  muted: "muted",
  warn: "warn",
  err: "err",
};

/** The time a change's signed approval opened, from its recorded grant bytes. */
function approvalTime(observation: Observation | null, operationId: string): number | null {
  if (!observation) return null;
  const signed = signedBytes(observation, operationId);
  if (signed.state !== "recorded" || signed.grant.text === null) return null;
  try {
    const from = (JSON.parse(signed.grant.text) as { valid_from?: unknown }).valid_from;
    return typeof from === "number" && Number.isFinite(from) ? from : null;
  } catch {
    return null;
  }
}

function signerOf(observation: Observation | null, operationId: string): string {
  if (!observation) return "";
  const signed = signedBytes(observation, operationId);
  return signed.state === "recorded" ? signed.issuer : "";
}

/**
 * Recorded changes. The time is when the executor admitted it (journal v46),
 * else a capture or probe start, else when its signed approval opened.
 */
export function changeEvents(
  rows: OperationRow[],
  observation: Observation | null,
  startedAt: (id: string) => number | null = () => null,
): ActivityEvent[] {
  return rows.map((row) => {
    const signer = signerOf(observation, row.id);
    return {
      id: `change-${row.id}`,
      kind: "change",
      at:
        (observation ? admittedAt(observation, row.id) : null) ??
        startedAt(row.id) ??
        approvalTime(observation, row.id),
      what: `${row.action} · ${row.resources}`,
      who: row.requester,
      detail: signer ? `signed by ${signer}` : "signer not in this record",
      result: { word: row.outcome, tone: toneOf[row.kind] },
      ...(row.linked ? { link: { operationId: row.id } } : {}),
    };
  });
}

const signInWords: Record<SignInEvent["kind"], [ok: string, failed: string]> = {
  password: ["Password accepted", "Wrong password"],
  code: ["Signed in with a code", "Wrong code"],
  rate_limited: ["Sign-in refused: too many attempts", "Sign-in refused: too many attempts"],
  setup: ["First Admin created", "First Admin not created"],
  user_added: ["User added", "User not added"],
  role_changed: ["Role changed", "Role not changed"],
  user_removed: ["User removed", "User not removed"],
  password_changed: ["Password changed", "Password not changed: wrong current password"],
};

/** The sentence for one sign-in row: a user change names its subject, a sign-in its result. */
function signInWhat(event: SignInEvent, userChange: boolean): string {
  const [okWord, failedWord] = signInWords[event.kind] ?? [event.kind, event.kind];
  if (!userChange) return event.ok ? okWord : failedWord;
  const detail = event.detail ? ` (${event.detail})` : "";
  return `${okWord}: ${event.account || "unknown account"}${detail}`;
}

export function signInActivity(events: SignInEvent[]): ActivityEvent[] {
  return events.map((event, index) => {
    const userChange = event.by !== "" || event.kind === "setup";
    const subject = event.account || "unknown account";
    return {
      id: `sign-in-${event.at}-${index}`,
      kind: "sign-in",
      at: event.at,
      what: signInWhat(event, userChange),
      who: userChange ? event.by || subject : subject,
      detail: event.address ? `from ${event.address}` : "",
      ...(event.ok ? {} : { result: { word: "Failed", tone: "warn" as const } }),
    };
  });
}

/** When each backup or restore test started, by operation; other changes have no recorded time. */
export function startTimes(observation: Observation | null): (id: string) => number | null {
  const started = new Map<string, number>();
  for (const item of [...(observation?.captures ?? []), ...(observation?.probes ?? [])]) {
    started.set(item.operation_id, item.started_at);
  }
  return (id) => started.get(id) ?? null;
}

export function agentActivity(sessions: AgentSession[], drafts: AgentDraft[]): ActivityEvent[] {
  const started: ActivityEvent[] = sessions.map((session, index) => ({
    id: `agent-${session.at}-${index}`,
    kind: "agent",
    at: session.at,
    what: session.allowed
      ? `Agent session started (${session.tier === "read" ? "read-only tools" : `${session.tier} write tier`})`
      : "Agent session refused by the server",
    who: `${session.account} over SSH`,
    detail: session.agentId ? `agent ${session.agentId}` : "",
    ...(session.allowed ? {} : { result: { word: "Refused", tone: "err" as const } }),
  }));
  const proposed: ActivityEvent[] = drafts.map((draft) => {
    let verb = "";
    let target = "";
    try {
      const plan = JSON.parse(draft.plan) as { verb?: unknown; site_id?: unknown };
      verb = typeof plan.verb === "string" ? plan.verb : "";
      target = typeof plan.site_id === "string" ? ` · ${plan.site_id}` : "";
    } catch {
      // Shown as an unknown change.
    }
    return {
      id: `draft-${draft.draft_id}`,
      kind: "agent",
      at: draft.stored_at,
      what: `Proposed a draft: ${describeVerb(verb).label}${target}`,
      who: `AI agent ${draft.agent_id}`,
      detail: "",
      result: { word: "Waiting for you", tone: "warn" },
      link: { draftId: draft.draft_id },
    };
  });
  return [...started, ...proposed];
}

/** Newest first, grouped by UTC day; events without a time come last, in their own group. */
export function byDay(events: ActivityEvent[], now: number) {
  const dayOf = (at: number) => new Date(at * 1000).toISOString().slice(0, 10);
  const today = dayOf(now);
  const yesterday = dayOf(now - 86_400);
  const label = (day: string) =>
    day === today
      ? "Today"
      : day === yesterday
        ? "Yesterday"
        : new Date(`${day}T00:00:00Z`).toLocaleDateString("en-GB", {
            day: "numeric",
            month: "short",
            timeZone: "UTC",
          });
  const timed = events.filter((e) => e.at !== null).sort((a, b) => (b.at ?? 0) - (a.at ?? 0));
  const groups: { key: string; label: string; events: ActivityEvent[] }[] = [];
  for (const event of timed) {
    const key = dayOf(event.at ?? 0);
    const last = groups[groups.length - 1];
    if (last?.key === key) last.events.push(event);
    else groups.push({ key, label: label(key), events: [event] });
  }
  const untimed = events.filter((e) => e.at === null);
  if (untimed.length > 0)
    groups.push({ key: "untimed", label: "Time not recorded", events: untimed });
  return groups;
}

export function timeText(at: number | null): string {
  return at === null ? "—" : new Date(at * 1000).toISOString().slice(11, 16);
}

/** CSV rows with a header; times are UTC. */
export function csvRows(events: ActivityEvent[]): string[][] {
  return [
    ["time_utc", "kind", "what", "who", "detail", "result"],
    ...events.map((e) => [
      e.at === null ? "" : new Date(e.at * 1000).toISOString(),
      e.kind,
      e.what,
      e.who,
      e.detail,
      e.result?.word ?? "",
    ]),
  ];
}

/** Sample activity for the sample server, at times relative to `now`. */
export function fixtureActivity(now: number): ActivityEvent[] {
  const ago = (minutes: number) => now - minutes * 60;
  return [
    {
      id: "f1",
      kind: "agent",
      at: ago(12),
      what: "Proposed a draft: Start, stop, or restart an app · emdash1",
      who: "AI agent claude-pilot",
      detail: "",
      result: { word: "Waiting for you", tone: "warn" },
      link: { draftId: "df741da9a0d1965a3d8b2c0f3bd50d5b905b1afb0598a1adb44fe32765605863" },
    },
    {
      id: "f2",
      kind: "agent",
      at: ago(15),
      what: "Agent session started (read-only tools)",
      who: "agentops over SSH",
      detail: "",
    },
    {
      id: "f3",
      kind: "sign-in",
      at: ago(26),
      what: "Signed in with a code",
      who: "owner@lab.test",
      detail: "from 100.64.0.5",
    },
    {
      id: "f4",
      kind: "sign-in",
      at: ago(26),
      what: "Password accepted",
      who: "owner@lab.test",
      detail: "from 100.64.0.5",
    },
    {
      id: "f5",
      kind: "sign-in",
      at: ago(27),
      what: "Wrong password",
      who: "owner@lab.test",
      detail: "from 100.64.0.5",
      result: { word: "Failed", tone: "warn" },
    },
    {
      id: "f6",
      kind: "agent",
      at: ago(43),
      what: "Proposed a draft: Back up · shop1",
      who: "AI agent claude-pilot",
      detail: "",
      result: { word: "Waiting for you", tone: "warn" },
      link: { draftId: "29c118117392a39645e3ca03dd248003ed8ab75911cb17597889d9dcf879f4f2" },
    },
    {
      id: "f7",
      kind: "change",
      at: ago(26 * 60),
      what: "Config activation · shop.lab.test",
      who: "operator (CLI)",
      detail: "signed by owner_key",
      result: { word: "Needs attention", tone: "err" },
      link: { operationId: "op_7Q2KX9" },
    },
    {
      id: "f8",
      kind: "change",
      at: ago(27 * 60),
      what: "Restore probe · docs.lab.test · sandbox",
      who: "AI agent agent_ci",
      detail: "signed by owner_key",
      result: { word: "Succeeded", tone: "ok" },
      link: { operationId: "op_6LB4UW" },
    },
    {
      id: "f9",
      kind: "sign-in",
      at: ago(28 * 60),
      what: "User added: viewer@lab.test (viewer)",
      who: "owner@lab.test",
      detail: "",
    },
    {
      id: "f10",
      kind: "change",
      at: ago(50 * 60),
      what: "Site provision · news.lab.test",
      who: "operator (CLI)",
      detail: "signed by owner_key",
      result: { word: "Failed · partial effects", tone: "err" },
      link: { operationId: "op_8GH2TT" },
    },
  ];
}
