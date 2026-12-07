// v0.4 item 96 (owner, 2026-11-29): AI agent sessions for the Activity page.
// rustiron-mcp writes no log; each SSH session starts through the shipped
// sudoers rule (W777), and sudo records that start in the journal. One fixed
// journalctl query reads only sudo's entries, and only the ones that run
// rustiron-mcp are kept. What an agent read is not recorded anywhere.
import { checkD090Request, jsonReply } from "./backend-server";
import { readBoundedText } from "./logs-backend";

const MCP = "/usr/libexec/rustiron/rustiron-mcp";
const MAX_JOURNAL_BYTES = 262_144;
const MAX_SESSIONS = 500;
const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
const ACCOUNT_RE = /^[a-z_][a-z0-9_.-]{0,31}$/;

export type AgentSession = {
  /** Unix seconds. */
  at: number;
  /** The SSH account sudo ran it for. */
  account: string;
  /** read, nonproduction, or production. */
  tier: string;
  /** --agent-id, when given. */
  agentId: string;
  /** False when sudo refused to start it. */
  allowed: boolean;
};

/** One sudo journal entry (journalctl -o json) as a session start, or null. */
export function sessionFromEntry(entry: unknown): AgentSession | null {
  if (!entry || typeof entry !== "object") return null;
  const record = entry as { MESSAGE?: unknown; __REALTIME_TIMESTAMP?: unknown };
  const message = typeof record.MESSAGE === "string" ? record.MESSAGE : "";
  const micros = Number(record.__REALTIME_TIMESTAMP);
  const command = /; COMMAND=(\S+)(.*)$/.exec(message);
  if (!command || command[1] !== MCP || !Number.isFinite(micros)) return null;
  const account = message.split(" : ", 1)[0]?.trim() ?? "";
  if (!ACCOUNT_RE.test(account)) return null;
  const args = (command[2] ?? "").trim().split(/\s+/);
  const value = (flag: string) => {
    const index = args.indexOf(flag);
    const found = index >= 0 ? (args[index + 1] ?? "") : "";
    return ID_RE.test(found) ? found : "";
  };
  return {
    at: Math.floor(micros / 1_000_000),
    account,
    tier: value("--write-tier") || "read",
    agentId: value("--agent-id"),
    // sudo writes a refusal before the fields ("command not allowed ; ...").
    allowed: !/ : [^;]*(not allowed|password is required|incorrect password)/.test(message),
  };
}

/** Parses journalctl -o json output, newest first, bounded. */
export function parseSessions(text: string): AgentSession[] {
  const sessions: AgentSession[] = [];
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    let entry: unknown;
    try {
      entry = JSON.parse(line);
    } catch {
      continue;
    }
    const session = sessionFromEntry(entry);
    if (session) sessions.push(session);
  }
  return sessions.sort((a, b) => b.at - a.at).slice(0, MAX_SESSIONS);
}

async function readSessions(): Promise<Response> {
  try {
    // Fixed arguments only: sudo's own entries of the last 30 days, newest first so
    // hitting MAX_JOURNAL_BYTES keeps recent sessions instead of dropping them.
    // Ignore stderr so journald warnings can never fill an unread stderr pipe.
    const proc = Bun.spawn(
      ["journalctl", "_COMM=sudo", "--since", "-30d", "-r", "-o", "json", "--no-pager", "-q"],
      { stdout: "pipe", stderr: "ignore", timeout: 4_000 },
    );
    const [{ text, truncated }, exit] = await Promise.all([
      readBoundedText(proc.stdout, MAX_JOURNAL_BYTES, () => proc.kill()),
      proc.exited,
    ]);
    if (exit !== 0 && !truncated) {
      return jsonReply(200, {
        available: false,
        reason: `journalctl returned exit ${exit} (the Console service user needs SupplementaryGroups=systemd-journal).`,
        sessions: [],
      });
    }
    return jsonReply(200, { available: true, truncated, sessions: parseSessions(text) });
  } catch {
    return jsonReply(200, { available: false, reason: "journalctl is unavailable.", sessions: [] });
  }
}

export function createAgentSessionsHandler(options: {
  getAllowedHosts: () => ReadonlySet<string>;
  disableSpawn?: boolean;
}) {
  return async (req: Request): Promise<Response> => {
    const guard = checkD090Request(req, options.getAllowedHosts());
    if (guard) return guard;
    if (options.disableSpawn) {
      return jsonReply(200, {
        available: false,
        reason: "Reading the journal is turned off here.",
        sessions: [],
      });
    }
    return readSessions();
  };
}
