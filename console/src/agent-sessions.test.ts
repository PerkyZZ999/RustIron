// v0.4 item 96: AI agent sessions are read from sudo's journal entries only.
import { describe, expect, it } from "bun:test";

import { createAgentSessionsHandler, parseSessions, sessionFromEntry } from "./agent-sessions";
import { allowedLoopbackHosts } from "./backend-server";

const at = (seconds: number) => String(seconds * 1_000_000);
const MCP = "/usr/libexec/rustiron/rustiron-mcp --socket /run/rustiron-coordinator/control.sock";

describe("agent sessions", () => {
  it("reads the account, tier, and agent ID of a rustiron-mcp start", () => {
    expect(
      sessionFromEntry({
        __REALTIME_TIMESTAMP: at(1_700_000_000),
        MESSAGE: `agentops : PWD=/home/agentops ; USER=rustiron-coordinator ; COMMAND=${MCP}`,
      }),
    ).toEqual({ at: 1_700_000_000, account: "agentops", tier: "read", agentId: "", allowed: true });
    expect(
      sessionFromEntry({
        __REALTIME_TIMESTAMP: at(1_700_000_100),
        MESSAGE: `agentops : TTY=unknown ; PWD=/home/agentops ; USER=rustiron-coordinator ; COMMAND=${MCP} --write-tier nonproduction --agent-id claude_lab`,
      }),
    ).toMatchObject({ tier: "nonproduction", agentId: "claude_lab", allowed: true });
  });

  it("marks a refused start and ignores other commands and bad values", () => {
    expect(
      sessionFromEntry({
        __REALTIME_TIMESTAMP: at(1),
        MESSAGE: `mallory : command not allowed ; PWD=/tmp ; USER=rustiron-coordinator ; COMMAND=${MCP}`,
      })?.allowed,
    ).toBe(false);
    expect(
      sessionFromEntry({
        __REALTIME_TIMESTAMP: at(1),
        MESSAGE: "agentops : PWD=/ ; USER=root ; COMMAND=/usr/bin/systemctl restart sshd",
      }),
    ).toBeNull();
    expect(
      sessionFromEntry({
        __REALTIME_TIMESTAMP: at(1),
        MESSAGE: `../evil : PWD=/ ; USER=x ; COMMAND=${MCP}`,
      }),
    ).toBeNull();
    // A value that is not an ID is dropped, not shown.
    expect(
      sessionFromEntry({
        __REALTIME_TIMESTAMP: at(1),
        MESSAGE: `agentops : PWD=/ ; USER=x ; COMMAND=${MCP} --agent-id <script>`,
      })?.agentId,
    ).toBe("");
    expect(sessionFromEntry({ MESSAGE: `a : COMMAND=${MCP}` })).toBeNull();
    expect(sessionFromEntry("text")).toBeNull();
  });

  it("parses journal JSON lines newest first and skips broken lines", () => {
    const line = (seconds: number) =>
      JSON.stringify({
        __REALTIME_TIMESTAMP: at(seconds),
        MESSAGE: `agentops : PWD=/ ; USER=x ; COMMAND=${MCP}`,
      });
    expect(
      parseSessions([line(10), "{not json", "", line(30)].join("\n")).map((s) => s.at),
    ).toEqual([30, 10]);
  });

  it("refuses a foreign host and says when reading is turned off", async () => {
    const handler = createAgentSessionsHandler({
      getAllowedHosts: () => allowedLoopbackHosts(4319),
      disableSpawn: true,
    });
    const ok = await handler(
      new Request("http://127.0.0.1:4319/api/activity/agent-sessions", {
        headers: { host: "127.0.0.1:4319" },
      }),
    );
    expect(await ok.json()).toMatchObject({ available: false, sessions: [] });
    const foreign = await handler(
      new Request("http://evil.example/api/activity/agent-sessions", {
        headers: { host: "evil.example" },
      }),
    );
    expect(foreign.status).not.toBe(200);
  });
});
