// v0.4 item 96 (owner-approved prototype W831): who did what on this server.
// Changes come from the observation; sign-ins and agent sessions from their
// Admin/Operator-only routes; drafts from the coordinator inbox. A Viewer
// sees the changes and a note, never emails or addresses.
import { Link } from "@/components/console/link";
import {
  FilterChips,
  ListPager,
  ListSearch,
  ListToolbar,
  matches,
  usePaged,
} from "@/components/console/list";
import { AnswerLine, QuietDetails, SimpleHeader } from "@/components/console/simple";
import { Button } from "@/components/ui/button";
import { Bot, Download, KeyRound, LogIn, ShieldAlert, Wrench } from "lucide-react";
import { useEffect, useMemo, useState } from "react";

import {
  type ActivityEvent,
  type ActivityKind,
  agentActivity,
  byDay,
  changeEvents,
  csvRows,
  fixtureActivity,
  signInActivity,
  startTimes,
  timeText,
} from "./activity-data";
import { useAgentDrafts } from "./agent-drafts";
import type { AgentSession } from "./agent-sessions";
import { consoleRequest } from "./console-request";
import { isRealHost, useData } from "./data";
import { triggerCsvDownload } from "./live-coordinator";
import type { SignInEvent } from "./sign-in-log";
import { Glyph, Page } from "./ui";

type Private = {
  /** Sign-ins and agent sessions; null until read, or when the caller may not see them. */
  signIns: SignInEvent[] | null;
  sessions: AgentSession[] | null;
  restricted: boolean;
};

/** Reads the two Admin/Operator routes once; a 403 means a Viewer. */
function usePrivateActivity(live: boolean): Private {
  const [state, setState] = useState<Private>({ signIns: null, sessions: null, restricted: false });
  useEffect(() => {
    if (!live) return;
    let active = true;
    void Promise.all([
      consoleRequest<{ events?: SignInEvent[] } | null>("/api/activity/sign-ins"),
      consoleRequest<{ sessions?: AgentSession[] } | null>("/api/activity/agent-sessions"),
    ]).then(([signIns, sessions]) => {
      if (!active) return;
      setState({
        signIns: signIns.ok ? (signIns.data?.events ?? []) : null,
        sessions: sessions.ok ? (sessions.data?.sessions ?? []) : null,
        restricted: signIns.status === 403 || sessions.status === 403,
      });
    });
    return () => {
      active = false;
    };
  }, [live]);
  return state;
}

function useActivity(): { events: ActivityEvent[]; restricted: boolean; now: number } {
  const data = useData();
  const live = isRealHost(data.source);
  const { drafts, now } = useAgentDrafts();
  const extra = usePrivateActivity(live);
  const events = useMemo(
    () =>
      live
        ? [
            ...changeEvents(data.operations, data.observation, startTimes(data.observation)),
            ...signInActivity(extra.signIns ?? []),
            ...agentActivity(extra.sessions ?? [], extra.restricted ? [] : drafts),
          ]
        : fixtureActivity(now),
    [live, now, data.operations, data.observation, extra, drafts],
  );
  return { events, restricted: extra.restricted, now };
}

const kindIcon = { change: Wrench, "sign-in": LogIn, agent: Bot } as const;
const pill = { ok: "pill ok", warn: "pill warn", err: "pill err", muted: "pill" } as const;

type Filter = "all" | ActivityKind;

export function ActivityPage() {
  const { events, restricted, now } = useActivity();
  const [filter, setFilter] = useState<Filter>("all");
  const [query, setQuery] = useState("");
  const shown = events
    .filter((e) => filter === "all" || e.kind === filter)
    .filter((e) => matches(query, e.what, e.who, e.detail));
  // Item 181: a busy server has thousands of events; show them a page at a time.
  const paged = usePaged(shown, `${query}|${filter}|${events.length}`);
  const groups = byDay(paged.rows, now);
  const count = (kind: ActivityKind) => events.filter((e) => e.kind === kind).length;
  const failedToday = events.filter(
    (e) =>
      e.kind === "sign-in" && e.result?.word === "Failed" && e.at !== null && now - e.at < 86_400,
  ).length;

  return (
    <Page live>
      <div className="page-head">
        <SimpleHeader
          title="Activity"
          answer={
            failedToday > 0 ? (
              <AnswerLine tone="warn">
                Who did what on this server. Failed sign-ins in the last day: check they were you.
              </AnswerLine>
            ) : (
              <AnswerLine tone="ok">Who did what on this server.</AnswerLine>
            )
          }
        />
        <Button
          variant="outline"
          size="sm"
          onClick={() => triggerCsvDownload("rustiron-activity.csv", csvRows(shown))}
        >
          <Glyph icon={Download} />
          Download CSV
        </Button>
      </div>
      {restricted ? (
        <p className="muted" role="note">
          Sign-ins and AI agent sessions are shown to Admins and Operators.
        </p>
      ) : null}
      <ListToolbar
        filters={
          <FilterChips
            label="Show"
            value={filter}
            onChange={setFilter}
            options={[
              { value: "all", label: "All", count: events.length },
              { value: "change", label: "Changes", count: count("change") },
              ...(restricted
                ? []
                : [
                    {
                      value: "sign-in" as const,
                      label: "Sign-ins & users",
                      count: count("sign-in"),
                    },
                    { value: "agent" as const, label: "AI agents", count: count("agent") },
                  ]),
            ]}
          />
        }
      >
        <ListSearch label="Find a person, agent, or website" value={query} onChange={setQuery} />
      </ListToolbar>
      {/* One block, so a new page scrolls to the first day, not the last. */}
      <div className="flex flex-col gap-(--md)">
        {groups.map((group) => (
          <section
            key={group.key}
            aria-labelledby={`day-${group.key}`}
            className="stack"
            style={{ gap: 8 }}
          >
            <h2 id={`day-${group.key}`} className="cap" style={{ textTransform: "uppercase" }}>
              {group.label}
            </h2>
            <ul
              aria-label={`Activity: ${group.label}`}
              data-glide
              className="divide-y divide-border overflow-hidden rounded-panel border border-border bg-surface"
            >
              {group.events.map((event) => (
                <ActivityRow key={event.id} event={event} />
              ))}
            </ul>
          </section>
        ))}
      </div>
      <ListPager paged={paged} noun="events" />
      {shown.length === 0 ? (
        <p className="rounded-panel border border-dashed border-border px-5 py-8 text-center text-sm text-muted-foreground">
          Nothing matches. Try another word, or show all activity.
        </p>
      ) : null}
      <WhereFrom />
    </Page>
  );
}

function ActivityRow({ event }: { event: ActivityEvent }) {
  const body = (
    <>
      <span className="block truncate text-[15px] font-medium text-foreground">{event.what}</span>
      <span className="block truncate text-sm text-muted-foreground">
        {event.who}
        {event.detail ? ` · ${event.detail}` : ""}
      </span>
    </>
  );
  const linkClass =
    "block after:absolute after:inset-0 focus-visible:outline-none focus-visible:after:outline-2 focus-visible:after:-outline-offset-2 focus-visible:after:outline-focus";
  return (
    <li className="relative flex items-center gap-3 px-4 py-3 transition-colors duration-150 hover:bg-hover/60 sm:gap-4 sm:px-5">
      <Glyph icon={kindIcon[event.kind]} />
      <span className="w-11 shrink-0 text-sm text-muted-foreground">{timeText(event.at)}</span>
      <div className="min-w-0 flex-1">
        {event.link && "operationId" in event.link ? (
          <Link
            className={linkClass}
            to="/operations/$operationId"
            params={{ operationId: event.link.operationId }}
          >
            {body}
          </Link>
        ) : event.link && "draftId" in event.link ? (
          <Link
            className={linkClass}
            to="/plans/drafts/$draftId"
            params={{ draftId: event.link.draftId }}
          >
            {body}
          </Link>
        ) : (
          body
        )}
      </div>
      {event.result ? (
        <span className={`${pill[event.result.tone]} shrink-0 whitespace-nowrap`}>
          {event.result.word}
        </span>
      ) : null}
    </li>
  );
}

function WhereFrom() {
  return (
    <QuietDetails
      title="Where this comes from"
      summary="Three records, each kept on this server; times are UTC"
    >
      <ul className="stack" style={{ gap: 8 }}>
        <li className="flex gap-2">
          <Glyph icon={KeyRound} />
          <span>
            <strong>Changes:</strong> the executor's journal. Each names the key that signed it,
            checked by the server, and the Console cannot edit it. Each change shows when the server
            admitted it. A change recorded before this version shows when its backup started or, for
            other changes, when its signed approval opened.
          </span>
        </li>
        <li className="flex gap-2">
          <Glyph icon={LogIn} />
          <span>
            <strong>Sign-ins and users:</strong> the Console's sign-in log, kept 90 days: each
            password and code step, refusals, and user changes, with the address they came from.
          </span>
        </li>
        <li className="flex gap-2">
          <Glyph icon={Bot} />
          <span>
            <strong>AI agents:</strong> the server's sudo log shows when an agent session started
            and from which account; the draft inbox shows what agents proposed. What an agent read
            is not recorded, and neither is a start that sudo refuses: sudo does not log those.
          </span>
        </li>
        <li className="flex gap-2">
          <Glyph icon={ShieldAlert} />
          <span>
            Someone with root on the server can change the last two. The journal keeps its own
            checks.
          </span>
        </li>
      </ul>
    </QuietDetails>
  );
}
