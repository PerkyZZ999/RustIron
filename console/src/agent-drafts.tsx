// v0.4 item 99 (owner-approved prototype W826; D-109): unsigned drafts from AI
// agents. The coordinator keeps them (W828) and the Console only reads them:
// it shows the agent's reason as the agent's words and offers the exact plan
// bytes. A draft gives the agent no power; only the owner's signature does.
import { useFillKnown } from "./known-facts";
import { Link } from "@/components/console/link";
import {
  CheckBeforeSigning,
  PlanFacts,
  RiskWord,
  riskAnswerTone,
} from "@/components/console/plan-parts";
import { AnswerLine, QuietDetails, SimpleHeader } from "@/components/console/simple";
import { Button } from "@/components/ui/button";
import { ArrowRight, Bot, Download, KeyRound } from "lucide-react";
import { useEffect, useState } from "react";

import { REVIEW_AND_SIGN_STEPS } from "./cli-commands";
import { consoleRequest } from "./console-request";
import { isRealHost, useData } from "./data";
import { ageText } from "./page-parts";
import { describeVerb } from "./plan-verbs";
import { CopyButton, Crumbs, Glyph, Page } from "./ui";

export type AgentDraft = {
  draft_id: string;
  agent_id: string;
  reason: string;
  stored_at: number;
  expires_at: number;
  plan: string;
};

const MINUTE = 60;

/** Sample drafts: real canonical plans from `rustiron plan create`, with times relative to now. */
function fixtureDrafts(now: number): AgentDraft[] {
  return [
    {
      draft_id: "df741da9a0d1965a3d8b2c0f3bd50d5b905b1afb0598a1adb44fe32765605863",
      agent_id: "claude-pilot",
      reason:
        "The app answered 502 for 10 minutes and its health check fails. The runbook says to restart it first.",
      stored_at: now - 12 * MINUTE,
      expires_at: now + 48 * MINUTE,
      plan: '{"action":"restart","expected_effects":{"changes_app_unit_state":true,"changes_files":false,"reloads_ols":false},"expires_at":1764363600,"host_epoch":"epoch_1","host_id":"lab-01","limitations":["operator-requested unit action; Rustiron did not observe the host"],"plan_id":"plan_A9DR01","profile_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","requester":"rustiron_coordinator","risk_class":"lab_only","schema_version":1,"site_id":"emdash1","valid_from":1764360000,"verb":"app_lifecycle"}',
    },
    {
      draft_id: "29c118117392a39645e3ca03dd248003ed8ab75911cb17597889d9dcf879f4f2",
      agent_id: "claude-pilot",
      reason: "The last backup of shop1 is 5 days old, older than the 24-hour goal.",
      stored_at: now - 43 * MINUTE,
      expires_at: now + 17 * MINUTE,
      plan: '{"destination_id":"homelab_store","destination_policy_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","expires_at":1764363600,"host_epoch":"epoch_1","host_id":"lab-01","limitations":["operator-named site; Rustiron did not observe the host or capture it"],"plan_id":"plan_A9DR02","profile_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","recipe_id":"site_files_db_v1","requester":"rustiron_coordinator","risk_class":"production","schema_version":2,"site_id":"shop1","valid_from":1764360000,"verb":"backup_capture"}',
    },
  ];
}

/** The plan fields a draft page shows; a plan that does not parse shows its verb as unknown. */
export function draftView(draft: AgentDraft) {
  let plan: Record<string, unknown> = {};
  try {
    plan = JSON.parse(draft.plan) as Record<string, unknown>;
  } catch {
    // Shown as an unknown change below; the bytes stay downloadable.
  }
  const text = (key: string) => (typeof plan[key] === "string" ? (plan[key] as string) : "");
  const sites = Array.isArray(plan.site_ids)
    ? plan.site_ids.filter((site): site is string => typeof site === "string")
    : [text("site_id") || text("zone")].filter(Boolean);
  const verb = describeVerb(text("verb"));
  return {
    ...verb,
    verb: text("verb"),
    planId: text("plan_id"),
    hostId: text("host_id"),
    target: sites.join(", ") || "this server",
  };
}

function untilText(expiresAt: number, now: number): string {
  const minutes = Math.max(0, Math.round((expiresAt - now) / MINUTE));
  return minutes < 60 ? `in ${minutes} min` : `in ${Math.round(minutes / 60)} h`;
}

/** `failed`: the coordinator is configured but did not list its drafts (W1009). */
type DraftsState = { drafts: AgentDraft[]; status: "ok" | "loading" | "unavailable" | "failed" };
/** The drafts and the time (Unix seconds) the page was drawn at. */
type Drafts = DraftsState & { now: number };

/** Fixture drafts on sample data; on a server, the coordinator's inbox (read-only). */
export function useAgentDrafts(): Drafts {
  const data = useData();
  const live = isRealHost(data.source);
  const coordinator = data.backend?.coordinator_configured === true;
  const [state, setState] = useState<DraftsState>({ drafts: [], status: "loading" });
  const [now] = useState(() => Math.floor(Date.now() / 1000));
  useEffect(() => {
    if (!live || !coordinator) return;
    let active = true;
    void consoleRequest<{ data?: { value?: { drafts?: AgentDraft[] } } } | null>(
      "/api/coordinator/drafts",
    ).then((reply) => {
      if (!active) return;
      const drafts = reply.ok ? reply.data?.data?.value?.drafts : undefined;
      setState(Array.isArray(drafts) ? { drafts, status: "ok" } : { drafts: [], status: "failed" });
    });
    return () => {
      active = false;
    };
  }, [live, coordinator]);
  if (!live) return { drafts: fixtureDrafts(now), status: "ok", now };
  if (!coordinator) return { drafts: [], status: "unavailable", now };
  return { ...state, now };
}

/** The Operations panel; nothing is drawn when no draft is waiting. */
export function AgentDraftsPanel({
  drafts,
  status,
  now,
}: {
  drafts: AgentDraft[];
  status: DraftsState["status"];
  now: number;
}) {
  if (status === "failed") {
    return (
      <AnswerLine tone="unknown">
        Drafts from AI agents could not be read from the coordinator.
      </AnswerLine>
    );
  }
  if (drafts.length === 0) return null;
  return (
    <section className="panel" aria-labelledby="drafts-title" style={{ padding: 0 }}>
      <div className="panel-head" style={{ padding: "12px 20px", marginBottom: 0 }}>
        <h2 id="drafts-title" className="flex items-center gap-2">
          <Glyph icon={Bot} />
          Drafts from AI agents
        </h2>
        <span className="meta">Nothing happens until you sign</span>
      </div>
      <ul className="divide-y divide-border border-t border-border">
        {drafts.map((draft) => {
          const view = draftView(draft);
          return (
            <li
              key={draft.draft_id}
              className="relative flex items-center gap-4 px-4 py-3 transition-colors duration-150 hover:bg-hover/60 sm:px-5"
            >
              <div className="min-w-0 flex-1">
                <Link
                  to="/plans/drafts/$draftId"
                  params={{ draftId: draft.draft_id }}
                  className="block truncate text-[15px] font-semibold text-foreground after:absolute after:inset-0"
                >
                  {view.label} · {view.target}
                </Link>
                <p className="truncate text-sm text-muted-foreground">
                  {draft.agent_id} · {ageText(draft.stored_at * 1000)} · expires{" "}
                  {untilText(draft.expires_at, now)}
                </p>
              </div>
              <RiskWord risk={view.risk} />
            </li>
          );
        })}
      </ul>
    </section>
  );
}

function downloadPlan(plan: string) {
  // The exact bytes the agent proposed; the owner checks them before signing.
  const url = URL.createObjectURL(new Blob([plan], { type: "application/json" }));
  const anchor = Object.assign(document.createElement("a"), { href: url, download: "plan.json" });
  anchor.click();
  URL.revokeObjectURL(url);
}

const DRAFT_MISSING: Record<DraftsState["status"], string> = {
  loading: "Reading the drafts…",
  failed: "The drafts could not be read from the coordinator.",
  ok: "This draft is not in the inbox: its plan may have expired.",
  unavailable: "This draft is not in the inbox: its plan may have expired.",
};

export function AgentDraftPage({ draftId }: { draftId: string }) {
  const { drafts, status, now } = useAgentDrafts();
  const fill = useFillKnown();
  const draft = drafts.find((entry) => entry.draft_id === draftId);
  const crumbs = (
    <Crumbs
      items={[{ href: "/operations", label: "Operations" }, { label: "Draft from an AI agent" }]}
    />
  );
  if (!draft) {
    return (
      <Page live>
        {crumbs}
        <SimpleHeader
          title="Draft not found"
          answer={<AnswerLine tone="unknown">{DRAFT_MISSING[status]}</AnswerLine>}
        />
        <Link className="btn sm" to="/operations">
          Back to Operations
        </Link>
      </Page>
    );
  }
  const view = draftView(draft);
  return (
    <Page live>
      {crumbs}
      <SimpleHeader
        title={`${view.label}: ${view.target}`}
        answer={<AnswerLine tone={riskAnswerTone(view.risk)}>{view.why}</AnswerLine>}
      />
      <p className="muted">
        Waiting for your signature · expires {untilText(draft.expires_at, now)}
      </p>
      <section className="panel stack" aria-label="Drafted by an AI agent">
        <p className="flex items-center gap-2 text-sm font-medium text-foreground">
          <Glyph icon={Bot} />
          Drafted by the AI agent {draft.agent_id} · {ageText(draft.stored_at * 1000)}
        </p>
        <figure className="border-l-2 border-border pl-3">
          <figcaption className="cap">The agent's reason, not checked by RustIron</figcaption>
          <blockquote className="mt-1 text-sm text-foreground">{draft.reason}</blockquote>
        </figure>
        <p className="muted">
          The agent cannot make this change. Nothing happens unless you check the plan on your
          computer and sign it.
        </p>
      </section>
      <PlanFacts
        risk={view.risk}
        riskWhy={view.why}
        everyone={view.verb === "config_activate"}
        target={view.target}
        ifFails="Nothing is retried on its own; the operation record says what was done."
      />
      <section className="panel" aria-labelledby="draft-sign-title">
        <div className="panel-head">
          <h2 id="draft-sign-title" className="flex items-center gap-2">
            <Glyph icon={KeyRound} />
            Check it, then sign on your computer
          </h2>
          <CopyButton
            text={fill(REVIEW_AND_SIGN_STEPS)}
            label="Copy the check and signing commands"
          />
        </div>
        <CheckBeforeSigning />
        <div
          className="row"
          style={{ justifyContent: "space-between", flexWrap: "wrap", gap: 12, margin: "12px 0" }}
        >
          <span className="text-sm text-foreground">
            First, save the agent's exact plan on your computer.
          </span>
          <Button variant="outline" size="sm" onClick={() => downloadPlan(draft.plan)}>
            <Glyph icon={Download} />
            Download plan.json
          </Button>
        </div>
        <pre className="code signed-bytes">{fill(REVIEW_AND_SIGN_STEPS)}</pre>
        <div
          className="row"
          style={{ justifyContent: "space-between", flexWrap: "wrap", gap: 12, marginTop: 12 }}
        >
          <p className="muted">
            Then submit plan.json, grant.json, and grant.json.sig. The Console never holds or
            creates a signing key.
          </p>
          <Link className="btn primary sm" to="/plans/submit">
            Submit the signed files
            <Glyph icon={ArrowRight} />
          </Link>
        </div>
      </section>
      <QuietDetails title="Details" summary="plan, server, and fingerprint">
        <dl className="kv">
          <dt>Plan</dt>
          <dd className="mono">
            {view.verb || "unknown"} · {view.planId}
          </dd>
          <dt>Server</dt>
          <dd className="mono">{view.hostId}</dd>
          <dt>Plan fingerprint</dt>
          <dd className="mono">{draft.draft_id}</dd>
        </dl>
        <pre className="code signed-bytes">{draft.plan}</pre>
      </QuietDetails>
    </Page>
  );
}
