// v0.4 item 94 (owner-approved prototype W824, answers in W825): submit a
// signed plan in one guided flow. Add plan.json, grant.json, and the
// signature; the Console checks that the approval matches the plan; submit
// with retry keys made from the approval; then follow the change. The
// Console never holds a key and forwards the exact bytes (W613, D-090).
import { Link } from "@/components/console/link";
import { PlanFacts, RiskWord, riskAnswerTone } from "@/components/console/plan-parts";
import { AnswerLine, QuietDetails, SimpleHeader } from "@/components/console/simple";
import { Button } from "@/components/ui/button";
import {
  ArrowLeft,
  ArrowRight,
  Check,
  CircleAlert,
  CircleCheck,
  CircleHelp,
  FileCheck2,
  FileUp,
  RotateCcw,
  ShieldAlert,
} from "lucide-react";
import { type ChangeEvent, type DragEvent, useEffect, useState } from "react";

import { consoleRequest } from "./console-request";

import { useData } from "./data";
import { LeaveGuard } from "./leave-guard";
import { describeVerb } from "./plan-verbs";
import { Crumbs, Glyph, Page } from "./ui";
import type { PlanReviewSummary, WriteApplyResult } from "./write-backend";
import { postProtectedJson } from "./write-panel";

type Slot = "plan" | "grant" | "signature";
type Files = Record<Slot, { name: string; text: string } | null>;

const slots: { slot: Slot; file: string; what: string; accept: string }[] = [
  {
    slot: "plan",
    file: "plan.json",
    what: "The plan you made with rustiron plan create",
    accept: ".json,application/json",
  },
  {
    slot: "grant",
    file: "grant.json",
    what: "The approval for that plan",
    accept: ".json,application/json",
  },
  {
    slot: "signature",
    file: "grant.json.sig",
    what: "Your signature of grant.json",
    accept: ".sig,text/plain",
  },
];

/** A dropped file goes to the slot its name says; anything else is the plan. */
export function slotForName(name: string): Slot {
  if (name.endsWith(".sig")) return "signature";
  return name.includes("grant") ? "grant" : "plan";
}

/** The Console's check, in plain words. `null` means the approval matches. */
export function refusalOf(
  summary: PlanReviewSummary,
): { title: string; fix: string; code: string } | null {
  if (!summary.digest_matches) {
    return {
      title:
        "The approval was signed for a different plan: its plan fingerprint does not match plan.json.",
      fix: "Make sure plan.json and grant.json come from the same run, sign grant.json again, and add the files again.",
      code: "DIGEST_MISMATCH",
    };
  }
  if (summary.stale) {
    return {
      title: "The approval is not valid now: it has expired or is not valid yet.",
      fix: "Make a new plan with a new time window, sign it, and add the files again.",
      code: "GRANT_STALE",
    };
  }
  return null;
}

/**
 * Retry keys from the approval itself: the same signed files always get the
 * same keys, so sending them again can never start the change twice.
 */
export function retryKeys(grantSha256: string) {
  const stem = grantSha256
    .replace(/^sha256:/, "")
    .replace(/[^a-f0-9]/g, "")
    .slice(0, 24);
  return { operationId: `op_g${stem}`, idempotencyKey: `idem_g${stem}` };
}

type Reply = { error?: string | null; state?: string | null; replay?: boolean };

export type Result =
  | { kind: "started"; operationId: string; state: string | null; replay: boolean }
  | { kind: "refused"; operationId: string | null; code: string }
  | { kind: "not_sent"; reason: string }
  | { kind: "unknown"; operationId: string; code: string };

/** Never claims success without a correlated executor reply (W682, W687). */
export function resultOf(
  res: { ok: true; data: WriteApplyResult } | { ok: false; code: string; outcomeUnknown: boolean },
  operationId: string,
): Result {
  if (!res.ok) {
    return res.outcomeUnknown
      ? { kind: "unknown", operationId, code: res.code }
      : { kind: "refused", operationId: null, code: res.code };
  }
  const outcome = res.data.outcome as { kind?: string; reason?: string; reply?: Reply } | null;
  if (outcome?.kind === "not_sent")
    return { kind: "not_sent", reason: outcome.reason ?? "unavailable" };
  if (outcome?.kind !== "executor_reply" || !outcome.reply) {
    return { kind: "unknown", operationId, code: "OUTCOME_UNKNOWN" };
  }
  if (outcome.reply.error) return { kind: "refused", operationId, code: outcome.reply.error };
  return {
    kind: "started",
    operationId,
    state: outcome.reply.state ?? null,
    replay: outcome.reply.replay === true,
  };
}

const steps = ["Add the files", "Check", "Submit"] as const;

function useSubmitFlow() {
  const data = useData();
  const [files, setFiles] = useState<Files>({ plan: null, grant: null, signature: null });
  const [step, setStep] = useState(0);
  const [busy, setBusy] = useState(false);
  const [summary, setSummary] = useState<PlanReviewSummary | null>(null);
  const [checkError, setCheckError] = useState<string | null>(null);
  const [result, setResult] = useState<Result | null>(null);

  const restart = () => {
    setFiles({ plan: null, grant: null, signature: null });
    setStep(0);
    setSummary(null);
    setCheckError(null);
    setResult(null);
  };
  // W977: a file that cannot be read empties its slot, so an earlier file is never sent in its place.
  const load = (slot: Slot, file: File) =>
    void file.text().then(
      (text) => setFiles((cur) => ({ ...cur, [slot]: { name: file.name, text } })),
      () => setFiles((cur) => ({ ...cur, [slot]: null })),
    );

  async function check() {
    if (!files.plan || !files.grant) return;
    setBusy(true);
    try {
      const res = await postProtectedJson<PlanReviewSummary>("/api/write/plan/review", {
        plan_json: files.plan.text,
        grant_json: files.grant.text,
      });
      setSummary(res.ok ? res.data : null);
      setCheckError(res.ok ? null : res.code);
      setStep(1);
    } finally {
      setBusy(false);
    }
  }

  async function submit() {
    if (!summary || !files.plan || !files.grant || !files.signature) return;
    const keys = retryKeys(summary.grant_sha256);
    setBusy(true);
    try {
      const res = await postProtectedJson<WriteApplyResult>("/api/write/plan/apply", {
        operation_id: keys.operationId,
        idempotency_key: keys.idempotencyKey,
        plan_json: files.plan.text,
        grant_json: files.grant.text,
        signature_text: files.signature.text,
      });
      setResult(resultOf(res, keys.operationId));
      void data.refresh();
    } finally {
      setBusy(false);
    }
  }

  return {
    enabled: data.backend?.write_workflows_enabled === true,
    files,
    ready: Boolean(files.plan && files.grant && files.signature),
    step,
    setStep,
    busy,
    summary,
    checkError,
    result,
    restart,
    load,
    check,
    submit,
  };
}

export function PlanSubmit() {
  const flow = useSubmitFlow();
  const { summary, step } = flow;
  const verb = summary ? describeVerb(summary.verb) : null;
  const refusal = summary ? refusalOf(summary) : null;

  if (flow.result && summary && verb) {
    return (
      <ResultView
        result={flow.result}
        label={`${verb.label} · ${summary.site_ids.join(", ") || summary.plan_id}`}
        busy={flow.busy}
        onRetry={() => void flow.submit()}
        onAnother={flow.restart}
      />
    );
  }

  const dirty = Object.values(flow.files).some(Boolean);
  return (
    <Page live>
      <LeaveGuard dirty={dirty} />
      <SubmitHeader enabled={flow.enabled} />
      <Stepper step={step} />
      <div className="stack" style={{ maxWidth: 880 }}>
        {step === 0 ? <FilesStep files={flow.files} onLoad={flow.load} /> : null}
        {step === 1 ? (
          <CheckStep summary={summary} refusal={refusal} checkError={flow.checkError} verb={verb} />
        ) : null}
        {step === 2 && summary && verb ? <StartStep summary={summary} verb={verb} /> : null}
        <StepButtons flow={flow} stopped={Boolean(refusal || flow.checkError)} />
      </div>
    </Page>
  );
}

function SubmitHeader({ enabled }: { enabled: boolean }) {
  return (
    <>
      <Crumbs
        items={[
          { href: "/operations", label: "Operations" },
          { href: "/plans/new", label: "New plan" },
          { label: "Submit a signed plan" },
        ]}
      />
      <SimpleHeader
        title="Submit a signed plan"
        answer={
          <AnswerLine tone="ok">
            Add the three files you made on your computer. The server checks them before anything
            changes.
          </AnswerLine>
        }
      />
      {enabled ? null : (
        <div className="attention" role="note">
          <Glyph icon={CircleHelp} />
          <div className="att-body">
            <strong>Submitting from the Console is off on this server.</strong> Submit the signed
            files on the server with <span className="mono">rustiron plan apply-file</span>, or ask
            the server's owner to turn on signed submission for the Console.
          </div>
        </div>
      )}
    </>
  );
}

function Stepper({ step }: { step: number }) {
  return (
    <ol className="steps" aria-label="Progress">
      {steps.map((label, index) => {
        const cls = index < step ? "done" : index === step ? "cur" : undefined;
        return (
          <li key={label} className={cls} aria-current={cls === "cur" ? "step" : undefined}>
            <span className="n">{index < step ? <Glyph icon={Check} /> : index + 1}</span>
            {label}
          </li>
        );
      })}
    </ol>
  );
}

function StartStep({
  summary,
  verb,
}: {
  summary: PlanReviewSummary;
  verb: ReturnType<typeof describeVerb>;
}) {
  const keys = retryKeys(summary.grant_sha256);
  return (
    <section className="panel" aria-labelledby="go-title">
      <div className="panel-head">
        <h2 id="go-title">Start this change?</h2>
      </div>
      <p className="flex flex-wrap items-center gap-2 text-sm text-foreground">
        {verb.label} · {summary.site_ids.join(", ") || "this server"} <RiskWord risk={verb.risk} />
      </p>
      <p className="muted" style={{ margin: "8px 0 12px" }}>
        The server checks your signature, starts the change, and keeps a record you can follow.
        Nothing is retried on its own.
      </p>
      <QuietDetails title="Retry keys">
        <p className="muted" style={{ marginBottom: 8 }}>
          Made from your signed approval. Sending the same files again uses the same keys, so the
          change can never start twice.
        </p>
        <dl className="kv">
          <dt>Operation</dt>
          <dd className="mono">{keys.operationId}</dd>
          <dt>Retry key</dt>
          <dd className="mono">{keys.idempotencyKey}</dd>
        </dl>
      </QuietDetails>
    </section>
  );
}

function StepButtons({
  flow,
  stopped,
}: {
  flow: ReturnType<typeof useSubmitFlow>;
  stopped: boolean;
}) {
  const { step, busy } = flow;
  const next =
    step === 0 ? (
      <Button disabled={!flow.enabled || !flow.ready || busy} onClick={() => void flow.check()}>
        {busy ? "Checking…" : "Check the files"}
        <Glyph icon={ArrowRight} />
      </Button>
    ) : step === 2 ? (
      <Button disabled={busy} onClick={() => void flow.submit()}>
        {busy ? "Submitting…" : "Submit and start"}
        <Glyph icon={ArrowRight} />
      </Button>
    ) : stopped ? (
      <Button variant="outline" onClick={flow.restart}>
        <Glyph icon={RotateCcw} />
        Add the files again
      </Button>
    ) : (
      <Button onClick={() => flow.setStep(2)}>
        Continue
        <Glyph icon={ArrowRight} />
      </Button>
    );
  return (
    <div className="row" style={{ justifyContent: "space-between" }}>
      <Button variant="ghost" disabled={step === 0 || busy} onClick={() => flow.setStep(step - 1)}>
        <Glyph icon={ArrowLeft} />
        Back
      </Button>
      {next}
    </div>
  );
}

function FilesStep({ files, onLoad }: { files: Files; onLoad: (slot: Slot, file: File) => void }) {
  const [over, setOver] = useState(false);
  const drop = (event: DragEvent) => {
    event.preventDefault();
    setOver(false);
    for (const file of event.dataTransfer.files) onLoad(slotForName(file.name), file);
  };
  return (
    // oxlint-disable-next-line jsx-a11y/no-noninteractive-element-interactions -- dropping is a shortcut; each file has its own "Choose file"
    <section
      className={over ? "panel ring-2 ring-focus" : "panel"}
      aria-labelledby="files-title"
      onDragOver={(e) => {
        e.preventDefault();
        setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={drop}
    >
      <div className="panel-head">
        <h2 id="files-title">Add the signed files</h2>
      </div>
      <ul className="divide-y divide-border">
        {slots.map(({ slot, file, what, accept }) => {
          const loaded = files[slot];
          const id = `submit-${slot}`;
          return (
            <li key={slot} className="flex items-center gap-3 py-3">
              <Glyph icon={loaded ? FileCheck2 : FileUp} />
              <div className="min-w-0 flex-1">
                <p className="mono text-sm text-foreground">{file}</p>
                <p className="truncate text-xs text-muted-foreground">
                  {loaded
                    ? `Added: ${loaded.name} · ${loaded.text.length.toLocaleString()} bytes`
                    : what}
                </p>
              </div>
              <label
                htmlFor={id}
                className={loaded ? "btn quiet sm" : "btn sm"}
                style={{ cursor: "pointer" }}
              >
                {loaded ? "Replace" : "Choose file"}
                <span className="sr-only"> {file}</span>
                <input
                  id={id}
                  type="file"
                  accept={accept}
                  className="sr-only"
                  onChange={(e: ChangeEvent<HTMLInputElement>) => {
                    const chosen = e.target.files?.[0];
                    if (chosen) onLoad(slot, chosen);
                    e.target.value = "";
                  }}
                />
              </label>
            </li>
          );
        })}
      </ul>
      <p className="cap" style={{ marginTop: 8 }}>
        You can also drop all three files here at once. The files stay in this browser tab until you
        submit; the Console never sees your key.
      </p>
    </section>
  );
}

function CheckStep({
  summary,
  refusal,
  checkError,
  verb,
}: {
  summary: PlanReviewSummary | null;
  refusal: ReturnType<typeof refusalOf>;
  checkError: string | null;
  verb: ReturnType<typeof describeVerb> | null;
}) {
  if (checkError || !summary || !verb) {
    return (
      <Refused
        title="These files are not a plan and its approval that the Console can read."
        fix="Add plan.json and grant.json exactly as rustiron plan create and your signing step wrote them."
        code={checkError ?? "INVALID_PLAN_OR_GRANT"}
      />
    );
  }
  if (refusal) return <Refused {...refusal} />;
  const target = summary.site_ids.join(", ") || "this server";
  return (
    <div className="stack">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2 rounded-panel border border-success/35 bg-success-surface px-5 py-4">
        <CircleCheck aria-hidden="true" className="size-5 shrink-0 text-success" />
        <p className="min-w-0 flex-1 text-sm text-foreground">
          <span className="font-medium">The approval matches this plan.</span> The server checks
          your signature when you submit. Nothing has changed yet.
        </p>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <h2 className="text-lg font-semibold text-foreground">
          {verb.label}: {target}
        </h2>
        <RiskWord risk={verb.risk} />
      </div>
      <AnswerLine tone={riskAnswerTone(verb.risk)}>{verb.why}</AnswerLine>
      {summary.global_ols_impact ? (
        <p className="flex items-start gap-2 rounded-control border border-warning/35 bg-warning-surface px-3 py-2 text-sm text-foreground">
          <ShieldAlert aria-hidden="true" className="mt-0.5 size-4 shrink-0 text-warning" />
          <span>
            High risk: this reaches every website on the server. Submit it when a short reload is
            fine.
          </span>
        </p>
      ) : null}
      <PlanFacts
        risk={verb.risk}
        riskWhy={verb.why}
        everyone={summary.global_ols_impact}
        target={target}
        ifFails="Nothing is retried on its own; the operation record says what was done."
      />
      <QuietDetails title="Details" summary="plan, server, and fingerprints">
        <dl className="kv">
          <dt>Plan</dt>
          <dd className="mono">
            {summary.verb} · {summary.plan_id}
          </dd>
          <dt>Server</dt>
          <dd className="mono">
            {summary.host_id} · {summary.host_epoch}
          </dd>
          <dt>Plan fingerprint</dt>
          <dd className="mono">{summary.plan_digest}</dd>
          <dt>Approval fingerprint</dt>
          <dd className="mono">{summary.grant_sha256}</dd>
        </dl>
      </QuietDetails>
    </div>
  );
}

function Refused({ title, fix, code }: { title: string; fix: string; code: string }) {
  return (
    <div
      role="alert"
      className="flex gap-3 rounded-panel border border-destructive/35 bg-error-surface p-5"
    >
      <CircleAlert aria-hidden="true" className="mt-0.5 size-5 shrink-0 text-destructive" />
      <div className="flex flex-col gap-2 text-sm">
        <p className="font-medium text-foreground">
          The Console refused these files. Nothing changed.
        </p>
        <p className="text-foreground">{title}</p>
        <p className="text-muted-foreground">{fix}</p>
        <p className="mono text-xs text-muted-foreground">{code}</p>
      </div>
    </div>
  );
}

/** The status read's answer when the journal has no such operation. */
const NO_RECORD = "no_record";
const FOLLOW_MS = 300_000;
const POLL_MS = 2_000;

type StatusValue = { operation_id?: unknown; state?: unknown };

/** One read of the executor's recorded state; null when the read proves nothing. */
async function readRecordedState(operationId: string): Promise<string | null> {
  const reply = await consoleRequest<{ data?: { value?: StatusValue } }>(
    `/api/coordinator/operations/${encodeURIComponent(operationId)}`,
  );
  if (!reply.ok) return reply.code === "NOT_FOUND" ? NO_RECORD : null;
  const value = reply.data?.data?.value;
  return value?.operation_id === operationId && typeof value.state === "string"
    ? value.state
    : null;
}

/** A state past `intent`: the executor finished or stopped with the change. */
const settled = (read: string | null) => read !== null && read !== "intent" && read !== NO_RECORD;

/**
 * Item 181, as the CLI does (W251): when the reply took too long, read the
 * recorded state every 2 s for up to 5 minutes, until it leaves `intent`.
 * A refusal that named an operation is read once.
 */
function useRecordedState(result: Result): string | null {
  const operationId =
    result.kind === "unknown" || result.kind === "refused" ? result.operationId : null;
  const follow = result.kind === "unknown";
  const [state, setState] = useState<string | null>(null);
  useEffect(() => {
    if (!operationId) return undefined;
    let stopped = false;
    const until = Date.now() + (follow ? FOLLOW_MS : 0);
    void (async () => {
      for (;;) {
        const read = await readRecordedState(operationId);
        if (stopped) return;
        if (read !== null) setState(read);
        if (settled(read) || Date.now() + POLL_MS > until) return;
        await new Promise((done) => setTimeout(done, POLL_MS));
        if (stopped) return;
      }
    })();
    return () => {
      stopped = true;
    };
  }, [operationId, follow]);
  return state;
}

type Wording = {
  title: string;
  tone: "ok" | "warn" | "err";
  answer: string;
  body: string;
  follow: string | null;
  retry: boolean;
};

/** What the page says for each answer; never claims more than the reply proves. */
export function resultWording(
  result: Result,
  label: string,
  recorded: string | null = null,
): Wording {
  if (result.kind === "unknown" && recorded !== null && recorded !== NO_RECORD) {
    return recordedWording(result.operationId, label, recorded);
  }
  if (result.kind === "started") {
    const state = result.state ? ` · ${result.state.replaceAll("_", " ")}` : "";
    return {
      title: result.replay ? "Already submitted" : "Change started",
      tone: "ok",
      answer: result.replay
        ? "The server already had these signed files; nothing started twice."
        : "The server accepted your signature and started the change.",
      body: `${label} · operation ${result.operationId}${state}`,
      follow: result.operationId,
      retry: false,
    };
  }
  if (result.kind === "refused") return refusedWording(result, label, recorded);
  if (result.kind === "not_sent") {
    return {
      title: "Not sent",
      tone: "warn",
      answer: "The server did not take the files, so nothing changed.",
      body: `${label} · ${result.reason.replaceAll("_", " ")}. Ask again in a moment: the same keys are used, so it can never start twice.`,
      follow: null,
      retry: true,
    };
  }
  return {
    title: "No answer from the server",
    tone: "warn",
    answer: "We can't tell yet whether the change started.",
    body: `${label} · ${result.code}. This page reads the server's record every 2 seconds for 5 minutes. Don't make a new plan for this change. Ask again: the same files go with the same retry keys, so the server either starts the change once or says it already did.`,
    follow: null,
    retry: true,
  };
}

function refusedWording(
  result: Extract<Result, { kind: "refused" }>,
  label: string,
  recorded: string | null,
): Wording {
  const noRecord = recorded === NO_RECORD;
  let answer = "Open the operation to see whether anything was done.";
  if (!result.operationId)
    answer = "The Console stopped the files before the server; nothing changed.";
  else if (noRecord) answer = "The server has no record of this operation, so nothing changed.";
  return {
    title: "The server refused the change",
    tone: "err",
    answer,
    body: `${label} · ${result.code}`,
    follow: noRecord ? null : result.operationId,
    retry: false,
  };
}

/** Item 181: the reply took too long, but the executor's record answers. */
function recordedWording(operationId: string, label: string, recorded: string): Wording {
  const running = recorded === "intent";
  const words = running ? "running" : recorded.replaceAll("_", " ");
  return {
    title: `Recorded: ${words}`,
    tone: recorded === "succeeded" ? "ok" : "warn",
    answer: running
      ? "The reply took too long, but the server recorded the change and is still working on it."
      : `The reply took too long, but the server's record says the change is ${words}.`,
    body: `${label} · operation ${operationId}${running ? " · this page checks again every 2 seconds" : ""}`,
    follow: operationId,
    retry: false,
  };
}

function ResultView({
  result,
  label,
  busy,
  onRetry,
  onAnother,
}: {
  result: Result;
  label: string;
  busy: boolean;
  onRetry: () => void;
  onAnother: () => void;
}) {
  const view = resultWording(result, label, useRecordedState(result));
  return (
    <Page live>
      <Crumbs
        items={[{ href: "/operations", label: "Operations" }, { label: "Submit a signed plan" }]}
      />
      <SimpleHeader
        title={view.title}
        answer={<AnswerLine tone={view.tone}>{view.answer}</AnswerLine>}
      />
      <section className="panel" role={view.tone === "ok" ? "status" : "alert"}>
        <p className="text-sm text-foreground">{view.body}</p>
      </section>
      <div className="row" style={{ gap: 8 }}>
        {view.retry ? (
          <Button disabled={busy} onClick={onRetry}>
            <Glyph icon={RotateCcw} />
            {busy ? "Asking…" : "Ask the server again"}
          </Button>
        ) : null}
        {view.follow ? (
          <Link
            className="btn primary"
            to="/operations/$operationId"
            params={{ operationId: view.follow }}
          >
            Follow the change
            <Glyph icon={ArrowRight} />
          </Link>
        ) : null}
        <Button variant="outline" onClick={onAnother}>
          Submit another plan
        </Button>
      </div>
    </Page>
  );
}
