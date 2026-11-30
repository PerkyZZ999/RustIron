// W890 (item 129): split from plan-workflow.tsx. The new-plan and review pages.
import { Button } from "@/components/ui/button";
import { useNavigate } from "@tanstack/react-router";
import { Link } from "@/components/console/link";
import { ArrowLeft, ArrowRight, KeyRound } from "lucide-react";
import { REVIEW_AND_SIGN_STEPS } from "./cli-commands";
import { CheckBeforeSigning, RiskWord, riskAnswerTone } from "@/components/console/plan-parts";
import { AnswerLine, QuietDetails, SimpleHeader } from "@/components/console/simple";
import { CopyButton, Crumbs, Glyph, Page, TableScroll } from "./ui";
import { SubmitSignedFilesPanel } from "./write-panel";
import { planActionList } from "./plan-draft";
import { MetaFacts, actionRisk, usePlanMeta } from "./plan-meta";
import { ActionInputs, PlanSteps, validateDraft } from "./plan-fields";

export function PlanNew() {
  const { draft, patchDraft, meta, siteId, hostname } = usePlanMeta();
  const { workersErr, quotaErr } = validateDraft(draft);
  const hasValidationError = Boolean(workersErr || quotaErr);

  return (
    <Page live>
      <Crumbs items={[{ href: "/operations", label: "Operations" }, { label: "New plan" }]} />
      <SimpleHeader
        title="New plan"
        answer={
          <AnswerLine tone="ok">
            Choose what to change. You check and sign every plan on your own computer before
            anything happens.
          </AnswerLine>
        }
      />
      <PlanSteps current={1} />
      <div className="grid g-main-side">
        <div className="stack">
          <fieldset className="panel">
            <div className="panel-head">
              <legend>
                <h2>What to change</h2>
              </legend>
            </div>
            <div className="grid g2 tight">
              {planActionList.map(([id, title, detail]) => (
                <label
                  key={id}
                  className={draft.action === id ? "radio-card selected" : "radio-card"}
                >
                  <input
                    type="radio"
                    name="plan-action"
                    className="sr-only"
                    value={id}
                    checked={draft.action === id}
                    onChange={() => patchDraft({ action: id })}
                  />
                  <span className="rc-dot" aria-hidden="true" />
                  <strong>{title}</strong>
                  <span className="cap">{detail}</span>
                  <RiskWord risk={actionRisk[id]} />
                </label>
              ))}
            </div>
          </fieldset>
          <ActionInputs
            draft={draft}
            siteId={siteId}
            patch={patchDraft}
            workersErr={workersErr}
            quotaErr={quotaErr}
          />
          <div className="row end">
            <Link className="btn" to="/operations">
              Cancel
            </Link>
            {hasValidationError ? (
              <Button variant="default" disabled>
                Continue to review
              </Button>
            ) : (
              <Link
                className="btn primary"
                to="/plans/new/review"
                onClick={() => patchDraft({ siteId, hostname })}
              >
                Continue to review
                <Glyph icon={ArrowRight} />
              </Link>
            )}
          </div>
          <Link className="radio-card" to="/plans/submit">
            <strong>Already signed a plan?</strong>
            <span className="cap">Submit plan.json, grant.json, and your signature</span>
          </Link>
        </div>
        <aside className="stack">
          <section className="panel">
            <div className="panel-head">
              <h2>What this plan does</h2>
            </div>
            <p className="muted" style={{ marginBottom: 12 }}>
              {meta.summary}
            </p>
            <MetaFacts meta={meta} />
          </section>
        </aside>
      </div>
    </Page>
  );
}

export function PlanReview() {
  const navigate = useNavigate();
  const { resetDraft, meta, hostId } = usePlanMeta();
  const signCmd = `${meta.cliCommand}\n${REVIEW_AND_SIGN_STEPS}`;

  return (
    <Page live>
      <Crumbs
        items={[
          { href: "/operations", label: "Operations" },
          { href: "/plans/new", label: "New plan" },
          { label: "Review & sign" },
        ]}
      />
      <SimpleHeader
        title={`${meta.title}: ${meta.targetLabel}`}
        answer={<AnswerLine tone={riskAnswerTone(meta.risk)}>{meta.summary}</AnswerLine>}
      />
      <PlanSteps current={2} />
      <div className="stack" style={{ maxWidth: 880 }}>
        <MetaFacts meta={meta} />
        <section className="panel" aria-labelledby="sign-title">
          <div className="panel-head">
            <div className="row" style={{ gap: 8 }}>
              <Glyph icon={KeyRound} />
              <h2 id="sign-title">Check it, then sign on your computer</h2>
            </div>
            <CopyButton text={signCmd} label="Copy the plan and signing commands" />
          </div>
          <CheckBeforeSigning />
          <p className="muted" style={{ margin: "12px 0 8px" }}>
            Run these on the computer that holds your signing key (server{" "}
            <span className="mono">{hostId}</span>), then submit the signed files below:
          </p>
          <pre className="code signed-bytes">{signCmd}</pre>
          <p className="cap" style={{ marginTop: 8 }}>
            The Console never holds or creates a signing key.
          </p>
        </section>
        <SubmitSignedFilesPanel />
        <QuietDetails
          title="Details"
          summary={`${meta.changes.length} settings · downtime and data · the draft plan`}
        >
          <div className="stack">
            <TableScroll label="Planned settings">
              <table className="data">
                <thead>
                  <tr>
                    <th scope="col">Setting</th>
                    <th scope="col">Value</th>
                  </tr>
                </thead>
                <tbody>
                  {meta.changes.map(([field, val]) => (
                    <tr key={field}>
                      <td>{field}</td>
                      <td className="mono">{val}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableScroll>
            <dl className="kv">
              <dt>Action</dt>
              <dd className="mono">{meta.verb}</dd>
              <dt>Downtime</dt>
              <dd>{meta.downtime}</dd>
              <dt>Data</dt>
              <dd>{meta.dataLoss}</dd>
              <dt>Uncertain outcome</dt>
              <dd>Never retried on its own; a blocked resource needs an explicit reconcile.</dd>
            </dl>
            <pre className="code signed-bytes">{JSON.stringify(meta.draftJson, null, 2)}</pre>
          </div>
        </QuietDetails>
        <div className="row" style={{ gap: 8 }}>
          <Link className="btn" to="/plans/new">
            <Glyph icon={ArrowLeft} />
            Edit inputs
          </Link>
          <Button
            variant="destructive"
            onClick={() => {
              resetDraft();
              void navigate({ to: "/plans/new" });
            }}
          >
            Discard draft
          </Button>
        </div>
      </div>
    </Page>
  );
}
