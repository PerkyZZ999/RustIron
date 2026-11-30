// W613 / W626 (P29 Slice 5 / P15): the Console's protected write requests.
// Never stores or creates signing keys. Item 94 (W825): the signed files are
// submitted on /plans/submit; other pages link there.
import { consoleRequest } from "./console-request";
import { Link } from "@/components/console/link";
import { ArrowRight, ChevronDown, KeyRound, ShieldCheck } from "lucide-react";

import { Glyph } from "./ui";

type WriteSession = {
  write_workflows_enabled: boolean;
  csrf_token: string | null;
};

async function fetchCsrfToken(): Promise<WriteSession | null> {
  const reply = await consoleRequest<WriteSession | null>("/api/write/session");
  return reply.ok ? reply.data : null;
}

type ProtectedReply<T> =
  | { ok: true; data: T }
  | { ok: false; code: string; outcomeUnknown: boolean };

/** Never rejects. `outcomeUnknown` is true when the request may have taken effect. */
export async function postProtectedJson<T>(
  path: string,
  payload: unknown,
): Promise<ProtectedReply<T>> {
  const session = await fetchCsrfToken();
  if (!session?.write_workflows_enabled || !session.csrf_token) {
    return { ok: false, code: "WRITE_WORKFLOWS_DISABLED", outcomeUnknown: false };
  }
  const reply = await consoleRequest<T | null>(path, {
    method: "POST",
    json: payload,
    headers: { "x-rustiron-csrf": session.csrf_token },
  });
  if (reply.status === null) {
    return { ok: false, code: "CONSOLE_UNREACHABLE", outcomeUnknown: true };
  }
  if (reply.ok && reply.data) return { ok: true, data: reply.data };
  const body = reply.data as { outcome?: { kind?: string } } | null;
  return {
    ok: false,
    code: (!reply.ok && reply.code) || `HTTP_${reply.status}`,
    outcomeUnknown: !body || body.outcome?.kind === "outcome_unknown",
  };
}

/** Owner answer 2 (W825): the signed files go to the guided submit flow. */
export function SubmitSignedFilesPanel() {
  return (
    <section className="panel" aria-labelledby="submit-signed-t">
      <div className="panel-head">
        <div className="row" style={{ gap: 8 }}>
          <Glyph icon={KeyRound} />
          <h2 id="submit-signed-t">Submit the signed files</h2>
        </div>
      </div>
      <div className="row" style={{ justifyContent: "space-between", flexWrap: "wrap", gap: 12 }}>
        <p className="muted">
          Signed it? Submit <span className="mono">plan.json</span>,{" "}
          <span className="mono">grant.json</span>, and <span className="mono">grant.json.sig</span>
          . The Console never holds or creates a signing key.
        </p>
        <Link className="btn primary sm" to="/plans/submit">
          Submit the signed files
          <Glyph icon={ArrowRight} />
        </Link>
      </div>
    </section>
  );
}

/** W859 (item 84): the closed "Submit signed … plan" disclosure with the guided submit panel. */
export function SubmitSignedDisclosure({ title }: { title: string }) {
  return (
    <details className="disclose">
      <summary>
        <Glyph icon={ShieldCheck} />
        <span>{title}</span>
        <Glyph icon={ChevronDown} className="chev" />
      </summary>
      <div className="d-body">
        <SubmitSignedFilesPanel />
      </div>
    </details>
  );
}
