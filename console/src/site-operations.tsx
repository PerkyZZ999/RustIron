// W890 (item 129): split from site-pages.tsx. A site's operations.
import { Link } from "@/components/console/link";
import { CircleAlert, CircleCheck, CircleX } from "lucide-react";
import { useState } from "react";
import { useData } from "./data";
import { type OperationRow, type Site } from "./fixture";
import { Glyph, TableScroll } from "./ui";
import { matchesOutcome } from "./page-parts";
import { SiteSection, detailedSiteId } from "./site-overview";

type SiteOperationRow = {
  title: string;
  id: string;
  outcome: string;
  kind: "err" | "ok" | "warn" | "muted" | "info";
  icon: typeof CircleAlert;
  scope: string;
  started: string;
  duration: string;
  plan: string;
  linked: boolean;
};

const shopOperations: SiteOperationRow[] = [
  {
    title: "Config activation · gen 42",
    id: "op_7Q2KX9",
    outcome: "Needs attention",
    kind: "err",
    icon: CircleAlert,
    scope: "This site + global OLS reload",
    started: "24 Oct, 16:06",
    duration: "1 m 12 s",
    plan: "plan_3HV8RA",
    linked: true,
  },
  {
    title: "Config activation · gen 42",
    id: "—",
    outcome: "Rejected",
    kind: "muted",
    icon: CircleX,
    scope: "This site",
    started: "24 Oct, 15:58",
    duration: "—",
    plan: "Grant expired before admission; no effects",
    linked: false,
  },
  {
    title: "Backup capture",
    id: "op_9JW3LE",
    outcome: "Succeeded",
    kind: "ok",
    icon: CircleCheck,
    scope: "This site",
    started: "23 Oct, 02:00",
    duration: "6 m 41 s",
    plan: "plan_8TT2MK",
    linked: false,
  },
  {
    title: "Config activation · gen 41",
    id: "op_4MN2P1",
    outcome: "Succeeded",
    kind: "ok",
    icon: CircleCheck,
    scope: "This site + global OLS reload",
    started: "22 Oct, 14:01",
    duration: "48 s",
    plan: "plan_5DG7NV",
    linked: false,
  },
  {
    title: "Config activation · gen 41",
    id: "op_2KK9QP",
    outcome: "Failed, compensated",
    kind: "warn",
    icon: CircleCheck,
    scope: "This site + global OLS reload",
    started: "22 Oct, 13:40",
    duration: "1 m 30 s",
    plan: "plan_5DG7NV",
    linked: false,
  },
  {
    title: "Site provision",
    id: "op_1AA0RS",
    outcome: "Succeeded",
    kind: "ok",
    icon: CircleCheck,
    scope: "This site",
    started: "2 Oct, 10:15",
    duration: "3 m 05 s",
    plan: "plan_0FQ4HB",
    linked: false,
  },
];

function siteOperations(site: Site, operations: OperationRow[]): SiteOperationRow[] {
  if (site.id === detailedSiteId) return shopOperations;
  return operations
    .filter((row) => row.resources.includes(site.domain) || row.resources.split(" ")[0] === site.id)
    .map((row) => ({
      title: row.action,
      id: row.id,
      outcome: row.outcome,
      kind: row.kind,
      icon: row.icon,
      scope: row.resources.includes("global")
        ? "This site + global OLS reload"
        : row.resources.includes("sandbox")
          ? "This site · restore sandbox"
          : "This site",
      started: row.started,
      duration: row.duration,
      plan: "—",
      linked: row.linked,
    }));
}

const siteOperationStates = [
  "All states",
  "Needs attention",
  "Succeeded",
  "Failed",
  "Failed, compensated",
  "Rejected",
];

const siteOperationActions = [
  "All actions",
  "Config activation",
  "Backup capture",
  "Restore probe",
  "Site provision",
];

export function SiteOperations({ siteId }: { siteId: string }) {
  const data = useData();
  const [state, setState] = useState("All states");
  const [action, setAction] = useState("All actions");
  return (
    <SiteSection siteId={siteId} tab="Operations">
      {(current) => {
        const all = siteOperations(current, data.operations);
        const rows = all.filter(
          (row) =>
            (state === "All states" || matchesOutcome(row.outcome, state)) &&
            (action === "All actions" || row.title.startsWith(action)),
        );
        return (
          <section className="panel flush" aria-label={`Operations for ${current.domain}`}>
            <div className="toolbar">
              <label className="field">
                State
                <select
                  className="input"
                  value={state}
                  onChange={(event) => setState(event.target.value)}
                >
                  {siteOperationStates.map((option) => (
                    <option key={option}>{option}</option>
                  ))}
                </select>
              </label>
              <label className="field">
                Action
                <select
                  className="input"
                  value={action}
                  onChange={(event) => setAction(event.target.value)}
                >
                  {siteOperationActions.map((option) => (
                    <option key={option}>{option}</option>
                  ))}
                </select>
              </label>
              <span className="muted toolbar-end" style={{ fontSize: 13 }}>
                Includes operations with host-wide effects on this site
              </span>
            </div>
            <TableScroll label="Site operations">
              <table className="data">
                <thead>
                  <tr>
                    <th scope="col">Operation</th>
                    <th scope="col">Outcome</th>
                    <th scope="col">Scope</th>
                    <th scope="col">Started (UTC)</th>
                    <th scope="col" className="num">
                      Duration
                    </th>
                    <th scope="col">Plan</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((row) => (
                    <tr key={`${row.id}-${row.started}`}>
                      <td className="primary-cell">
                        {row.linked ? (
                          <Link to="/operations/$operationId" params={{ operationId: row.id }}>
                            {row.title}
                          </Link>
                        ) : (
                          <strong>{row.title}</strong>
                        )}
                        <small className="mono">{row.id}</small>
                      </td>
                      <td>
                        <span className={`state ${row.kind}`}>
                          <Glyph icon={row.icon} />
                          {row.outcome}
                        </span>
                      </td>
                      <td>{row.scope}</td>
                      <td className="tnum">{row.started}</td>
                      <td className={row.duration === "—" ? "num muted" : "num"}>{row.duration}</td>
                      <td>
                        {row.plan === "plan_3HV8RA" ? (
                          <Link className="mono" to="/plans/$planId" params={{ planId: row.plan }}>
                            {row.plan}
                          </Link>
                        ) : row.plan.startsWith("plan_") ? (
                          <span className="mono">{row.plan}</span>
                        ) : (
                          <span className="cap">{row.plan}</span>
                        )}
                      </td>
                    </tr>
                  ))}
                  {rows.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="muted">
                        No operation for this site matches these filters.
                      </td>
                    </tr>
                  ) : null}
                </tbody>
              </table>
            </TableScroll>
            <div className="pager">
              <span>
                {rows.length} of {all.length}
              </span>
              <span>Failed, compensated: only the predefined compensation was verified</span>
            </div>
          </section>
        );
      }}
    </SiteSection>
  );
}
