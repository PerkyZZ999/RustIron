// W890 (item 129): split from site-pages.tsx. A site's configuration.
import { ChevronDown, FileCode, CircleCheck, CircleDashed, TriangleAlert } from "lucide-react";
import { type ReactNode, useState } from "react";
import { type Site } from "./fixture";
import { Glyph, TableScroll } from "./ui";
import { SiteSection, detailedSiteId, ownershipLabel } from "./site-overview";

type Comparison = { label: string; kind: "ok" | "warn" | "unknown" };

const comparisonIcon = { ok: CircleCheck, warn: TriangleAlert, unknown: CircleDashed } as const;

function shopSettings(generation: 41 | 42): [string, ReactNode, ReactNode, Comparison][] {
  const same: Comparison = { label: "Matches", kind: "ok" };
  return [
    ["Hostname", <code key="m">shop.lab.test</code>, <code key="o">shop.lab.test</code>, same],
    ["Runtime profile", "wordpress-lsphp84 · rev 3", "lsphp84 · 8.4.13", same],
    [
      "Rewrite recipe",
      "wordpress-pretty-permalinks · v2",
      "wordpress-pretty-permalinks · v2",
      same,
    ],
    ["Cache recipe", "none", "LSCache rule block present", { label: "Drift", kind: "warn" }],
    generation === 41
      ? ["PHP worker limit", "6", "6", same]
      : ["PHP worker limit", "8", "6 or 8", { label: "Activation uncertain", kind: "unknown" }],
    [
      "Document root",
      <>
        <code>site_8KD2QW/public</code> (derived)
      </>,
      <code key="o">/srv/sites/site_8KD2QW/public</code>,
      same,
    ],
    [
      "TLS certificate",
      "Host ACME account",
      <span key="o" className="muted">
        Not readable by observer
      </span>,
      { label: "Not checked", kind: "unknown" },
    ],
  ];
}

function ShopConfiguration() {
  const [generation, setGeneration] = useState<41 | 42>(41);
  return (
    <div className="grid g-main-side">
      <div className="stack">
        <section className="panel flush" aria-labelledby="cfg-t">
          <div className="panel-head">
            <div>
              <h2 id="cfg-t">Managed settings</h2>
              <p className="cap">
                Generation 41 is the last verified generation · generation 42 activation is
                uncertain
              </p>
            </div>
            <div className="seg" role="group" aria-label="Generation">
              {([41, 42] as const).map((value) => (
                <button
                  key={value}
                  type="button"
                  aria-pressed={generation === value}
                  onClick={() => setGeneration(value)}
                >
                  {value} · {value === 41 ? "verified" : "uncertain"}
                </button>
              ))}
            </div>
          </div>
          <TableScroll label="Site settings">
            <table className="data">
              <thead>
                <tr>
                  <th scope="col">Setting</th>
                  <th scope="col">Managed value</th>
                  <th scope="col">Observed on host</th>
                  <th scope="col">Comparison</th>
                </tr>
              </thead>
              <tbody>
                {shopSettings(generation).map(([name, managed, observed, comparison]) => (
                  <tr key={name}>
                    <td>{name}</td>
                    <td>{managed}</td>
                    <td>{observed}</td>
                    <td>
                      <span className={`state ${comparison.kind}`}>
                        <Glyph icon={comparisonIcon[comparison.kind]} />
                        {comparison.label}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableScroll>
          <div className="pager">
            <span>Observed 16:41 UTC · 7 settings</span>
            <span>Schema: site-settings v1</span>
          </div>
        </section>
        <section className="panel">
          <div className="panel-head">
            <h2>Drift: cache recipe</h2>
            <span className="pill warn">Explanation only</span>
          </div>
          <p>
            The owned include for this site contains an LSCache rule block that no managed
            generation rendered. It was absent at the 16:03 pre-activation check and first observed
            at 16:05. Its source is unknown.
          </p>
          <p className="muted" style={{ marginTop: 8 }}>
            Rustiron does not repair drift automatically. To keep it, adopt it in a reviewed plan;
            to remove it, activate a reviewed configuration that renders the managed value.
          </p>
          <details className="disclose" style={{ marginTop: 12 }}>
            <summary>
              <Glyph icon={FileCode} />
              <span>Observed difference (redacted)</span>
              <Glyph icon={ChevronDown} className="chev" />
            </summary>
            <div className="d-body">
              <pre className="code">
                {`--- rendered  generation 41
+++ observed  16:05 UTC
@@ context /srv/sites/site_8KD2QW (include)
 rewrite  {
   enable 1
   autoLoadHtaccess 1
 }
+module cache {
+  ls_enabled 1
+  checkPrivateCache 1
+}`}
              </pre>
            </div>
          </details>
        </section>
      </div>
      <ShopConfigurationAside />
    </div>
  );
}

/** The fixture shop's configuration scope, change path, and generation history. */
function ShopConfigurationAside() {
  return (
    <aside className="stack">
      <section className="panel">
        <div className="panel-head">
          <h2>Configuration scope</h2>
        </div>
        <dl className="kv">
          <dt>Owned include</dt>
          <dd>
            <code>conf/rustiron/sites/site_8KD2QW.conf</code>
          </dd>
          <dt>Parent config</dt>
          <dd>Adopted at bootstrap · not edited per site</dd>
          <dt>Global effect</dt>
          <dd>
            Every activation gracefully restarts OpenLiteSpeed and probes all 8 registered sites
          </dd>
          <dt>Last verified</dt>
          <dd>Generation 41 · Tue 14:02 UTC</dd>
        </dl>
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Changing configuration</h2>
        </div>
        <p className="muted">
          The read-only console shows configuration and drift. Changes are made through a reviewed,
          separately approved plan.
        </p>
        <p className="cap" style={{ marginTop: 8 }}>
          Blocked until op_7Q2KX9 is resolved.
        </p>
      </section>
      <section className="panel">
        <div className="panel-head">
          <h2>Generation history</h2>
        </div>
        <ul className="list">
          {(
            [
              ["42 · PHP worker limit 6 → 8", "op_7Q2KX9 · uncertain", "Today"],
              ["41 · rewrite recipe v1 → v2", "op_4MN2P1 · verified", "Tue"],
              ["40 · initial generation", "op_1AA0RS · verified", "2 Oct"],
            ] as const
          ).map(([title, detail, when]) => (
            <li key={title}>
              <span className="grow">
                <span className="t">{title}</span>
                <span className="s">{detail}</span>
              </span>
              <span className="r">{when}</span>
            </li>
          ))}
        </ul>
      </section>
    </aside>
  );
}

function ObservedSiteFacts({ site }: { site: Site }) {
  const journal = site.journal;
  const rows: [string, string][] = [
    ["Hostname", site.domain],
    ["Serving", site.serving],
    ["Ownership", ownershipLabel(site.ownership)],
    ["Runtime", site.runtime],
    ["HTTP", site.http],
    ...(journal
      ? ([
          ["Page cache", journal.pageCache],
          ["Disk quota limit", journal.quotaLimit],
          ["Disk quota usage", journal.quotaUsage],
          ...(journal.adoption
            ? [["Re-adoption", `${journal.adoption.operationId} · ${journal.adoption.evidence}`]]
            : []),
        ] as [string, string][])
      : []),
  ];
  return (
    <section className="panel flush">
      <TableScroll label="Site facts in this observation">
        <table className="data">
          <thead>
            <tr>
              <th scope="col">Fact</th>
              <th scope="col">In this observation</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(([name, value]) => (
              <tr key={name}>
                <th scope="row">{name}</th>
                <td translate={name === "Hostname" ? "no" : undefined}>{value}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableScroll>
      <p className="cap" style={{ marginTop: 12 }}>
        Managed OLS and PHP settings are not in this observation. The console does not invent a
        match.
      </p>
    </section>
  );
}

export function SiteConfiguration({ siteId }: { siteId: string }) {
  return (
    <SiteSection siteId={siteId} tab="Configuration">
      {(current) => (
        <>
          {current.id === detailedSiteId ? (
            <ShopConfiguration />
          ) : (
            <ObservedSiteFacts site={current} />
          )}
          <section className="panel" aria-labelledby="p24-drift-t">
            <div className="panel-head">
              <h2 id="p24-drift-t">Ownership-aware drift explanation</h2>
              <span className="pill">auto_reset: false</span>
            </div>
            <p className="muted">
              Any package update, manual emergency edit, or foreign resource delta blocks signed OLS
              activation until explained with{" "}
              <span className="mono">rustiron-control --explain-drift</span> and explicitly resolved
              (<span className="mono">adopt</span>, <span className="mono">restore_owned</span> on
              owned resources only, <span className="mono">ignore</span>, or{" "}
              <span className="mono">eject</span>). Foreign state is never silently reset.
            </p>
          </section>
        </>
      )}
    </SiteSection>
  );
}
