// W858 (item 83): the Domains list and its bulk HTTPS renewal.
import { Link } from "@/components/console/link";
import { useMemo, useState } from "react";
import { AnswerLine, QuietDetails, SimpleHeader } from "@/components/console/simple";
import { isRealHost, useData } from "./data";
import { type DomainRecord, fixtureDomains, liveDomains } from "./platform-data";
import { InspectorPanel, useDrawerSelection } from "./inspector";
import {
  type BulkAction,
  BulkBar,
  PageCheck,
  RowCheck,
  type Selection,
  useSelection,
} from "@/components/console/bulk";
import { buildCertificateIssueCmd } from "./cli-commands";
import {
  FilterChips,
  ListArea,
  ListControls,
  ListToolbar,
  matches,
  rowClass,
  rowLinkClass,
  SMALL_LIST,
  usePaged,
} from "@/components/console/list";
import { Crumbs, Page } from "./ui";

/**
 * Item 64: a domain's one word. Renewal that RustIron does by itself is news,
 * not a problem; a failed renewal, or one the operator must do, needs a look.
 */
function domainVerdict(d: DomainRecord): { word: string; tone: string; rank: number } {
  if (d.certificate === "renewal_failed") return { word: "Renewal failed", tone: "err", rank: 0 };
  if (d.certificate === "expires_soon" && d.renewedBy === "operator")
    return { word: "Renew it soon", tone: "warn", rank: 1 };
  if (d.certificate === "expires_soon") return { word: "Renews soon", tone: "info", rank: 2 };
  if (d.certificate === "not_issued") return { word: "No HTTPS yet", tone: "", rank: 3 };
  return { word: "Secure", tone: "ok", rank: 4 };
}

/** W790 / item 64: "Which domains point here, and is HTTPS fine?" */
function DomainsAnswer({ loading, domains }: { loading: boolean; domains: DomainRecord[] }) {
  if (loading) return <AnswerLine tone="unknown">Checking this server…</AnswerLine>;
  if (domains.length === 0)
    return <AnswerLine tone="unknown">No domains on this server yet.</AnswerLine>;
  const total = `${domains.length} ${domains.length === 1 ? "domain" : "domains"}.`;
  const problems = domains.filter((d) => domainVerdict(d).rank < 2);
  const renewing = domains.filter((d) => domainVerdict(d).rank === 2).length;
  const renewText =
    renewing > 0
      ? ` ${renewing} ${renewing === 1 ? "certificate renews" : "certificates renew"} soon; RustIron does it for you.`
      : "";
  if (problems.length > 0) {
    const failed = problems.some((d) => domainVerdict(d).rank === 0);
    return (
      <AnswerLine tone={failed ? "err" : "warn"}>
        {total} {problems.length} {problems.length === 1 ? "needs" : "need"} a look.{renewText}
      </AnswerLine>
    );
  }
  return (
    <AnswerLine tone="ok">
      {total} HTTPS is fine on every one.{renewText}
    </AnswerLine>
  );
}

type DomainFilter = "all" | "attention" | "fine";

function domainFilterMatch(d: DomainRecord, filter: DomainFilter): boolean {
  if (filter === "all") return true;
  return filter === "attention" ? domainVerdict(d).rank < 2 : domainVerdict(d).rank >= 2;
}

const domainSorters: Record<"attention" | "name", (a: DomainRecord, b: DomainRecord) => number> = {
  attention: (a, b) =>
    domainVerdict(a).rank - domainVerdict(b).rank || a.hostname.localeCompare(b.hostname),
  name: (a, b) => a.hostname.localeCompare(b.hostname),
};

/** "HTTPS until 10 Feb 2027", or nothing when the date is not known. */
function httpsUntil(notAfter: string): string {
  return notAfter.startsWith("—") || notAfter.startsWith("Not ")
    ? ""
    : ` · HTTPS until ${notAfter}`;
}

/** RustIron renews a managed hostname; an ejected one keeps the operator's HTTPS. */
const renewable = (d: DomainRecord) => d.siteId !== null && d.renewedBy !== "operator";

/** Renew HTTPS for several domains: one signed `certificate-issue` plan per hostname (item 91). */
function domainBulkActions(domains: DomainRecord[]): BulkAction[] {
  return [
    {
      label: "Renew HTTPS",
      question: (n) => `Renew HTTPS for ${n} ${n === 1 ? "domain" : "domains"}?`,
      command: (hostname) =>
        buildCertificateIssueCmd({
          siteId: domains.find((d) => d.hostname === hostname)?.siteId ?? "<site_id>",
          hostname,
        }),
    },
  ];
}

function DomainRow({
  dom,
  selection,
  open,
  onInspect,
}: {
  dom: DomainRecord;
  selection: Selection | null;
  open: boolean;
  onInspect: () => void;
}) {
  const v = domainVerdict(dom);
  return (
    <li className={rowClass}>
      {selection && renewable(dom) ? (
        <RowCheck selection={selection} id={dom.hostname} label={dom.hostname} />
      ) : selection ? (
        <span className="size-8 shrink-0" />
      ) : null}
      <div className="min-w-0 flex-1">
        <Link
          className={rowLinkClass}
          to="/domains/$hostname"
          params={{ hostname: dom.hostname }}
          translate="no"
          data-morph={`/domains/${dom.hostname}`}
        >
          {dom.hostname}
        </Link>
        <p className="truncate text-sm text-muted-foreground">
          Serves {dom.serves}
          {httpsUntil(dom.notAfter)}
        </p>
      </div>
      <span className="flex justify-end sm:w-40">
        <span className={`pill ${v.tone}`}>{v.word}</span>
      </span>
      <button
        type="button"
        className="btn quiet sm relative z-10"
        aria-expanded={open}
        aria-label={`${open ? "Close" : "Inspect"} ${dom.hostname}`}
        onClick={onInspect}
      >
        {open ? "Close" : "Inspect"}
      </button>
    </li>
  );
}

function DomainsList({
  domains,
  selectedHost,
  onInspect,
}: {
  domains: DomainRecord[];
  selectedHost: string | null;
  onInspect: (host: string) => void;
}) {
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<DomainFilter>("all");
  const [sort, setSort] = useState<"attention" | "name">("attention");
  const needsLook = useMemo(
    () => domains.filter((d) => domainVerdict(d).rank < 2).length,
    [domains],
  );
  const visible = useMemo(
    () =>
      domains
        .filter((d) => matches(query, d.hostname, d.serves))
        .filter((d) => domainFilterMatch(d, filter))
        .sort(domainSorters[sort]),
    [domains, query, filter, sort],
  );
  const paged = usePaged(visible, `${query}|${filter}|${sort}|${domains.length}`);
  const big = domains.length > SMALL_LIST;
  const selection = useSelection();
  const bulk = domains.filter(renewable).length > 1;
  return (
    <div className="flex flex-col gap-4">
      {!big ? null : (
        <ListToolbar
          filters={
            <FilterChips
              label="Show"
              value={filter}
              onChange={setFilter}
              options={[
                { value: "all", label: "All", count: domains.length },
                { value: "attention", label: "Needs a look", count: needsLook },
                { value: "fine", label: "Fine", count: domains.length - needsLook },
              ]}
            />
          }
        >
          <ListControls
            count={domains.length}
            searchLabel="Find a domain"
            query={query}
            onQuery={setQuery}
            sort={sort}
            onSort={setSort}
            sorts={[
              { value: "attention", label: "Needs a look first" },
              { value: "name", label: "Name A–Z" },
            ]}
          />
        </ListToolbar>
      )}
      <ListArea
        label="Domains"
        noun="domains"
        total={domains.length}
        paged={paged}
        onReset={() => {
          setQuery("");
          setFilter("all");
        }}
        top={
          bulk ? (
            <PageCheck
              selection={selection}
              pageCount={paged.pageCount}
              pageIds={paged.rows.filter(renewable).map((d) => d.hostname)}
              noun="domains"
            />
          ) : null
        }
        bottom={
          <BulkBar
            selection={selection}
            matchingIds={visible.filter(renewable).map((d) => d.hostname)}
            nameOf={(id) => id}
            noun="domains"
            one="domain"
            actions={domainBulkActions(domains)}
          />
        }
      >
        {paged.rows.map((dom) => (
          <DomainRow
            key={dom.hostname}
            dom={dom}
            selection={bulk ? selection : null}
            open={selectedHost === dom.hostname}
            onInspect={() => onInspect(dom.hostname)}
          />
        ))}
      </ListArea>
    </div>
  );
}

export function DomainsPage() {
  const data = useData();
  const domains: DomainRecord[] = isRealHost(data.source)
    ? data.observation
      ? liveDomains(data.sites, data.observation)
      : []
    : fixtureDomains;
  const [selectedHost, setSelectedHost] = useDrawerSelection<string>();
  const selected = domains.find((d) => d.hostname === selectedHost) ?? null;

  const operatorManaged = domains.filter((d) => d.renewedBy === "operator").length;

  return (
    <Page live>
      <Crumbs items={[{ href: "/", label: "Overview" }, { label: "Domains" }]} />
      <div className="page-head">
        <SimpleHeader
          title="Domains"
          answer={<DomainsAnswer loading={data.source.kind === "loading"} domains={domains} />}
        />
        <Link className="btn primary sm" to="/domains/new">
          Add domain
        </Link>
      </div>

      <DomainsList
        domains={domains}
        selectedHost={selected?.hostname ?? null}
        onInspect={(host) => setSelectedHost((cur) => (cur === host ? null : host))}
      />
      <QuietDetails title="Technical details">
        <p className="muted">
          Authoritative DNS is PowerDNS 5.1, with signed zone imports and TSIG AXFR. RustIron renews
          the certificates of the websites it manages; {operatorManaged}{" "}
          {operatorManaged === 1 ? "hostname is" : "hostnames are"} renewed by the operator (an
          ejected website keeps its own HTTPS).
        </p>
      </QuietDetails>

      {selected ? (
        <InspectorPanel
          ariaLabel="Domain certificate details"
          title={selected.hostname}
          subtitle="Certificate & DNS inspector"
          monoTitle
          closeLabel="Close domain details"
          onClose={() => setSelectedHost(null)}
        >
          <dl className="kv">
            <dt>Issuer</dt>
            <dd>{selected.issuer}</dd>
            <dt>Chain digest</dt>
            <dd className="mono">{selected.chainDigest}</dd>
            <dt>Not after</dt>
            <dd>{selected.notAfter}</dd>
            <dt>renew_until</dt>
            <dd>{selected.renewUntil}</dd>
            <dt>Last result</dt>
            <dd>{selected.lastResult}</dd>
            <dt>DNS zone</dt>
            <dd>{selected.dnsZone}</dd>
            <dt>Transfer mode</dt>
            <dd>{selected.dnsMode}</dd>
          </dl>
          <div className="insp-actions">
            <Link
              className="btn sm"
              to="/domains/$hostname"
              params={{ hostname: selected.hostname }}
            >
              Open domain
            </Link>
            <Link
              className="btn quiet sm"
              to="/domains/$hostname/dns"
              params={{ hostname: selected.hostname }}
            >
              DNS records
            </Link>
            {selected.siteHref ? (
              <Link className="btn quiet sm" to={selected.siteHref}>
                Open workload
              </Link>
            ) : null}
          </div>
        </InspectorPanel>
      ) : null}
    </Page>
  );
}
