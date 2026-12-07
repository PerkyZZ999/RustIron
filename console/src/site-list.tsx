// W890 (item 129): split from site-pages.tsx. The site list.
import { AnswerLine, SimpleHeader } from "@/components/console/simple";
import { Link } from "@/components/console/link";
import { BookOpen } from "lucide-react";
import { useMemo, useState } from "react";
import { useData } from "./data";
import { useDrawerSelection } from "./inspector";
import {
  type BulkAction,
  BulkBar,
  PageCheck,
  RowCheck,
  type Selection,
  useSelection,
} from "@/components/console/bulk";
import {
  FilterChips,
  ListArea,
  ListControls,
  ListToolbar,
  matches,
  rowClass,
  rowLinkClass,
  usePaged,
} from "@/components/console/list";
import { buildSiteUpdateCmd } from "./cli-commands";
import { SiteInspector } from "./platform-subviews";
import { type Site } from "./fixture";
import { Glyph, Page } from "./ui";
import { SourceNote } from "./page-parts";
import { recoveryBulkActions } from "./recovery-list";

/**
 * W789 / item 64: "Which websites do I have, and are they fine?" It counts the
 * same websites as the "Needs a look" filter, and names the blocked ones.
 */
function SitesAnswer({ data }: { data: ReturnType<typeof useData> }) {
  if (data.source.kind === "loading") {
    return <AnswerLine tone="unknown">Checking this server…</AnswerLine>;
  }
  const all = data.sites;
  if (all.length === 0) return <AnswerLine tone="unknown">No websites registered yet.</AnswerLine>;
  const look = all.filter(siteNeedsLook).length;
  const blocked = all.filter((site) => site.servingKind === "err").map((site) => site.domain);
  const count = `${all.length} ${all.length === 1 ? "website" : "websites"}`;
  if (look === 0) return <AnswerLine tone="ok">{count}, all serving.</AnswerLine>;
  const needs = `${look} ${look === 1 ? "needs" : "need"} a look`;
  if (blocked.length === 0)
    return (
      <AnswerLine tone="warn">
        {count}. {needs}.
      </AnswerLine>
    );
  return (
    <AnswerLine tone="err">
      {count}. {needs}; blocked: {blocked.join(", ")}.
    </AnswerLine>
  );
}

type SiteFilter = "all" | "attention" | "serving";
type SiteSort = "attention" | "name";

/** A website needs a look when it is not serving, or answers slowly or unobserved. */
function siteNeedsLook(site: Site): boolean {
  return site.servingKind !== "ok" || site.httpKind !== "ok";
}

const siteRank = (site: Site) => (site.servingKind === "err" ? 0 : siteNeedsLook(site) ? 1 : 2);
const siteSorters: Record<SiteSort, (a: Site, b: Site) => number> = {
  attention: (a, b) => siteRank(a) - siteRank(b) || a.domain.localeCompare(b.domain),
  name: (a, b) => a.domain.localeCompare(b.domain),
};

/** Signed changes for several websites: one plan per website (W796, item 64). */
const siteBulkActions: BulkAction[] = [
  ...recoveryBulkActions,
  {
    label: "Update WordPress",
    question: (n) => `Update WordPress on ${n} ${n === 1 ? "website" : "websites"}?`,
    command: (siteId) => buildSiteUpdateCmd({ siteId }),
  },
];

function siteFilterMatch(site: Site, filter: SiteFilter): boolean {
  if (filter === "all") return true;
  return filter === "attention" ? siteNeedsLook(site) : !siteNeedsLook(site);
}

export function SitesPage() {
  const data = useData();
  const [selectedId, setSelectedId] = useDrawerSelection<string>();
  const selected = data.sites.find((site) => site.id === selectedId) ?? null;
  return (
    <Page live>
      <div className="page-head">
        <SimpleHeader title="Websites" answer={<SitesAnswer data={data} />} />
        <div className="row" style={{ gap: 8 }}>
          <Link className="btn primary sm" to="/sites/new">
            Add website
          </Link>
          <Link className="btn quiet sm" to="/help/$slug" params={{ slug: "wordpress-sites" }}>
            <Glyph icon={BookOpen} />
            Website guide
          </Link>
        </div>
      </div>
      <SitesList
        all={data.sites}
        selectedId={selected?.id ?? null}
        onInspect={(id) => setSelectedId((prev) => (prev === id ? null : id))}
      />
      {selected ? <SiteInspector site={selected} onClose={() => setSelectedId(null)} /> : null}
    </Page>
  );
}

function SitesList({
  all,
  selectedId,
  onInspect,
}: {
  all: Site[];
  selectedId: string | null;
  onInspect: (id: string) => void;
}) {
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<SiteFilter>("all");
  const [sort, setSort] = useState<SiteSort>("attention");
  const selection = useSelection();
  const attention = useMemo(() => all.filter(siteNeedsLook).length, [all]);
  const visible = useMemo(
    () =>
      all
        .filter((site) => matches(query, site.domain, site.id, site.runtime))
        .filter((site) => siteFilterMatch(site, filter))
        .sort(siteSorters[sort]),
    [all, query, filter, sort],
  );
  const paged = usePaged(visible, `${query}|${filter}|${sort}|${all.length}`);
  const bulk = all.length > 1;
  return (
    <div className="flex flex-col gap-4">
      <ListToolbar
        filters={
          <FilterChips
            label="Show"
            value={filter}
            onChange={setFilter}
            options={[
              { value: "all", label: "All", count: all.length },
              { value: "attention", label: "Needs a look", count: attention },
              { value: "serving", label: "Serving", count: all.length - attention },
            ]}
          />
        }
      >
        <ListControls
          count={all.length}
          searchLabel="Find a website"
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
      <ListArea
        label="Websites"
        noun="websites"
        total={all.length}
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
              pageIds={paged.rows.map((site) => site.id)}
              noun="websites"
            />
          ) : null
        }
        bottom={
          <BulkBar
            selection={selection}
            matchingIds={visible.map((site) => site.id)}
            nameOf={(id) => all.find((site) => site.id === id)?.domain ?? id}
            noun="websites"
            one="website"
            actions={siteBulkActions}
          />
        }
      >
        {paged.rows.map((site) => (
          <SiteRow
            key={site.id}
            site={site}
            selection={bulk ? selection : undefined}
            selected={selectedId === site.id}
            onInspect={() => onInspect(site.id)}
          />
        ))}
      </ListArea>
      <p className="text-xs text-muted-foreground">
        <SourceNote />
      </p>
    </div>
  );
}

function operationParams(href: string | null): { operationId: string } | undefined {
  if (!href?.startsWith("/operations/")) return undefined;
  return { operationId: href.slice("/operations/".length) };
}

export function OperationLink({ site }: { site: Site }) {
  const params = operationParams(site.operationHref);
  return params ? (
    <Link to="/operations/$operationId" params={params}>
      {site.operation}
    </Link>
  ) : (
    <>{site.operation}</>
  );
}

/**
 * The row's second line: the runtime, then only what needs a look: an HTTP
 * answer that is not normal, an ownership RustIron did not create, and a last
 * operation that failed or waits (W379 states stay visible in the list).
 */
function siteRowFacts(site: Site): string {
  const http =
    site.httpKind === "muted"
      ? "HTTP not observed"
      : site.httpKind === "ok"
        ? ""
        : `HTTP ${site.http}`;
  const owner = site.ownership === "Created" ? "" : site.ownership;
  const op = /^(Failed|Needs)/.test(site.operationDetail)
    ? `${site.operation}: ${site.operationDetail}`
    : "";
  return [site.runtime, http, owner, op].filter(Boolean).join(" · ");
}

function SiteRow({
  site,
  selection,
  selected,
  onInspect,
}: {
  site: Site;
  selection?: Selection;
  selected: boolean;
  onInspect: () => void;
}) {
  const facts = siteRowFacts(site);
  return (
    <li className={rowClass} data-selected={selected || undefined}>
      {selection ? <RowCheck selection={selection} id={site.id} label={site.domain} /> : null}
      <div className="min-w-0 flex-1">
        <Link
          className={rowLinkClass}
          to="/sites/$siteId"
          params={{ siteId: site.id }}
          translate="no"
          data-morph={`/sites/${site.id}`}
        >
          {site.domain}
        </Link>
        <p className="truncate text-sm text-muted-foreground">{facts}</p>
      </div>
      <span className="flex justify-end sm:w-36">
        <span className={`state ${site.servingKind}`}>{site.serving}</span>
      </span>
      <button
        type="button"
        className="btn quiet sm relative z-10"
        aria-expanded={selected}
        aria-label={`${selected ? "Close" : "Inspect"} ${site.domain}`}
        onClick={onInspect}
      >
        {selected ? "Close" : "Inspect"}
      </button>
    </li>
  );
}
