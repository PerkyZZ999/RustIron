// W628 (P29 Slice 8): CyberPanel-grade interactive hosting workflows —
// Create Website (/sites/new) and Add Domain & DNS Zone (/domains/new). W857 (item 83):
// the form model, field groups, and the DNS and SSL panels live in hosting-website-*.tsx
// and hosting-dns.tsx.
import { Link } from "@/components/console/link";
import { ArrowLeft, Download } from "lucide-react";
import { useRef, useState } from "react";
import {
  buildDnsZoneImportCmd,
  buildManualVerbPlanNote,
  INSPECT_AND_SIGN_STEPS,
  renderCanonicalZone,
} from "./cli-commands";
import { useData } from "./data";
import { Crumbs, Glyph, Page } from "./ui";
import { LeaveGuard } from "./leave-guard";
import { SubmitSignedDisclosure } from "./write-panel";
import {
  HOSTNAME_RE,
  IPV4_RE,
  InlineErr,
  SITE_ID_RE,
  SignCommandPanel,
  type WebsiteErrors,
  type WebsiteFormState,
  buildAppPackSnippet,
  buildWebsiteCommand,
  downloadTextFile,
  slugFromDomain,
  validateAppPorts,
  validateHost,
  validateIntRange,
  websiteKinds,
} from "./hosting-website-model";
import { WebsiteRuntimeFields, WebsiteSummaryAside } from "./hosting-website-fields";

/** The create form's first values: a WordPress site, with app fields preset. */
const INITIAL_WEBSITE_FORM: WebsiteFormState = {
  kind: "wordpress",
  hostname: "newsite.example.com",
  siteId: "newsite",
  quotaMib: "2048",
  runtime: "bun_1_v1",
  ingress: "caddy",
  topology: "fullstack_split",
  database: "postgresql_18",
  blueGreen: true,
  port: "3301",
  standbyPort: "3302",
  spaFallback: true,
  frontendDir: "web",
  frontendRuntime: "bun_1_v1",
  frontendEntrypoint: "web/server.js",
  frontendPort: "3301",
  frontendStandbyPort: "3302",
  entrypoint: "api/server.js",
  routePrefix: "/api/",
  websocketPrefix: "/ws/",
  ssePrefix: "",
  stripApiPrefix: true,
  healthPath: "/api/health",
};

const INITIAL_WEBSITE_JSON = JSON.stringify(INITIAL_WEBSITE_FORM, null, 2);

export function CreateWebsitePage() {
  const data = useData();
  const [form, setForm] = useState<WebsiteFormState>(INITIAL_WEBSITE_FORM);
  // Read only in handlers: a ref avoids a re-render when it flips.
  const siteIdEdited = useRef(false);

  const patch = (p: Partial<WebsiteFormState>) => setForm((prev) => ({ ...prev, ...p }));
  const existingHosts = new Set(data.sites.map((s) => s.domain.toLowerCase()));
  const errs: WebsiteErrors = {
    hostErr: validateHost(form.hostname, existingHosts),
    idErr: SITE_ID_RE.test(form.siteId.trim())
      ? null
      : "Use 3–16 lowercase letters or digits starting with a letter.",
    quotaErr:
      form.kind === "wordpress" ? validateIntRange(form.quotaMib, 256, 65536, "Quota (MiB)") : null,
    portErr: validateAppPorts(form),
  };
  const valid = !errs.hostErr && !errs.idErr && !errs.quotaErr && !errs.portErr;
  const signCmd = `${buildWebsiteCommand(form)}\n${INSPECT_AND_SIGN_STEPS}`;
  const packCmd = buildAppPackSnippet(form);
  const draftPayload = JSON.stringify(form, null, 2);

  return (
    <Page live>
      <LeaveGuard dirty={draftPayload !== INITIAL_WEBSITE_JSON} />
      <Crumbs
        items={[
          { href: "/", label: "Overview" },
          { href: "/sites", label: "Websites" },
          { label: "Add website" },
        ]}
      />
      <div className="page-head">
        <div>
          <h1>Add website</h1>
          <p className="sub">
            Create an isolated WordPress site, EmDash CMS, Node.js/Bun application, or reverse proxy
            on this server.
          </p>
        </div>
        <Link className="btn quiet sm" to="/sites">
          <Glyph icon={ArrowLeft} />
          All sites
        </Link>
      </div>

      <div className="grid g-main-side">
        <div className="stack">
          <fieldset className="panel">
            <div className="panel-head">
              <legend>
                <h2>Website type</h2>
              </legend>
              <span className="meta">Isolated per-site Linux account &amp; SELinux context</span>
            </div>
            <div className="grid g2 tight">
              {websiteKinds.map(([id, title, detail]) => (
                <label key={id} className={form.kind === id ? "radio-card selected" : "radio-card"}>
                  <input
                    type="radio"
                    name="website-kind"
                    className="sr-only"
                    value={id}
                    checked={form.kind === id}
                    onChange={() => patch({ kind: id })}
                  />
                  <span className="rc-dot" aria-hidden="true" />
                  <strong>{title}</strong>
                  <span className="cap">{detail}</span>
                </label>
              ))}
            </div>
          </fieldset>

          <section className="panel" aria-labelledby="ws-details-t">
            <div className="panel-head">
              <h2 id="ws-details-t">Website details</h2>
            </div>
            <div className="form-grid">
              <div className="form-row">
                <label htmlFor="ws-host">Domain name</label>
                <input
                  id="ws-host"
                  className="input mono"
                  value={form.hostname}
                  aria-invalid={errs.hostErr ? "true" : "false"}
                  aria-describedby={errs.hostErr ? "ws-host-err" : undefined}
                  placeholder="shop.example.com"
                  onChange={(e) => {
                    const next = e.target.value;
                    patch(
                      siteIdEdited.current
                        ? { hostname: next }
                        : { hostname: next, siteId: slugFromDomain(next) },
                    );
                  }}
                />
                <InlineErr id="ws-host-err" message={errs.hostErr} />
              </div>
              <div className="form-row">
                <label htmlFor="ws-id">Site identifier</label>
                <input
                  id="ws-id"
                  className="input mono"
                  value={form.siteId}
                  aria-invalid={errs.idErr ? "true" : "false"}
                  aria-describedby={errs.idErr ? "ws-id-err" : undefined}
                  onChange={(e) => {
                    siteIdEdited.current = true;
                    patch({ siteId: e.target.value });
                  }}
                />
                <InlineErr id="ws-id-err" message={errs.idErr} />
              </div>
              <WebsiteRuntimeFields form={form} errs={errs} patch={patch} />
            </div>
          </section>

          <SubmitSignedDisclosure title="Submit signed plan to server" />
        </div>

        <WebsiteSummaryAside
          form={form}
          valid={valid}
          signCmd={signCmd}
          packCmd={packCmd}
          draftPayload={draftPayload}
        />
      </div>
    </Page>
  );
}

type DomainMode = "zone" | "ssl";

type DomainFormState = {
  mode: DomainMode;
  zone: string;
  primaryNs: string;
  secondaryNs: string;
  ipv4: string;
  ipv6: string;
  includeWww: boolean;
  mailHost: string;
  aliasHost: string;
};

function DomainZoneFields({
  form,
  ipErr,
  patch,
}: {
  form: DomainFormState;
  ipErr: string | null;
  patch: (p: Partial<DomainFormState>) => void;
}) {
  if (form.mode === "ssl") {
    return (
      <div className="form-row">
        <label htmlFor="dom-alias">Alias hostname (optional, e.g. www.example.com)</label>
        <input
          id="dom-alias"
          className="input mono"
          placeholder="www.example.com"
          value={form.aliasHost}
          onChange={(e) => patch({ aliasHost: e.target.value })}
        />
      </div>
    );
  }
  return (
    <>
      <div className="form-row">
        <label htmlFor="dom-ip4">Server IPv4 address (A record)</label>
        <input
          id="dom-ip4"
          className="input mono"
          value={form.ipv4}
          aria-invalid={ipErr ? "true" : "false"}
          aria-describedby={ipErr ? "dom-ip4-err" : undefined}
          onChange={(e) => patch({ ipv4: e.target.value })}
        />
        <InlineErr id="dom-ip4-err" message={ipErr} />
      </div>
      <div className="form-row">
        <label htmlFor="dom-ns1">Primary nameserver</label>
        <input
          id="dom-ns1"
          className="input mono"
          value={form.primaryNs}
          onChange={(e) => patch({ primaryNs: e.target.value })}
        />
      </div>
      <div className="form-row">
        <label htmlFor="dom-ns2">Secondary nameserver</label>
        <input
          id="dom-ns2"
          className="input mono"
          value={form.secondaryNs}
          onChange={(e) => patch({ secondaryNs: e.target.value })}
        />
      </div>
      <div className="form-row">
        <label htmlFor="dom-ip6">Server IPv6 address (optional)</label>
        <input
          id="dom-ip6"
          className="input mono"
          placeholder="2001:db8::10"
          value={form.ipv6}
          onChange={(e) => patch({ ipv6: e.target.value })}
        />
      </div>
      <div className="form-row">
        <label htmlFor="dom-mx">External mail server MX (optional)</label>
        <input
          id="dom-mx"
          className="input mono"
          placeholder="mx.provider.example"
          value={form.mailHost}
          onChange={(e) => patch({ mailHost: e.target.value })}
        />
      </div>
      <div className="form-row" style={{ gridColumn: "1 / -1" }}>
        <label className="row" style={{ gap: 8 }}>
          <input
            type="checkbox"
            checked={form.includeWww}
            onChange={(e) => patch({ includeWww: e.target.checked })}
          />
          <span>Also create www A/AAAA records pointing to the same IP</span>
        </label>
      </div>
    </>
  );
}

/** The add-domain form's first values. */
const INITIAL_DOMAIN_FORM: DomainFormState = {
  mode: "zone",
  zone: "example.com",
  primaryNs: "ns1.example.com",
  secondaryNs: "ns2.example.com",
  ipv4: "203.0.113.10",
  ipv6: "",
  includeWww: true,
  mailHost: "",
  aliasHost: "",
};

export function AddDomainPage() {
  const [form, setForm] = useState<DomainFormState>(INITIAL_DOMAIN_FORM);
  const patch = (p: Partial<DomainFormState>) => setForm((prev) => ({ ...prev, ...p }));
  const cleanZone = form.zone.trim().toLowerCase().replace(/\.$/, "");
  const zoneErr = HOSTNAME_RE.test(cleanZone) ? null : "Enter a valid domain such as example.com.";
  const ipErr =
    form.mode === "zone" && form.ipv4.trim() && !IPV4_RE.test(form.ipv4.trim())
      ? "Enter a valid IPv4 address (for example, 203.0.113.10)."
      : null;

  const zoneText = renderCanonicalZone(form);
  const safeZone = cleanZone || "example.com";
  const cli =
    form.mode === "zone"
      ? buildDnsZoneImportCmd({ zone: safeZone, zoneFile: `./${safeZone}.zone` })
      : buildManualVerbPlanNote({
          verb: "certificate_issue",
          runbook: "Runbook 22",
          summary: `HTTP-01 TLS certificate for ${safeZone}${form.aliasHost.trim() ? ` + alias ${form.aliasHost.trim()}` : ""}`,
        });
  const signCmd = `${cli}\n${INSPECT_AND_SIGN_STEPS}`;
  const valid = !zoneErr && !ipErr;

  return (
    <Page live>
      <LeaveGuard dirty={form !== INITIAL_DOMAIN_FORM} />
      <Crumbs
        items={[
          { href: "/", label: "Overview" },
          { href: "/domains", label: "Domains" },
          { label: "Add domain" },
        ]}
      />
      <div className="page-head">
        <div>
          <h1>Add domain</h1>
          <p className="sub">
            Create an authoritative PowerDNS zone with starter records or request an SSL/TLS
            certificate for a hosted domain.
          </p>
        </div>
        <Link className="btn quiet sm" to="/domains">
          <Glyph icon={ArrowLeft} />
          All domains
        </Link>
      </div>

      <div className="grid g-main-side">
        <div className="stack">
          <fieldset className="panel">
            <div className="panel-head">
              <legend>
                <h2>Domain action</h2>
              </legend>
            </div>
            <div className="grid g2 tight">
              <label className={form.mode === "zone" ? "radio-card selected" : "radio-card"}>
                <input
                  type="radio"
                  name="domain-mode"
                  className="sr-only"
                  checked={form.mode === "zone"}
                  onChange={() => patch({ mode: "zone" })}
                />
                <span className="rc-dot" aria-hidden="true" />
                <strong>Create DNS zone</strong>
                <span className="cap">
                  Import an authoritative PowerDNS zone with A/NS/MX records.
                </span>
              </label>
              <label className={form.mode === "ssl" ? "radio-card selected" : "radio-card"}>
                <input
                  type="radio"
                  name="domain-mode"
                  className="sr-only"
                  checked={form.mode === "ssl"}
                  onChange={() => patch({ mode: "ssl" })}
                />
                <span className="rc-dot" aria-hidden="true" />
                <strong>Issue SSL certificate</strong>
                <span className="cap">
                  Request an ACME HTTPS certificate for a domain or alias pair.
                </span>
              </label>
            </div>
          </fieldset>

          <section className="panel" aria-labelledby="dom-in-t">
            <div className="panel-head">
              <h2 id="dom-in-t">
                {form.mode === "zone" ? "Zone settings" : "Certificate settings"}
              </h2>
            </div>
            <div className="form-grid">
              <div className="form-row">
                <label htmlFor="dom-name">Domain name</label>
                <input
                  id="dom-name"
                  className="input mono"
                  value={form.zone}
                  aria-invalid={zoneErr ? "true" : "false"}
                  aria-describedby={zoneErr ? "dom-name-err" : undefined}
                  onChange={(e) => patch({ zone: e.target.value })}
                />
                <InlineErr id="dom-name-err" message={zoneErr} />
              </div>
              <DomainZoneFields form={form} ipErr={ipErr} patch={patch} />
            </div>
          </section>

          <SubmitSignedDisclosure title="Submit signed plan to server" />
        </div>

        <aside className="stack">
          {form.mode === "zone" ? (
            <section className="panel">
              <div className="panel-head">
                <h2>Canonical zone file</h2>
                <button
                  type="button"
                  className="btn quiet sm"
                  onClick={() => downloadTextFile(`${safeZone}.zone`, zoneText)}
                >
                  <Glyph icon={Download} />
                  Download .zone
                </button>
              </div>
              <pre className="code signed-bytes">{zoneText}</pre>
            </section>
          ) : null}

          <SignCommandPanel
            title="Sign & apply command"
            copyLabel="Copy domain setup commands"
            valid={valid}
            text={signCmd}
          />
        </aside>
      </div>
    </Page>
  );
}
