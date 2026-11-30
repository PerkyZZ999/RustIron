// W857 (item 83): the interactive DNS record manager (/domains/:hostname/dns) and the SSL/TLS
// certificate panel.
import { Download, Pencil, Plus, Server, Trash2, TriangleAlert } from "lucide-react";
import { useState } from "react";
import {
  buildDnsChangeCmd,
  buildManualVerbPlanNote,
  INSPECT_AND_SIGN_STEPS,
  renderDnsOperationsJson,
} from "./cli-commands";
import { CopyButton, Glyph, TableScroll } from "./ui";
import { SubmitSignedDisclosure } from "./write-panel";
import { IPV4_RE, InlineErr, downloadTextFile } from "./hosting-website-model";

type DnsRecordType = "A" | "AAAA" | "CNAME" | "MX" | "TXT" | "CAA" | "SRV" | "NS";
type DnsOpAction = "upsert" | "delete";

type StagedDnsOp = {
  id: string;
  action: DnsOpAction;
  type: DnsRecordType;
  name: string;
  ttl: number;
  priority?: number;
  value: string;
};

type DnsDraftState = {
  action: DnsOpAction;
  type: DnsRecordType;
  name: string;
  ttl: number;
  priority: string;
  value: string;
};

const dnsTypes: DnsRecordType[] = ["A", "AAAA", "CNAME", "MX", "TXT", "CAA", "SRV", "NS"];
const ttlOptions = [300, 600, 3600, 14400, 86400];

const dnsPlaceholders: Record<DnsRecordType, string> = {
  A: "203.0.113.10",
  AAAA: "2001:db8::10",
  CNAME: "target.example.com.",
  MX: "mx.mailprovider.example.",
  TXT: '"v=spf1 include:_spf.provider.example -all"',
  CAA: '0 issue "letsencrypt.org"',
  SRV: "5 443 sip.example.com.",
  NS: "ns1.example.com.",
};

function isMailSensitive(op: Pick<StagedDnsOp, "type" | "name" | "value">): boolean {
  if (op.type === "MX") return true;
  const n = op.name.toLowerCase();
  const v = op.value.toLowerCase();
  return (
    n.includes("_dmarc") ||
    n.includes("_domainkey") ||
    n === "mail" ||
    v.includes("v=spf1") ||
    v.includes("v=dkim1") ||
    v.includes("v=dmarc1")
  );
}

function validateDnsDraft(type: DnsRecordType, value: string): string | null {
  const v = value.trim();
  if (!v) return "Enter a record value.";
  if (type === "A" && !IPV4_RE.test(v)) return "A records require a valid IPv4 address.";
  if (type === "AAAA" && !v.includes(":")) return "AAAA records require a valid IPv6 address.";
  return null;
}

function DnsFormFields({
  draft,
  error,
  patch,
}: {
  draft: DnsDraftState;
  error: string | null;
  patch: (p: Partial<DnsDraftState>) => void;
}) {
  return (
    <div className="form-grid" style={{ marginBottom: 14 }}>
      <div className="form-row">
        <label htmlFor="dns-act">Change</label>
        <select
          id="dns-act"
          className="input"
          value={draft.action}
          onChange={(e) => patch({ action: e.target.value as DnsOpAction })}
        >
          <option value="upsert">Add / Update record</option>
          <option value="delete">Delete record set</option>
        </select>
      </div>
      <div className="form-row">
        <label htmlFor="dns-type">Record type</label>
        <select
          id="dns-type"
          className="input mono"
          value={draft.type}
          onChange={(e) => patch({ type: e.target.value as DnsRecordType })}
        >
          {dnsTypes.map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </select>
      </div>
      <div className="form-row">
        <label htmlFor="dns-name">Host / Name</label>
        <input
          id="dns-name"
          className="input mono"
          value={draft.name}
          placeholder="@ or www"
          onChange={(e) => patch({ name: e.target.value })}
        />
      </div>
      <div className="form-row">
        <label htmlFor="dns-ttl">TTL (seconds)</label>
        <select
          id="dns-ttl"
          className="input tnum"
          value={draft.ttl}
          onChange={(e) => patch({ ttl: Number(e.target.value) })}
        >
          {ttlOptions.map((sec) => (
            <option key={sec} value={sec}>
              {sec} s
            </option>
          ))}
        </select>
      </div>
      {draft.type === "MX" || draft.type === "SRV" ? (
        <div className="form-row">
          <label htmlFor="dns-prio">Priority</label>
          <input
            id="dns-prio"
            className="input tnum"
            type="number"
            min={0}
            max={65535}
            value={draft.priority}
            onChange={(e) => patch({ priority: e.target.value })}
          />
        </div>
      ) : null}
      {draft.action === "upsert" ? (
        <div className="form-row" style={{ gridColumn: "1 / -1" }}>
          <label htmlFor="dns-val">Value / Target</label>
          <input
            id="dns-val"
            className="input mono"
            value={draft.value}
            aria-invalid={error ? "true" : "false"}
            aria-describedby={error ? "dns-val-err" : undefined}
            placeholder={dnsPlaceholders[draft.type]}
            onChange={(e) => patch({ value: e.target.value })}
          />
          <InlineErr id="dns-val-err" message={error} />
        </div>
      ) : null}
    </div>
  );
}

function StagedDnsSection({
  hostname,
  ops,
  onEdit,
  onRemove,
  onClear,
}: {
  hostname: string;
  ops: StagedDnsOp[];
  onEdit: (op: StagedDnsOp) => void;
  onRemove: (id: string) => void;
  onClear: () => void;
}) {
  const opsJson = renderDnsOperationsJson(hostname, ops);
  const cli = `${buildDnsChangeCmd({ zone: hostname, operationsFile: `./${hostname}-dns-ops.json` })}\n${INSPECT_AND_SIGN_STEPS}`;

  return (
    <div className="stack">
      <TableScroll label="Staged DNS changes">
        <table className="data">
          <thead>
            <tr>
              <th>Action</th>
              <th>Type</th>
              <th>Name</th>
              <th>TTL</th>
              <th>Value</th>
              <th>Edit</th>
            </tr>
          </thead>
          <tbody>
            {ops.map((op) => (
              <tr key={op.id}>
                <td>
                  <span className={op.action === "delete" ? "pill err" : "pill ok"}>
                    {op.action === "delete" ? "Delete" : "Upsert"}
                  </span>
                </td>
                <td className="mono">{op.type}</td>
                <td className="mono">{op.name}</td>
                <td className="tnum">{op.ttl} s</td>
                <td className="mono">
                  {op.priority !== undefined ? `${op.priority} ` : ""}
                  {op.value}
                </td>
                <td>
                  <div className="row" style={{ gap: 4 }}>
                    <button
                      type="button"
                      className="icon-btn"
                      aria-label={`Edit ${op.type} ${op.name}`}
                      onClick={() => onEdit(op)}
                    >
                      <Glyph icon={Pencil} />
                    </button>
                    <button
                      type="button"
                      className="icon-btn"
                      aria-label={`Remove ${op.type} ${op.name}`}
                      onClick={() => onRemove(op.id)}
                    >
                      <Glyph icon={Trash2} />
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableScroll>

      <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
        <button
          type="button"
          className="btn sm"
          onClick={() =>
            downloadTextFile(`${hostname}-dns-ops.json`, opsJson, "application/json;charset=utf-8")
          }
        >
          <Glyph icon={Download} />
          Download operations JSON
        </button>
        <CopyButton text={cli} label="Copy DNS change commands" />
        <button type="button" className="btn quiet sm" onClick={onClear}>
          Clear all
        </button>
      </div>

      <pre className="code signed-bytes">{cli}</pre>
      <SubmitSignedDisclosure title="Submit signed DNS plan" />
    </div>
  );
}

export function DnsRecordEditorPanel({ hostname }: { hostname: string }) {
  const [ops, setOps] = useState<StagedDnsOp[]>([]);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [draft, setDraft] = useState<DnsDraftState>({
    action: "upsert",
    type: "A",
    name: "@",
    ttl: 3600,
    priority: "10",
    value: "",
  });
  const [error, setError] = useState<string | null>(null);

  const patch = (p: Partial<DnsDraftState>) => setDraft((prev) => ({ ...prev, ...p }));
  const hasMailChange = ops.some(isMailSensitive);

  function handleSaveRecord() {
    if (draft.action === "upsert") {
      const err = validateDnsDraft(draft.type, draft.value);
      if (err) {
        setError(err);
        return;
      }
    }
    setError(null);
    const nextOp: StagedDnsOp = {
      id: editingId ?? `dns_${Date.now()}_${ops.length}`,
      action: draft.action,
      type: draft.type,
      name: draft.name.trim() || "@",
      ttl: draft.ttl,
      priority:
        draft.type === "MX" || draft.type === "SRV" ? Number(draft.priority) || 10 : undefined,
      value: draft.action === "delete" ? "(delete entire RRset)" : draft.value.trim(),
    };
    setOps((prev) =>
      editingId ? prev.map((item) => (item.id === editingId ? nextOp : item)) : [...prev, nextOp],
    );
    setEditingId(null);
    patch({ value: "" });
  }

  function startEdit(op: StagedDnsOp) {
    setEditingId(op.id);
    setDraft({
      action: op.action,
      type: op.type,
      name: op.name,
      ttl: op.ttl,
      priority: String(op.priority ?? 10),
      value: op.action === "delete" ? "" : op.value,
    });
    setError(null);
  }

  return (
    <section className="panel" aria-labelledby="dns-editor-t">
      <div className="panel-head">
        <div>
          <h2 id="dns-editor-t">Manage DNS records</h2>
          <p className="cap">
            Add, edit, or remove records for <span className="mono">{hostname}</span>, then export
            the operations file to sign and apply.
          </p>
        </div>
        {ops.length > 0 ? <span className="pill ok">{ops.length} staged</span> : null}
      </div>

      <DnsFormFields draft={draft} error={error} patch={patch} />

      <div className="row" style={{ gap: 8, marginBottom: ops.length > 0 ? 16 : 0 }}>
        <button type="button" className="btn primary sm" onClick={handleSaveRecord}>
          <Glyph icon={Plus} />
          {editingId ? "Update staged record" : "Add record to change set"}
        </button>
        {editingId ? (
          <button
            type="button"
            className="btn quiet sm"
            onClick={() => {
              setEditingId(null);
              patch({ value: "" });
              setError(null);
            }}
          >
            Cancel edit
          </button>
        ) : null}
      </div>

      {hasMailChange ? (
        <div className="attention warn" role="alert" style={{ marginBottom: 14 }}>
          <Glyph icon={TriangleAlert} />
          <div className="att-body">
            <strong>Mail-sensitive DNS change staged.</strong> Modifying MX, SPF, DKIM, or DMARC
            records can affect email delivery. Double-check your mail provider values before
            signing.
          </div>
        </div>
      ) : null}

      {ops.length > 0 ? (
        <StagedDnsSection
          hostname={hostname}
          ops={ops}
          onEdit={startEdit}
          onRemove={(id) => setOps((prev) => prev.filter((item) => item.id !== id))}
          onClear={() => setOps([])}
        />
      ) : null}
    </section>
  );
}

export function SslActionPanel({ hostname }: { hostname: string }) {
  const [alias, setAlias] = useState("");
  const cmd = `${buildManualVerbPlanNote({
    verb: "certificate_issue",
    runbook: "Runbook 22",
    summary: `HTTP-01 TLS certificate for ${hostname}${alias.trim() ? ` + alias ${alias.trim()}` : ""}`,
  })}\n${INSPECT_AND_SIGN_STEPS}`;
  return (
    <section className="panel">
      <div className="panel-head">
        <div className="row" style={{ gap: 8 }}>
          <Glyph icon={Server} />
          <h2>Issue or renew SSL</h2>
        </div>
        <CopyButton text={cmd} label="Copy SSL certificate command" />
      </div>
      <div className="form-row" style={{ marginBottom: 10 }}>
        <label htmlFor="ssl-alias">Optional alias hostname</label>
        <input
          id="ssl-alias"
          className="input mono"
          placeholder={`www.${hostname}`}
          value={alias}
          onChange={(e) => setAlias(e.target.value)}
        />
      </div>
      <pre className="code signed-bytes">{cmd}</pre>
    </section>
  );
}
