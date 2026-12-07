// W857 (item 83): the Create Website form state, app presets, plan command builders, and field checks.
import { useFillKnown } from "./known-facts";
import { AlertCircle } from "lucide-react";
import { type ReactNode } from "react";
import {
  type AppDatabaseEngine,
  type AppIngressEngine,
  type AppRuntimeProfile,
  type AppTopologyKind,
  buildAppPackCmd,
  buildAppProvisionCmd,
  buildManualVerbPlanNote,
  buildSiteProvisionCmd,
} from "./cli-commands";
import { CopyButton, Glyph } from "./ui";

type WebsiteKind = "wordpress" | "emdash" | "app" | "proxy";

export const websiteKinds: [WebsiteKind, string, string][] = [
  ["wordpress", "WordPress", "Isolated PHP 8.4 pool, MariaDB database, and LiteSpeed Cache."],
  ["emdash", "EmDash CMS", "Node.js 22 CMS with native SQLite FTS5 behind OpenLiteSpeed."],
  [
    "app",
    "Modern full-stack app",
    "Vite/React/Next/Astro/TanStack front-end + Bun/Node back-end behind Caddy HTTP/3 & selectable DB.",
  ],
  ["proxy", "Reverse proxy", "HTTPS reverse proxy with WebSocket support to a local backend port."],
];

const RESERVED_INFRA_PORTS = new Set([2019, 3306, 4319, 5432, 7080]);
// W664: common framework defaults that SELinux gives their own port type.
// shortcut: a partial list for early feedback; `rustiron plan create` checks the full AlmaLinux 10 table.
const SELINUX_NAMED_APP_PORTS = new Set([
  3000, 3001, 3401, 4101, 4200, 4321, 5000, 8000, 8080, 9000,
]);

export const HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
export const SITE_ID_RE = /^[a-z][a-z0-9]{2,15}$/;
export const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;

export function slugFromDomain(domain: string): string {
  const clean = domain.toLowerCase().replace(/[^a-z0-9]+/g, "");
  const prefixed = /^[a-z]/.test(clean) ? clean : `s${clean}`;
  const trimmed = prefixed.slice(0, 16);
  return trimmed.length >= 3 ? trimmed : `${trimmed}site`.slice(0, 16);
}

export function downloadTextFile(
  filename: string,
  content: string,
  mime = "text/plain;charset=utf-8",
) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function InlineErr({ id, message }: { id: string; message: string | null }) {
  if (!message) return null;
  return (
    <span id={id} className="err-msg" role="alert">
      <Glyph icon={AlertCircle} />
      {message}
    </span>
  );
}

export type WebsiteFormState = {
  kind: WebsiteKind;
  siteId: string;
  hostname: string;
  quotaMib: string;
  runtime: AppRuntimeProfile;
  ingress: AppIngressEngine;
  topology: AppTopologyKind;
  database: AppDatabaseEngine;
  blueGreen: boolean;
  port: string;
  standbyPort: string;
  spaFallback: boolean;
  frontendDir: string;
  frontendRuntime: "node_22_v1" | "bun_1_v1";
  frontendEntrypoint: string;
  frontendPort: string;
  frontendStandbyPort: string;
  entrypoint: string;
  routePrefix: string;
  websocketPrefix: string;
  ssePrefix: string;
  stripApiPrefix: boolean;
  healthPath: string;
};

type AppPresetDef = {
  id: string;
  label: string;
  patch: Partial<WebsiteFormState>;
};

export const APP_PRESETS: readonly AppPresetDef[] = [
  {
    id: "vite-elysia",
    label: "Vite + Elysia (Bun)",
    patch: {
      topology: "fullstack_split",
      ingress: "caddy",
      runtime: "bun_1_v1",
      database: "postgresql_18",
      blueGreen: true,
      port: "3301",
      standbyPort: "3302",
      frontendDir: "web",
      spaFallback: true,
      entrypoint: "api/server.js",
      routePrefix: "/api/",
      websocketPrefix: "/ws/",
      ssePrefix: "",
      stripApiPrefix: true,
      healthPath: "/api/health",
    },
  },
  {
    id: "react-hono",
    label: "React + Hono (Bun)",
    patch: {
      topology: "fullstack_split",
      ingress: "caddy",
      runtime: "bun_1_v1",
      database: "postgresql_18",
      blueGreen: true,
      port: "3301",
      standbyPort: "3302",
      frontendDir: "web",
      spaFallback: true,
      entrypoint: "api/index.js",
      routePrefix: "/api/",
      websocketPrefix: "",
      ssePrefix: "",
      stripApiPrefix: false,
      healthPath: "/api/health",
    },
  },
  {
    id: "nextjs-standalone",
    label: "Next.js Standalone",
    patch: {
      topology: "backend_api",
      ingress: "caddy",
      runtime: "node_22_v1",
      database: "postgresql_18",
      blueGreen: true,
      port: "3301",
      standbyPort: "3302",
      spaFallback: false,
      entrypoint: "server.js",
      routePrefix: "/",
      websocketPrefix: "",
      ssePrefix: "",
      stripApiPrefix: false,
      healthPath: "/api/health",
    },
  },
  {
    id: "astro-ssr",
    label: "Astro SSR",
    patch: {
      topology: "backend_api",
      ingress: "caddy",
      runtime: "node_22_v1",
      database: "sqlite",
      blueGreen: true,
      port: "3301",
      standbyPort: "3302",
      spaFallback: false,
      entrypoint: "dist/server/entry.mjs",
      routePrefix: "/",
      websocketPrefix: "",
      ssePrefix: "",
      stripApiPrefix: false,
      healthPath: "/healthz",
    },
  },
  {
    id: "tanstack-start",
    label: "TanStack Dual SSR",
    patch: {
      topology: "fullstack_dual_ssr",
      ingress: "caddy",
      runtime: "bun_1_v1",
      database: "postgresql_18",
      blueGreen: true,
      frontendRuntime: "bun_1_v1",
      frontendEntrypoint: "web/server.js",
      frontendPort: "3301",
      frontendStandbyPort: "3302",
      port: "3303",
      standbyPort: "3304",
      spaFallback: false,
      entrypoint: "api/server.js",
      routePrefix: "/api/",
      websocketPrefix: "",
      ssePrefix: "",
      stripApiPrefix: false,
      healthPath: "/api/health",
    },
  },
  {
    id: "static-spa",
    label: "Static SPA",
    patch: {
      topology: "static_spa",
      ingress: "caddy",
      runtime: "static_v1",
      database: "none",
      blueGreen: false,
      port: "0",
      standbyPort: "",
      frontendDir: "dist",
      spaFallback: true,
      entrypoint: "",
      routePrefix: "",
      websocketPrefix: "",
      ssePrefix: "",
      stripApiPrefix: false,
      healthPath: "/",
    },
  },
];

function splitPrefixes(raw: string): string[] {
  return raw
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
}

function effectiveAppRuntime(f: WebsiteFormState): AppRuntimeProfile {
  if (f.topology === "static_spa") return "static_v1";
  return f.runtime === "static_v1" ? "bun_1_v1" : f.runtime;
}

function buildDualSsrOpts(f: WebsiteFormState, useBg: boolean) {
  if (f.topology !== "fullstack_dual_ssr") return {};
  return {
    frontendRuntime: f.frontendRuntime,
    frontendEntrypoint: f.frontendEntrypoint,
    frontendPort: f.frontendPort,
    frontendStandbyPort: useBg ? f.frontendStandbyPort : undefined,
  };
}

function buildStaticAppProvisionCmd(f: WebsiteFormState, s: string, h: string): string {
  return buildAppProvisionCmd({
    siteId: s,
    hostname: h,
    runtime: "static_v1",
    port: 0,
    ingress: "caddy",
    topology: "static_spa",
    database: "none",
    spaFallback: f.spaFallback,
    frontendDir: f.frontendDir || "dist",
    healthPath: "/",
  });
}

function buildCaddyPrefixOpts(f: WebsiteFormState, routes: string[]) {
  if (f.ingress !== "caddy") return {};
  const isSplit = f.topology === "fullstack_split";
  return {
    spaFallback: isSplit && f.spaFallback,
    frontendDir: isSplit ? f.frontendDir || "web" : undefined,
    ssePrefixes: splitPrefixes(f.ssePrefix),
    stripApiPrefixes: f.stripApiPrefix ? routes : [],
  };
}

function buildModernAppProvisionCmd(f: WebsiteFormState, s: string, h: string): string {
  if (f.topology === "static_spa") return buildStaticAppProvisionCmd(f, s, h);
  const useBg = f.ingress === "caddy" && f.blueGreen;
  const routes = splitPrefixes(f.routePrefix);
  return buildAppProvisionCmd({
    siteId: s,
    hostname: h,
    runtime: effectiveAppRuntime(f),
    port: f.port || "3301",
    ingress: f.ingress,
    topology: f.topology,
    database: f.database,
    blueGreen: useBg,
    standbyPort: useBg ? f.standbyPort : undefined,
    entrypoint: f.entrypoint || "api/server.js",
    routePrefixes: routes,
    websocketPrefixes: splitPrefixes(f.websocketPrefix),
    healthPath: f.healthPath || "/api/health",
    ...buildDualSsrOpts(f, useBg),
    ...buildCaddyPrefixOpts(f, routes),
  });
}

const websiteCmdMap: Record<WebsiteKind, (f: WebsiteFormState, s: string, h: string) => string> = {
  wordpress: (f, s, h) =>
    buildSiteProvisionCmd({ siteId: s, hostname: h, quotaMib: f.quotaMib || "2048" }),
  emdash: (f, s, h) =>
    buildAppProvisionCmd({
      siteId: s,
      hostname: h,
      runtime: "node_22_v1",
      port: f.port || "3402",
      healthPath: f.healthPath || "/_emdash/api/health",
      entrypoint: "dist/server/entry.mjs",
    }),
  app: buildModernAppProvisionCmd,
  proxy: (f, s, h) =>
    buildManualVerbPlanNote({
      verb: "proxy_site_provision",
      runbook: "Runbook 34",
      summary: `Loopback reverse proxy site ${s} (${h}) -> 127.0.0.1:${Number.parseInt(f.port, 10) || 8080}`,
    }),
};

/**
 * W749 (QA-18): a command is shown only for valid input. Before that the
 * builders fill in defaults or drop characters, so the text would not match
 * the form.
 */
export function SignCommandPanel({
  title,
  copyLabel,
  valid,
  text,
  extra,
}: {
  title: string;
  copyLabel: string;
  valid: boolean;
  text: string;
  extra?: ReactNode;
}) {
  const filled = useFillKnown()(text);
  return (
    <section className="panel">
      <div className="panel-head">
        <h2>{title}</h2>
        {valid ? (
          <div className="row" style={{ gap: 6 }}>
            <CopyButton text={filled} label={copyLabel} />
            {extra}
          </div>
        ) : null}
      </div>
      {valid ? (
        <pre className="code signed-bytes">{filled}</pre>
      ) : (
        <p className="cap">Fix the highlighted fields to see the command.</p>
      )}
    </section>
  );
}

export function buildWebsiteCommand(form: WebsiteFormState): string {
  return websiteCmdMap[form.kind](
    form,
    form.siteId.trim() || "sitenew",
    form.hostname.trim() || "example.com",
  );
}

export function buildAppPackSnippet(form: WebsiteFormState): string | null {
  if (form.kind !== "app") return null;
  const s = form.siteId.trim() || "sitenew";
  const isStatic = form.topology === "static_spa";
  const runtime: AppRuntimeProfile = isStatic
    ? "static_v1"
    : form.runtime === "static_v1"
      ? "bun_1_v1"
      : form.runtime;
  return buildAppPackCmd({
    siteId: s,
    releaseId: "<release_id>",
    topology: form.topology,
    runtime,
    database: isStatic ? "none" : form.database,
    frontendDir: form.frontendDir,
    entrypoint: form.entrypoint,
    frontendRuntime: form.frontendRuntime,
    frontendEntrypoint: form.frontendEntrypoint,
    healthPath: isStatic ? "/" : form.healthPath,
    blueGreen: form.ingress === "caddy" && form.blueGreen,
  });
}

export function validateHost(hostname: string, existingHosts: Set<string>): string | null {
  const h = hostname.trim().toLowerCase();
  if (!h) return "Enter a valid domain name (for example, blog.example.com).";
  if (!HOSTNAME_RE.test(h)) return "Domain must be a valid hostname like example.com.";
  if (existingHosts.has(h)) return `${h} is already registered on this server.`;
  return null;
}

export function validateIntRange(
  raw: string,
  min: number,
  max: number,
  label: string,
): string | null {
  const n = Number(raw);
  return Number.isInteger(n) && n >= min && n <= max
    ? null
    : `${label} must be between ${min} and ${max}.`;
}

function validateAppPort(raw: string, label: string): string | null {
  const rangeErr = validateIntRange(raw, 1024, 65535, label);
  if (rangeErr) return rangeErr;
  const n = Number(raw);
  if (RESERVED_INFRA_PORTS.has(n)) {
    return `${label} ${n} is reserved for host infrastructure (2019/3306/4319/5432/7080).`;
  }
  if (SELINUX_NAMED_APP_PORTS.has(n) || (n >= 32768 && n <= 60999)) {
    return `${label} ${n} has its own SELinux port type, so a confined app cannot bind it. Choose another port (for example 3402 or 5173).`;
  }
  return null;
}

function collectAppPorts(form: WebsiteFormState): [string, string][] {
  const useBg = form.ingress === "caddy" && form.blueGreen;
  const ports: [string, string][] = [["Backend port", form.port]];
  if (useBg) ports.push(["Standby port", form.standbyPort]);
  if (form.topology === "fullstack_dual_ssr") {
    ports.push(["Frontend SSR port", form.frontendPort]);
    if (useBg) ports.push(["Frontend standby port", form.frontendStandbyPort]);
  }
  return ports;
}

function validateUniquePorts(ports: [string, string][]): string | null {
  const seen = new Set<number>();
  for (const [label, raw] of ports) {
    const err = validateAppPort(raw, label);
    if (err) return err;
    const n = Number(raw);
    if (seen.has(n)) {
      return `Port ${n} is used twice; every active and standby slot needs a unique port.`;
    }
    seen.add(n);
  }
  return null;
}

export function validateAppPorts(form: WebsiteFormState): string | null {
  if (form.kind === "wordpress") return null;
  if (form.kind !== "app") return validateAppPort(form.port, "Loopback port");
  if (form.topology === "static_spa") return null;
  return validateUniquePorts(collectAppPorts(form));
}

export type WebsiteErrors = {
  hostErr: string | null;
  idErr: string | null;
  quotaErr: string | null;
  portErr: string | null;
};
