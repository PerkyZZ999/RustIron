<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/brand/horizontal-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="docs/assets/brand/horizontal-light.svg" />
  <img alt="RustIron" src="docs/assets/brand/horizontal-dark.svg" height="64" />
</picture>

### Open-source Linux hosting control plane

RustIron runs on **AlmaLinux 10** and uses Rust and TypeScript.
RustIron manages **WordPress** and **EmDash CMS**.
Host full-stack **Node.js 22** and **Bun 1.4** apps or static SPA apps.
OpenLiteSpeed or a confined **Caddy HTTP/3** edge serves web traffic.
RustIron manages existing web, DNS, database, firewall, and backup services.
The host uses SELinux MCS in enforcing mode. Privileged operations require off-host SSHSIG signatures.

<p>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/License-Apache--2.0-4169E1?style=flat-square" /></a>
  <img alt="Status: Experimental Pre-Release" src="https://img.shields.io/badge/Status-Experimental%20Pre--Release-D97706?style=flat-square" />
  <img alt="Rust 1.99.1 · Edition 2024" src="https://img.shields.io/badge/Rust-1.99.1%20%7C%202024-CE412B?style=flat-square&logo=rust&logoColor=white" />
  <img alt="TypeScript · React 19 · Bun 1.4" src="https://img.shields.io/badge/Console-React%2019%20%C2%B7%20Bun%201.4-3178C6?style=flat-square&logo=typescript&logoColor=white" />
  <img alt="AlmaLinux 10 · Enforcing SELinux" src="https://img.shields.io/badge/Target-AlmaLinux%2010%20%C2%B7%20SELinux-0F4266?style=flat-square&logo=almalinux&logoColor=white" />
  <img alt="Security: Off-Host SSHSIG" src="https://img.shields.io/badge/Security-Off--Host%20SSHSIG-10B981?style=flat-square" />
  <img alt="Accessibility checks: Playwright and axe" src="https://img.shields.io/badge/Console%20A11y-Playwright%20%2B%20axe-2563EB?style=flat-square" />
</p>

<p>
  <a href="#whats-new-in-v06">What's New</a> ·
  <a href="#console-admin-panel">Screenshots</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#key-features">Key Features</a> ·
  <a href="#supported-stack">Supported Stack</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#installation--signed-updates">Install &amp; Updates</a> ·
  <a href="#security-model">Security</a> ·
  <a href="#documentation">Documentation</a>
</p>

</div>

> [!NOTE]
> **Experimental pre-release software.** No production-supported release exists yet. Review [SECURITY.md](SECURITY.md) before exposing any management surface.
> Website HTTP/HTTPS traffic bypasses RustIron completely — if management stops, hosted sites keep serving uninterrupted.

---

## What's New in v0.6

| Area | What changed |
| :--- | :--- |
| **Faster and leaner** | Quicker journal and SQLite reads, lighter local IPC, streamed archive hashing, and a main Console bundle about 28% smaller on the wire, serves Brotli with caching, and pauses polling in hidden tabs. |
| **Hardened** | Stricter SQLite settings and file modes, file staging relative to open folders, capped request bodies, second-factor codes that sign in once, and no subprocess deadlocks or executor thread overcommit. |
| **Updates you can see** | The Updates page shows the installed and the latest signed version; the host checks the signed channel every 6 hours. |
| **Safer Console workflows** | Commands carry what the server knows, every help-article command is tested against the CLI, the page cache reaches the signed plan, and half-filled forms ask before you leave. |
| **Your account and data** | Change your password in the Console (other sessions end), and a daily backup of the Console's own data. |
| **Tested twice over** | Two Console test campaigns, as an operator and as an attacker, fixed more than 20 issues, each with a test. |

Earlier versions and the full notes for each release are in the [Changelog](CHANGELOG.md).

---

## Console Admin Panel

The Console uses **React 19**, strict **TypeScript**, **Bun**, **Tailwind CSS v4**, and **Coss UI (`@base-ui/react`)**.
The Console has a Matte Charcoal & Royal Blue default theme, an adaptive light theme, and full-screen Better Auth sign-in.
The browser suite covers **49 routes** and includes automated accessibility checks with Playwright and axe.
Pages open with a status summary. Operators can page through long lists.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshots/console-overview-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/screenshots/console-overview-light.png" />
    <img alt="RustIron Console Admin Panel — Host Overview" src="docs/assets/screenshots/console-overview-dark.png" width="100%" />
  </picture>
  <sub><b>Host Overview</b> — One sentence on how the server is doing, CPU, memory, disk, and uptime tiles, an interactive resource history chart, and open host findings. Automatically adapts to your GitHub dark or light theme.</sub>
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <img alt="RustIron Console — Websites list with three websites chosen for a bulk backup" src="docs/assets/screenshots/console-websites-bulk-dark.png" width="100%" />
      <p align="center"><sub><b>Websites &amp; Bulk Actions</b> — Problems first, with search, sorting, and pagination. Select the websites to back up or test a restore. The Console writes one signed-plan command per website.</sub></p>
    </td>
    <td width="50%" valign="top">
      <img alt="RustIron Console — Apps and Slide-Over Inspector Drawer" src="docs/assets/screenshots/console-apps-drawer-dark.png" width="100%" />
      <p align="center"><sub><b>Apps &amp; Slide-Over Inspector</b> — On-demand detail drawer for Node.js 22, Bun 1.4, and EmDash CMS workloads: runtime, service, limits, secret names, and backups.</sub></p>
    </td>
  </tr>
  <tr>
    <td colspan="2" align="center" valign="top">
      <img alt="RustIron Console — Integrated Documentation and Knowledge Base" src="docs/assets/screenshots/console-kb-dark.png" width="50%" />
      <p align="center"><sub><b>Integrated Docs &amp; Knowledge Base (<code>/help</code>)</b> — 26 step-by-step guides, runbooks matched to the current host state, copyable CLI recipes, and a 38-runbook directory.</sub></p>
    </td>
  </tr>
</table>

<details>
  <summary>Preview Light Theme (Host Overview)</summary>
  <br />
  <img alt="RustIron Console Admin Panel — Light Theme Overview" src="docs/assets/screenshots/console-overview-light.png" width="100%" />
</details>

---

## Architecture

RustIron enforces a strict privilege boundary between **unprivileged observation**, **off-host cryptographic authorization**, and **confined privileged execution**.

```mermaid
flowchart TB
    subgraph Operator["Operator Surface (Unprivileged)"]
        UI["Console Admin Panel<br/>127.0.0.1:4319 · Better Auth · CSP/HSTS"]
        CLI["RustIron CLI<br/>rustiron · rustiron-plan"]
        MCP["Read-Only Local MCP<br/>rustiron-mcp (stdio)"]
    end

    subgraph Control["Control Plane (Unprivileged Service)"]
        COORD["Coordinator<br/>rustiron-control · Bounded Unix Socket"]
    end

    subgraph Custody["Off-Host Signing Custody"]
        SIGNER["Operator Signing Key<br/>OpenSSH SSHSIG · rustiron-plan-v1"]
    end

    subgraph Privileged["Confined Privileged Boundary"]
        EXEC["Executor<br/>rustiron-executor · Peer UID &amp; SELinux Check"]
        JRN["SQLite Durable Journal<br/>Replay &amp; Blast-Radius Guard"]
    end

    subgraph Host["AlmaLinux 10 Host Workloads (Per-Site UID · SELinux MCS · XFS Quotas)"]
        OLS["OpenLiteSpeed 1.9 + LSPHP 8.4<br/>rustiron_php_t"]
        CADDY["Caddy 2.10 Edge · HTTP/3<br/>rustiron_caddy_t (optional)"]
        APPS["Node.js 22 / Bun 1.4 / EmDash 1.6<br/>rustiron_app_t"]
        DATA["MariaDB 10.11 · PostgreSQL 18.7 · PowerDNS 5.1<br/>firewalld · restic · Postfix Relay"]
    end

    VISITOR["Website Visitors (HTTP/HTTPS)"] ==>|"Direct traffic — bypasses RustIron"| OLS
    VISITOR ==>|"Direct traffic (Caddy modes)"| CADDY
    CADDY -->|"Loopback"| APPS
    CADDY -.->|"A1 loopback bridge"| OLS
    UI --> COORD
    CLI --> COORD
    MCP --> COORD
    COORD -->|"Canonical Plan + Signed Grant"| EXEC
    SIGNER -.->|"Offline SSHSIG Signature"| EXEC
    EXEC <--> JRN
    EXEC -->|"Fixed Scoped Operations"| OLS
    EXEC -->|"Fixed Scoped Operations"| APPS
    EXEC -->|"Fixed Scoped Operations"| CADDY
    EXEC -->|"Fixed Scoped Operations"| DATA
```

---

## Key Features

| Area | Capabilities |
| :--- | :--- |
| **Separate-Custody Signed Operations** | Every privileged host mutation requires a canonical JSON plan and an off-host OpenSSH SSHSIG grant (`rustiron-plan-v1`), independently validated by `rustiron-executor` against peer identity, blast-radius budgets, non-replay admission marks, and durable SQLite intent. |
| **Hard Multi-Layer Tenant Isolation** | Per-site Linux accounts, XFS disk quotas, systemd hardening (`IPAddressDeny=any`, `PrivateNetwork=yes` for workers), and Enforcing SELinux MCS types (`rustiron_php_t`, `rustiron_app_t`, `rustiron_mail_relay_t`) confine WordPress pools, Node/Bun/EmDash apps, and mail relays. |
| **Hardened Console Admin Panel** | Full-screen Better Auth login lockdown (`Admin` / `Operator` / `Viewer` RBAC, `HttpOnly; SameSite=Strict; Secure`, rate-limited setup & sign-in), `Host` allowlisting (`421`), zero CORS, and strict CSP/HSTS/`X-Frame-Options: DENY`/`Permissions-Policy`/COOP/CORP headers on every HTML, static, and API route. |
| **Web, App & CMS Lifecycle** | Manage WordPress (with LiteSpeed Page Cache & credential rotation), static/alias/reverse-proxy sites, full-stack Node.js 22 & Bun 1.4 apps (4 topologies, blue/green cutover), EmDash 1.6.0 CMS, PowerDNS 5.1 authoritative zones, ACME TLS certificates, MariaDB, PostgreSQL 18.7 & SQLite databases, and CyberPanel / WXR migrations. |
| **Observability & Recovery** | Live host health diagnoses, version support-matrix tracking, firewall zone controls, systemd timers & WP-Cron visibility, redacted live `systemd-journal` Server Logs, immutable `restic` backups with guided restore probes, and an integrated searchable Knowledge Base (`/help`). |
| **Installer, Bundler & Atomic Updater** | Interactive & non-interactive AlmaLinux 10 install wizard (`rustiron-host install-wizard`), deterministic signed release bundler (`rustiron-host release-bundle`, namespace `rustiron-release-v1`), and one-command atomic updater with rollback (`rustiron-host updater`). |
| **Safe AI / MCP Inspection** | Workstation-local read-only stdio MCP server (`rustiron-mcp`) with recursive control-character and Unicode Bidi sanitization and zero host mutation authority by default. |

---

## Supported Stack

Exact version floors and upstream end-of-life dates are tracked in [`crates/control/support-matrix.json`](crates/control/support-matrix.json) ([Support Matrix](docs/technical/SUPPORT-MATRIX.md)).

| Component | Target Series | Role |
| :--- | :--- | :--- |
| **AlmaLinux** | `10` (`x86_64`, Enforcing SELinux, systemd) | Required host OS |
| **OpenLiteSpeed** | `1.8` / `1.9` | Required HTTP/3 web server & reverse proxy (WebAdmin disabled) |
| **LSPHP** | `8.4` (`8.3` supported alongside) | Required per-site WordPress PHP workers (`rustiron_php_t`) |
| **MariaDB** | `10.11 LTS` | Required loopback-only relational database |
| **firewalld · restic · Certbot** | Host packages | Required network zone, encrypted backups, and ACME TLS |
| **Node.js · Bun** | `22 LTS` / `1.4` | Optional modern JS/TS app runtimes & Console server |
| **Caddy** | `2.10+` | Optional confined HTTP/3 edge ingress for full-stack apps (`rustiron_caddy_t`) |
| **PostgreSQL** | `18.7+` (PGDG) | Optional loopback-only per-app database (`postgresql_18`) |
| **EmDash CMS** | `1.6.0` | Optional Node.js + SQLite WAL/FTS5 CMS (`rustiron_app_t`) |
| **PowerDNS Authoritative** | `5.1` | Optional authoritative DNS zones & TSIG AXFR |
| **Postfix** | Loopback relay | Optional per-site Unix-socket outbound mail relay |

---

## Repository Layout

| Path | Description |
| :--- | :--- |
| [`crates/`](crates/) | Rust workspace (`contracts`, `core`, `control`, `cli`, `journal`, `executor`) — Edition 2024, `unsafe_code = "deny"` |
| [`console/`](console/) | Console Admin Panel — React 19, TypeScript, Bun, Tailwind CSS v4, Coss UI, Better Auth, Playwright + axe e2e suite |
| [`packaging/`](packaging/) | AlmaLinux 10 installer wizard, atomic updater, systemd units, SELinux policy modules, firewall & recipe scripts |
| [`policy/`](policy/) | Core SELinux policy sources (`rustiron_executor`, `rustiron_coordinator`, `rustiron_admin`, workload types) |
| [`scripts/`](scripts/) | Verification gates, pinned native SQLite builder, and signed release bundle tooling |
| [`fuzz/`](fuzz/) | Standalone cargo-fuzz workspace across canonical plans, grants, and DNS zone parsers |
| [`docs/`](docs/) | Public technical specifications, threat model, design tokens, brand assets, and operator runbooks |

---

## Quick Start

### Prerequisites

- **Linux** (`x86_64`) with a C compiler (`gcc` / `clang`) for the pinned SQLite amalgamation
- **Rust `1.99.1`** (automatically picked up via [`rust-toolchain.toml`](rust-toolchain.toml))
- **Python `3.12+`** and **Bun `1.4+`**

### Build & Run Locally

```sh
# 1. Fetch & compile the pinned native SQLite amalgamation
cargo run --locked -q -p rustiron-build -- sqlite prepare --fetch

# 2. Build and test the Rust workspace
cargo test --locked --workspace --all-features

# 3. Verify and launch the Console Admin Panel (loopback-only http://127.0.0.1:4319)
bun install --cwd console
bun run --cwd console verify
bun run --cwd console dev
```

See [Local Development Guide](docs/technical/LOCAL-DEVELOPMENT.md) and [Console Guide](console/README.md) for fixture vs. live host observation modes and browser accessibility checks.

---

## Installation & Signed Updates

For AlmaLinux 10 hosts, RustIron ships an interactive setup wizard, a signed release bundler, and an atomic rollback updater:

```sh
# Build the product and the host tool on AlmaLinux 10 (prints the staging root)
sh packaging/stage-product.sh EXISTING_OUTPUT_PARENT
HOST_TOOL=target/product-staging/release/rustiron-host

# Interactive AlmaLinux 10 host installation wizard
sudo "$HOST_TOOL" install-wizard --interactive

# Pack & sign a unified release bundle (off-host signing workstation, namespace rustiron-release-v1)
"$HOST_TOOL" release-bundle sign MANAGEMENT_ROOT/SHA256SUMS --key ~/.ssh/rustiron_release_ed25519
"$HOST_TOOL" release-bundle pack --version 0.6.0 --git-commit COMMIT --management-root MANAGEMENT_ROOT --console-dir console --out-dir dist-release
"$HOST_TOOL" release-bundle sign dist-release/rustiron-0.6.0-almalinux10-x86_64.tar.gz --key ~/.ssh/rustiron_release_ed25519

# Verify, preview, and apply a signed bundle on the host; roll back to a kept update if needed
sudo /usr/libexec/rustiron/rustiron-host updater plan --bundle rustiron-0.6.0-almalinux10-x86_64.tar.gz --release-signers /etc/rustiron/release-allowed-signers --release-signer-id release_signer
sudo /usr/libexec/rustiron/rustiron-host updater apply --bundle rustiron-0.6.0-almalinux10-x86_64.tar.gz --release-signers /etc/rustiron/release-allowed-signers --release-signer-id release_signer
```

On a v0.4 host, which has no installed `rustiron-host`, run the updater from the 0.6.0 product build (`"$HOST_TOOL" updater ...`).

```

See [Packaging & Installer Guide](packaging/README.md), [Release Bundler Guide](scripts/release/README.md), [Runbook 16: Product Update](docs/operator/16-PRODUCT-UPDATE.md), and [Runbook 38: Console Production Deployment](docs/operator/38-CONSOLE-PRODUCTION-DEPLOYMENT.md).

---

## Security Model

- **Zero on-host signing keys:** Private plan (`rustiron-plan-v1`) and release (`rustiron-release-v1`) keys never live on managed servers or inside the Console.
- **Fail-closed executor:** `rustiron-executor` refuses unknown ownership, symlinks/hardlinks (`O_NOFOLLOW`), unsigned/replayed plans, oversized requests, and unexplained host drift.
- **Console defaults.** The Console binds to loopback (`127.0.0.1:4319`). First-run setup requires a token in production. Better Auth handles sign-in. The Console returns `405` for disabled write workflows and mail mutations. The Console applies the D-090 security headers.
- **Vulnerability reporting:** Never open public issues for security vulnerabilities — follow [SECURITY.md](SECURITY.md).

---

## Documentation

| Guide | Purpose |
| :--- | :--- |
| [Documentation Index](docs/README.md) | Complete map of public technical contracts and operator runbooks |
| [Project Brief](docs/PROJECT_BRIEF.md) | Product intent, scope, and design principles |
| [Architecture](docs/technical/ARCHITECTURE.md) & [Specification](docs/technical/SPEC.md) | Trust boundaries, privilege model, and 23-verb closed operation catalogue |
| [Threat Model](docs/technical/THREAT_MODEL.md) & [Security Policy](SECURITY.md) | Adversary assumptions, isolation guarantees, and disclosure process |
| [Console Admin Panel Guide](console/README.md) & [Backend Boundary](docs/technical/CONSOLE-BACKEND.md) | Console architecture, auth/RBAC, CSP/HSTS headers, and live IPC |
| [Operator Runbooks](docs/operator/README.md) | Step-by-step guides for enrollment, updates, backups, DNS, TLS, and recovery |
| [Design Tokens](docs/DESIGN.md) | Approved Matte Charcoal & Royal Blue visual design system |
| [Changelog](CHANGELOG.md) | Notes for each released version |
| [Contributing](CONTRIBUTING.md) | Coding standards, local verification gates, and pull request workflow |

---

## License

RustIron source code is licensed under the **Apache License 2.0** — see [LICENSE](LICENSE).
External infrastructure services retain their own licenses. RustIron is an independent open-source project and claims no affiliation with the Rust Foundation.
