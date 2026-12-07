# Changelog

All notable changes to RustIron are recorded here, newest first.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

RustIron is experimental pre-release software. No version below is a supported production release.

## [0.6.0] — 2026-12-06

### Added

- **The Updates page shows the installed and the latest signed version.** The observe feed runs the signed `rustiron-host updater check` every 6 hours, and the Console says when a newer release is out.
- **A daily backup of the Console's own data.** `rustiron-host console-backup create`, `check`, and `restore` save and check the Console's SQLite state, and `rustiron-console-backup.timer` keeps 14 days on the host.
- **Change your password in the Console.** Users & access has a password form. A change signs the account out everywhere else, wrong current passwords count toward the sign-in limit, and the change shows in Activity.
- **The page cache in a signed plan.** `rustiron plan create config-activate` takes `--page-cache-on` (with `--page-cache-recipe-digest`) and `--page-cache-off` for one served site, and the Console's page cache choice reaches the command.

### Changed

- **Commands carry what the server knows.** On a live host, Console commands fill in the host epoch, the issuer, the signer policy epoch, and the backup destination, and give each plan its own ID and a one-hour window from `NOW=$(date +%s)`.
- **The Console asks before you leave a half-filled form.** Create website, Add domain, and the submit page ask "Leave this page?" while they hold input, including on reload.
- **Long lists page.** Activity shows 50 events per page, like Websites and Operations.
- **The public export takes only files Git tracks**, and lists what it left behind.
- **The last Python checks and release tools are gone.** The SQLite preparation and the reproducible build run from the `rustiron-build` crate, and a ShellCheck check covers the tracked shell scripts.

- **Faster SQLite storage and journal reads.** `rustiron-journal` and `rustiron-core` open without duplicate validation, collapse 88 schema checks into one sorted scan, replace quadratic correlated subqueries with single-pass linear queries and prepared statements, and expose single-open observation and direct host-summary queries.
- **Faster local IPC and contract dispatch.** Local Unix-socket framing uses vectored writes (`write_vectored`) and incremental 8 KiB reads. Plan and approval decoding drops redundant canonical JSON parses, dispatches envelopes and CLI plan summaries in O(1) by `(verb, schema_version)` header, peeks method names without building a full JSON DOM, and encodes hex with lookup tables.
- **Lighter executor reads and host summaries.** `rustiron-executor` dispatches requests without DOM roundtrips, drops duplicate readoption checks, opens the journal once per observation with hash-set ejection lookups, and builds host summaries directly from the open journal without extra database opens or `rpm` calls.
- **Streaming archive hashing and faster host tooling.** `rustiron-host` and `rustiron-build` stream SHA-256 verification in 16 KiB chunks instead of loading 16 MiB–1 GiB files into memory, audit public exports in a single `RegexSet` pass, build archives through buffered single-pass hashing writers, group DNS records and errata with hash maps and binary search, and consolidate 11 `rustiron-host` integration test binaries into one harness (`tests/integration.rs`).
- **Pre-compressed Brotli and cached Console responses.** The Console build emits `.br` alongside `.gz` sidecars, and the production server caches `dist/` and `public/` assets in memory with Brotli/gzip negotiation, `ETag`/`304`, and `HEAD` support. The observation endpoint caches `O_NOFOLLOW` file reads by `(dev, ino, mtimeNs, size)` with single-flight deduplication and `ETag`/`304`/gzip responses. Account, mailbox, alias, and sign-in log writes run inside `IMMEDIATE` SQLite transactions with mail sort indexes and a cached `hasUsers` check.
- **Smaller Console bundles and lower client work.** Splitting `plan-workflow` and `host-pages` barrels, lazy-loading auth/2FA gates and `TrendChart` (Recharts), and replacing `motion/react` in bulk bars with CSS animations cuts the Console entry chunk from 754,186 B raw / 238,292 B gzip to 612,176 B raw / 200,062 B gzip / 170,914 B Brotli (-28.3% wire bytes), cuts the Host Overview initial chunk from 619,279 B to 192,715 B raw, and drops `motion/react` from Websites, Domains, and Backups. The Console also parallelizes initial fetches, short-circuits `304` refreshes, pauses polling in hidden tabs, indexes observations in linear single passes (`Map`/`WeakMap`), and memoizes chart SVG paths, search targets, and filtered lists.

### Fixed

- **Config activation names every served site.** The Console's settings command named one site; a generation serves only the sites it names, so the others would have stopped. It now lists every served site.
- **Help articles and empty pages show commands the CLI accepts.** Several articles, the Apps and Migration pages, and site maintenance showed flags that do not exist; a test now runs every article command through the CLI.
- **A signed plan that takes long is followed to its result.** After no answer, the submit page reads the recorded state until the change leaves `intent`, as the CLI does. A refused plan the server has no record of says that nothing changed.
- **Sign-in fixes.** A second-factor code signs in once. When the code step ends, the form returns to the password. An ended session shows the sign-in screen instead of a 401 message.
- **Console fixes from two test campaigns:** text wraps at 320 px and with long input; unknown site, app, and rehearsal IDs are not found instead of showing the first record; slow or failed reads no longer look like "not found" or "0 mailboxes"; a failed draft read is shown; selected states show in forced colors; and the resource chart has no hidden tab stop.
- **WordPress plugin checksums with several digests for one file** are accepted, so the real hello-dolly 1.7.2 release builds.
- **Prevented executor thread overcommit under `TasksMax=16`.** `rustiron-executor` caps concurrent active and queued requests at 8 by holding worker slots across queued entries, bounds reply threads at 4, checks thread spawn failures cleanly, and keeps accept loops running across transient errors.
- **Eliminated subprocess pipe deadlocks and busy-wait polling.** `receipt_key::run_signer` drives stdin and stdout with non-blocking `poll`, `rustiron-build` captures child output and SHA3-256 digests through `memfd_create` with timeouts, and command runners across the coordinator, MCP adapter, executor, and host tools use RAII child guards, `poll`, cumulative deadlines, and exponential backoff.
- **Fixed ZIP truncation checks, truncated `journalctl` cleanup, and malformed Console IDs.** `rustiron-build` detects oversized ZIP members before truncating (`take(limit + 1)`), the Console kills truncated `journalctl` processes immediately (reading newest-first with `-r` for agent sessions), and malformed URI escapes in coordinator proxy routes return `400 INVALID_ID`.
- **Closed async check-then-write races in Console auth and mail.** Account creation, updates, and mail catalog edits re-verify preconditions inside SQLite `IMMEDIATE` transactions after async Argon2id hashing.

### Security

- **Hardened SQLite pragmas and file modes across Rust and Console.** Rust SQLite opens enforce `trusted_schema = OFF` (verified on read-back), `cell_size_check = ON`, `temp_store = MEMORY`, `secure_delete = ON`, WAL-header refusal on rollback journals, and `schema_version` + `quick_check` + directory `fsync` on the plan store. Console SQLite opens apply `0600` permissions after WAL initialization (including `-wal` and `-shm`) with `secure_delete = ON`, `trusted_schema = OFF`, and `temp_store = MEMORY`.
- **FD-relative staging and bounded file I/O.** `rustiron-executor` uses FD-relative `openat`, `mkdirat`, `fchown`, `fchmod`, and `unlinkat` for TLS certificates (staging at `0700` and widening to `0711` via `fchmod` only before `rename`), app intake/deploy, and PostgreSQL dumps, with single-read manifest hash checks and `.env_clear()` on verification commands. Coordinator draft intake, host export copies, and Console secret loading enforce `O_NOFOLLOW` and bounded reads.
- **Hardened Console auth, replay defense, body limits, and headers.** Console auth, JSON, and P15 write routes stream-cap request bodies to block chunked-encoding memory exhaustion. TOTP replay checks persist in SQLite (`console_totp_used_codes`), the sign-in limiter tracks in-flight Argon2id bursts, `/two-factor/enable` is rate-limited, raw session tokens are stripped from auth JSON replies, five unused Better Auth paths are disabled, token comparisons use SHA-256 constant-time equality, `X-Forwarded-For` trust is gated on the configured `RUSTIRON_CONSOLE_ORIGIN`, and API routes emit HSTS under HTTPS origins.
- **Hardened host download and atomic staging paths.** `rustiron-host` and `rustiron-build` enforce `--tlsv1.2`, `--connect-timeout`, and polling deadlines on `curl` downloads, enforce recursion depth caps on directory walks, and clean up temporary staging files atomically across backups, snapshots, uninstall archives, release bundles, and updater journals.

## [0.5.0] — 2026-12-04

### Added

- **One native host tool.** `rustiron-host`, a Rust program installed at `/usr/libexec/rustiron/rustiron-host`, now does the host work that Python scripts did: the installer preflight, the install wizard, installation, product updates and rollback, uninstallation, host enrollment policy, the app packer, the firewalld zone tool, the outbound mail relay, the vendor job-tool staging (`stage-job-tools`), the DNS zone record sets, the page cache recipe, the WordPress update watch, and the WordPress and EmDash recipes, including the WordPress-to-EmDash migration. Each port was compared with the Python tool it replaces, and the host-changing ones were tried on an AlmaLinux 10 lab host with SELinux enforcing. The Python tools are removed.
- **One-command updates in Rust.** `rustiron-host updater` shows what is installed (`status`), checks the signed release channel (`check`), verifies a signed bundle and shows what it would change (`verify`, `plan`), applies it, including the Console and, with `--migrate-journal`, the journal, and rolls back to a kept update (`rollback`). Each step can be previewed before `--apply`.
- **Release tools in Rust.** `rustiron-host release-bundle` packs, signs, verifies, and indexes release bundles; `rustiron-host export-public` builds and audits the public repository. The SBOM and the security advisory watch moved too, and CI uses the Rust tools.

### Changed

- **Calmer movement between lists and details.** On Websites, Apps, Domains, and Operations, the record name moves from its list row into the detail heading and back. Filter and sort changes glide the rows of lists with 50 visible rows or fewer; search stays instant. Both follow the reduced-motion setting.
- **Release bundles carry the host tool.** From 0.5.0, a bundle must contain `rustiron-host`. To update a v0.4 host, run the `rustiron-host` from the 0.5.0 product build; keep it if you may roll back to 0.4, whose bundle does not have it.
- **A smaller Console download.** The Host overview loads about a quarter less compressed JavaScript: the build now keeps only the four animated icons it uses.
- **Faster checks.** The repository checks run in Rust, and the full check run is about 17% faster.
- **The journal opens faster on busy hosts.** A check that every command runs on the journal no longer grows with the square of its history.

### Fixed

- **Replacing a file in "Submit a signed plan".** If the new file cannot be read, the slot is now empty instead of keeping the earlier file, so an old plan or grant is not sent by mistake.
- **A coordinator answer with a malformed site entry** no longer stops the live Console views; the entry is skipped.
- **An empty mailbox change is refused.** A mailbox update that names no field now gets `400` instead of an answer that says it was saved.

## [0.4.0] — 2026-11-30

### Added

- **Checks on every pull request.** A GitHub Actions workflow runs the Rust, Python, and Console checks from `CONTRIBUTING.md`, and the public repository now builds and passes its tests on its own. The Python code is also checked with Ruff (`ruff.toml`).
- **AI agents can read RustIron's service logs.** On your server, `rustiron_service_logs` returns the newest log lines of one RustIron service (executor, coordinator, admin helper, Caddy, site cron, or scheduled backups), with known secret shapes hidden and each line cut to 600 characters. The agent's account gets no access to other services' logs: the shipped `sudoers` rule allows one exact `journalctl` command per service.
- **Five more plan types from the CLI and for AI agents.** `rustiron plan create` (and `rustiron_plan_draft`) now builds `site-update` (WordPress core, plugins, themes), `certificate-issue`, `site-quota`, `site-restore`, and `site-clone`, all checked by the closed plan contracts.
- **Every change records when it was admitted.** The journal (schema 46) keeps the time the server admitted each signed change, and the Activity page shows it. Updating a server asks for `--migrate-journal`.
- **An Activity page shows who did what.** Under Safety: each change and the key that signed it, sign-ins (including failed ones and where they came from), user changes, and AI agent sessions and drafts. Admins and Operators see everything; Viewers see the changes. The Console keeps its sign-in log for 90 days.
- **AI agents can leave a draft for you.** On your server, an agent can propose a change with `rustiron_plan_propose`. The draft appears on the Operations page under "Drafts from AI agents", with the agent's reason and its risk word; you download its exact plan, check it, sign it, and submit it. The server keeps at most 16 unsigned drafts, each until its plan expires, and never acts on them.
- **`rustiron plan grant` makes the grant for a plan.** Before, only lab scripts could make the `grant.json` you sign. The new command reads your plan, checks the grant the way the server will, and writes it; you still sign it yourself.
- **Submit a signed plan in three steps.** The new "Submit a signed plan" page takes plan.json, grant.json, and your signature, shows the server's check before anything changes, and then follows the change. If the answer is lost, "Ask the server again" can never start the change twice.
- **Update WordPress and renew HTTPS for several sites at once.** On Websites, "Update WordPress" shows one signed-plan command per chosen website; on Domains, you can now choose several domains, and "Renew HTTPS" shows one per hostname. Nothing changes until you sign and submit each plan.
- **The update check finds new releases by itself.** `rustiron-updater.py check` reads the signed `releases.json` published with each release on GitHub Releases when you give it no file or address, and checks its signature as before. `--write-result FILE` saves the answer for the Console.
- **Signed changes through an AI agent on a production server.** "Connect an AI agent" now shows how to let an agent submit a plan you signed on a production server, for one change at a time and within tighter limits (a grant lasts at most one hour), and how to turn it off again. It was tried once under supervision on a pilot server first.

### Changed

- **Config activation warns before it stops serving a site.** Every review of a `config-activate` plan says the web server then serves only the sites it names; on a host, the AI agent draft tool lists the managed sites the draft leaves out.
- **A shorter backup lock is allowed.** A backup destination may now lock backups for 7 days or more (was 30), in both the enrollment check and the backup job, which now share one value. 30 days stays the recommended default.
- **A tidier codebase, with no change in behaviour.** The largest Rust and Console files are split into smaller modules, repeated code goes through shared helpers, and every linter and formatter the project uses reports nothing. This includes `ruff format` for the Python tools, now checked on every pull request.

### Fixed

- **A unit that will not stop is no longer silent.** When an app deploy stops or disables a unit on a best-effort basis and that fails, RustIron now writes a line naming the unit to the journal; the deploy goes on as before.
- **Updating an older host.** `rustiron-updater.py` reads the journal's schema version itself, so a host installed before v0.3 is asked for `--migrate-journal` instead of being left with a stopped executor. With that flag it now leaves the services stopped, copies the journal safely, migrates it, and starts them. A failed product step says what is left and that running `apply` again finishes it.
- **No blank page while a page loads.** On a slow first load, a Console page now shows its frame until it is ready.
- **No SELinux denials when the Console restarts.** The Console service starts with `bun src/server.ts`; the updater changes that one line on existing hosts.
- **Backup receipts fetched by an AI agent verify.** `rustiron_evidence_export` now also returns `receipt_json_hex`, the exact receipt, so its signature checks; the readable fields stay escaped for safety.
- **An AI agent knows to wait while a change runs.** While an operation runs, `rustiron_operation_status` cannot answer yet; its error now says so and asks the agent to retry, instead of looking like a failure.


## [0.3.0] — 2026-11-28

### Added

- **Docs & KB in Markdown.** The Console's guides are Markdown files in `console/kb/`, the same source as the documentation site.
- **Guides for the Console web interface**, in a new "Using the Console" category: a tour, making changes, sites and apps, domains and email, backups, server pages, and users and sign-in.
- **Guides for AI agents**: what an agent can and cannot do, connecting one through the read-only `rustiron-mcp` server over SSH, and the agent skill.
- **RustIron agent skill** in `skills/rustiron/`, in the [Agent Skills](https://agentskills.io) format.
- **`rustiron-mcp` ships with the product** as `/usr/libexec/rustiron/rustiron-mcp`. The installer, the product update, and the uninstaller handle it like the other product files, so a host has the MCP server without a source build.
- **A supported SSH connection for AI agents.** The product installs `/etc/sudoers.d/rustiron-mcp`, which lets members of the new, empty `rustiron-agents` group start `rustiron-mcp` read-only as the coordinator, with its exact arguments and nothing else. Add your SSH account with `usermod -aG rustiron-agents ACCOUNT`. If you wrote that file yourself from the earlier guide, delete it before updating.
- **Host summary for the CLI and AI agents.** `rustiron host summary` and three new read-only MCP tools (`rustiron_host_summary`, `rustiron_certificate_status`, `rustiron_backup_status`) show each site's recorded state, certificates that expire or failed to renew, and each site's newest backup and restore test. The summary holds no paths, keys, plans, or receipts.
- **Plan drafts for AI agents.** `rustiron_plan_draft` builds an unsigned plan with the same code as `rustiron plan create`, and returns its fields and blast radius for you to review and sign; `rustiron_plan_draft_help` lists the verbs and their flags. Drafts sign, store, and submit nothing. The DNS verbs that read files stay CLI-only.
- **Host diagnoses for AI agents.** `rustiron_diagnoses` runs the server's own `rustiron-control --host-status --diagnose` and lists the problems it finds with what to do about each.
- **Newer MCP protocol, guides, and prompts.** `rustiron-mcp` negotiates MCP `2025-06-18` (and still speaks `2025-03-26` and `2024-11-05`), gives every tool a title and an output schema, serves every RustIron guide as a read-only resource (`rustiron://guides/<slug>`), and offers five ready-made prompts: health check, look into a site, backup readiness, prepare a change, and follow a change.
- **How to let an agent submit signed changes on a test server.** The AI agent guides now show the optional nonproduction write mode, with a sudoers rule you write yourself, and say to read a plan with `rustiron plan review-file` before you sign it. The production write mode is not recommended yet.

### Changed

- **A simpler Host overview.** One sentence says how the server is doing, four tiles show CPU, memory, disk, and uptime with a word and a meter, the resource chart draws in, and services and recent operations fold away under "Server details". Motion stops when the system or the Console asks for reduced motion.
- **Server pages say how things are first.** Metrics, services, firewall, timers, logs, diagnoses, alerts, and updates each start with one sentence built from what the server reports, with details folded away.
- **Websites, apps, databases, migrations, domains, email, backups, operations, users, and settings say how they are first**, in one sentence each.
- **Lists for a few entries or hundreds.** Websites, Domains, Apps, Databases, Backups, and Operations are lists with problems first. Search and sorting appear once a list has more than 8 entries, and pages once it is longer than one page; Settings → Rows per page now defaults to 50.
- **Choose several entries at once.** On Websites and Backups (back up now, test a restore) and Apps (restart), check the entries and pick an action: the Console shows one `rustiron plan create` command per entry to review and sign offline, then submit on the Plans page. Nothing changes from the browser, and removal is never offered in bulk.
- **"Websites" and "Backups".** The Sites and Recovery pages are now called Websites and Backups in the sidebar, the titles, the breadcrumbs, and the search. Addresses are unchanged.
- **Plans say what they do and how risky they are.** New plan, Review & sign, and a plan's page start with one sentence about the change, a risk word set by the kind of change (Low: back up, test a restore; Medium: restart an app, change a setting or password, deploy an app; High: create a website, a real restore, anything that reloads the web server for every website), who is affected, and what happens if it fails. "Check it, then sign on your computer" is always open and says not to sign from the page or an AI agent's summary; the settings, steps, and plan identity fold away under "Details".
- Shorter guide titles and summaries, simpler category names, and guides grouped by category.
- **Guides for lists and bulk actions.** The Console tour, "Make changes from the Console", "Websites & apps in the Console", and "Backups in the Console" explain long lists, choosing several entries, and the Websites and Backups names.
- New Console screenshots in the README.

### Fixed

- **One current tab at a time.** On a website's sub-pages, its Overview tab was also shown as current, and so were breadcrumb and "back to the list" links on every sub-page (also for screen readers). Links are now current only for their exact page. An unknown app tab in the address opens Overview.
- **The one-command updater works on a real host.** `rustiron-updater.py apply` lets the `nobody` user read the job-tool staging scripts and profile, works in root-owned `/var/lib/rustiron-updater` instead of `/tmp`, gives the unpacked product folder the mode the installer requires, and reads its helpers' output correctly.
- **The details drawer opens above the top bar.** On desktop its title and close button were hidden under the top bar.
- **No scrollbar beside the Console's tab rows.** Recovery, a domain's details, and an app's details showed a small vertical scrollbar at the end of their tab row.
- **Site list and site inspect work on a fresh server.** Without an imported inventory, the CLI and the MCP server now list the sites RustIron created or adopted, read from the executor journal (`inventory.source: executor_journal`), instead of answering "dependency unavailable".

### Security

- The Console can no longer connect to the executor socket. The coordinator's user is no longer a member of `rustiron-requesters`; only the coordinator service gets that group. The product update removes the membership on existing hosts; restart the Console after the update ([Runbook 38](docs/operator/38-CONSOLE-PRODUCTION-DEPLOYMENT.md)).

## [0.2.0] — 2026-11-27

### Added

- **Second factor for Admin accounts.** An Admin signs in with a TOTP code from an authenticator app. Setup shows a QR code and gives ten one-use recovery codes, stored encrypted. The server refuses an Admin's other requests until the factor is on. A host-shell command resets a lost factor ([Runbook 38](docs/operator/38-CONSOLE-PRODUCTION-DEPLOYMENT.md)).
- **Sign-in limits** per address, per account, and in total, with wait messages and no account lockout. Sign-in over the SSH tunnel is never paused.
- **Console observation feed.** The install wizard ships `rustiron-console-observe.timer`, which refreshes the host observation every 30 seconds.
- A list of all error codes in [ERROR-CODES.md](docs/technical/ERROR-CODES.md).

### Changed

- The install wizard runs the Console as the coordinator's user, the only peer that the coordinator socket accepts, so a new host shows live data.
- A Console without a live source shows "Unavailable" with the cause and what to check. It never shows sample data on a real host, and pages do not show sample content while the first observation loads.
- Console requests and coordinator replies are checked with strict Zod v4 schemas. An unknown or mistyped field gets `400`.
- The production build contains only React's production runtime, and hashed assets are served gzip-compressed.
- The Console is split by route, with view transitions between routes and drawers.
- A session expires after 12 hours without use.
- Internal refactors: one admission path for signed verbs, one generation module for OpenLiteSpeed and Caddy configuration, and streamed database dumps and restores.

### Fixed

All 25 findings of the v0.2 QA run (exploratory testing and Bombadil property-based fuzzing), each with its own change. Among them:

- The product updater creates the product and state folders that an older install lacks, and removes them on rollback. Hosts installed before 0.1.1 now update without manual steps.
- Confirmation before an account or a mail forwarder is deleted.
- Mail forwarders cannot loop or hide a mailbox, and mailbox domains must be domains that the host serves.
- Account forms show a message on each field. Sign-in keeps the page that was requested.
- Wizards show a command only for valid input.
- Coordinator reply errors keep their HTTP status. Host log line counts outside 10–200 are clamped instead of reset.
- An unknown domain shows a "not found" state. Breadcrumbs show values as written.

### Security

- The Better Auth endpoints that return or take a raw session token (`/get-session`, `/list-sessions`, `/revoke-session`) answer `404`.
- The root helper unit has a tighter systemd sandbox.
- The MCP adapter has a deadline per stdio line, and its write gate decodes only closed contract grants.

## [0.1.1] — 2026-11-27

### Added

- **Full-stack app topologies** on Node.js 22 or Bun 1.4. There are four signed app shapes: `static_spa`, `backend_api`, `fullstack_split` (static frontend and `/api` backend), and `fullstack_dual_ssr` (SSR frontend and API backend).
- **Confined Caddy edge.** Optional Caddy 2.10 ingress with HTTP/3, WebSockets, and unbuffered SSE, confined in `rustiron_caddy_t`. Modes: `caddy_only`, `caddy_multi_ip`, and `caddy_edge_over_ols`, which bridges WordPress sites to OpenLiteSpeed over loopback. The admin API listens only on a `0700` Unix socket, and `rustiron-acme` stays the only certificate issuer.
- **Blue/green cutover.** A deploy starts and health-checks a standby slot, then reloads Caddy onto it without a restart.
- **Database per app:** `none`, `sqlite`, `mariadb`, or `postgresql_18` (PGDG 18.7 or later, loopback and SCRAM-SHA-256 only), each in its own SELinux app domain.
- **Deterministic packager.** `packaging/rustiron-app-pack.py` turns a build output into a byte-reproducible bundle and manifest, with 6 framework presets. It refuses symlinks, special files, and `.env` files.

### Security

- An app port with an SELinux type that the app cannot use is refused at plan creation and at admission.
- The Console refuses a request body over 1 MiB.
- Database restores and PostgreSQL dumps run as the site role, never as a superuser.

See [Modern Apps](docs/technical/MODERN-APPS.md) and [Runbook 32: Modern Apps](docs/operator/32-MODERN-APPS.md).

## [0.1.0] — 2026-11-26

First public pre-release.

### Added

- Rust control plane workspace (`contracts`, `core`, `control`, `cli`, `journal`, `executor`). Every privileged change needs an off-host SSHSIG-signed plan, and tenants are isolated with enforcing SELinux and MCS categories.
- Console Admin Panel built with React 19, strict TypeScript, Bun, Tailwind CSS v4, and Coss UI. It has a full-screen Better Auth sign-in, strict CSP and HSTS headers, 43 routes, and built-in documentation.
- AlmaLinux 10 installation wizard, signed release bundler, updater with rollback, SELinux policy modules, and public technical and operator documentation.

[0.3.0]: https://github.com/PerkyZZ999/RustIron/commit/c1b390b
[0.2.0]: https://github.com/PerkyZZ999/RustIron/commit/09f43bc
[0.1.1]: https://github.com/PerkyZZ999/RustIron/commit/f551f4f
[0.1.0]: https://github.com/PerkyZZ999/RustIron/commit/443e904
