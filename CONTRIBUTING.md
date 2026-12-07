# Contributing to RustIron

Thank you for your interest in RustIron.

## Scope and boundaries

RustIron is an open-source hosting control plane built with Rust and TypeScript (Apache-2.0).
It orchestrates mature AlmaLinux 10 infrastructure (OpenLiteSpeed, LSPHP, MariaDB, systemd, firewalld, PowerDNS, restic, and Enforcing SELinux) without reimplementing web servers, DNS servers, databases, or backup engines.

Keep these security invariants in every contribution:

- Never add arbitrary privileged command runners, shell interpolation (`shell=True` / `sh -c`), or unsanitized paths/SQL.
- Keep private signing keys outside host services, the Console backend, tests, logs, and commits.
- Treat coordinator requests, browser inputs, imported archives, and external feeds as untrusted until independently validated.
- Run tenant workloads (PHP, Node.js, Bun, EmDash, WP-CLI, archives) under scoped unprivileged identities with SELinux MCS confinement.

## Local development prerequisites

- Linux x86_64 with the Rust toolchain pinned in `rust-toolchain.toml`
- [cargo-nextest](https://nexte.st/) for the Rust tests
- Bun 1.4+ for `console/`
- Python 3.11+ and OpenSSH (`ssh-keygen`) for packaging and release tests
- Chromium (`/usr/bin/chromium` or `RUSTIRON_CHROMIUM`) for Playwright + axe WCAG 2.2 AA Console checks

## Verification before submitting a pull request

Run from the repository root with `TMPDIR=/tmp`:

```sh
cargo run --locked -q -p rustiron-build -- sqlite prepare --fetch
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo nextest run --locked --workspace --all-features   # one process per test (W1025)
cargo test --locked --workspace --all-features --doc
cargo fetch --locked
cargo build --locked --offline -p rustiron-host
target/debug/rustiron-host sbom generate target/ci-release-sbom.json
target/debug/rustiron-host sbom check target/ci-release-sbom.json
target/debug/rustiron-host sbom validate target/ci-release-sbom.json
uvx ruff@0.17.6 check --no-cache   # or: pipx run ruff==0.17.6 check --no-cache
bash scripts/check_shell.sh        # ShellCheck 0.11.0 at target/tools/shellcheck, or SHELLCHECK=path
python3 -m unittest discover -s scripts/tests -v
bun run --cwd console verify
bun run --cwd console check:browser
git diff --check
```

GitHub Actions runs the same checks on every pull request (`.github/workflows/ci.yml`), except `git diff --check`.

## Security issues

Do not open public issues for security vulnerabilities. Follow [SECURITY.md](SECURITY.md).
