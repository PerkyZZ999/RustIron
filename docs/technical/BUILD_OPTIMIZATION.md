# Rustiron build performance and storage optimization

Updated: 2026-12-02.
Scope: Cargo workspace profiles, linkers, compiler caching, dependency and test layout, build artifact storage on XFS, compilation parallelism, and agent validation workflows.
Toolchain: `rustc 1.99.1` (`LLVM 23.1.1`), `cargo 1.99.1`, `x86_64-unknown-linux-gnu`.

## Executive summary

This engineering audit measures and optimizes the Rust compilation pipeline and `target/` artifact storage for Rustiron.
The changes preserve application behavior, security boundaries, release optimization, crash diagnostics, and dependency reproducibility.

The workspace has a lean dependency graph with zero duplicate crate versions and 54 external crates in the main build.
Four root causes drove compilation overhead and disk bloat:

1. Cargo's default `dev` profile emitted full DWARF debug info (`debug = 2`) for workspace crates and external dependencies.
2. Six workspace crates compiled 120 separate integration test executables. Each binary linked `libsqlite3.a` and workspace libraries separately.
3. Three batch verification gates (`scripts/check_features.py`, `scripts/check_fuzz.py`, and `just product-profile`) wrote non-reusable incremental caches into separate `target/` subdirectories. One long-lived XFS checkout accumulated 41 GiB in `target/`.
4. Default 16-job parallelism on an 8-core / 16-thread CPU oversubscribed LLVM codegen and linking. Peak RAM rose by 41% without improving throughput.

Implemented repository changes deliver measurable reductions across time, memory, and disk usage:

- Cold full-test `target/` size drops by 76.2% (8.42 GiB to 2.01 GiB). File count drops by 50.0% (14,983 to 7,489 files).
- Cold test compilation wall time drops by 38.1% (40.44 s to 25.04 s). CPU time drops by 51.5% (281.4 s to 136.6 s).
- Incremental workspace test rebuilds after a `rustiron-contracts` edit drop by 53.4% (15.61 s to 7.28 s) with 30.5% lower peak RSS.
- Steady-state `target/features` (`125.1 MiB`) and `target/product-profile` (`413.6 MiB`) shrink by over 96%.
- All 12 release executables stay byte-size identical (`42,789,000` bytes total), and all 2,062 workspace tests pass.

## Initial findings

### Workspace architecture and dependencies

The root workspace (`Cargo.toml`, resolver `3`, edition `2024`, MSRV `1.99.1`) contains seven crates (`rustiron-contracts`, `rustiron-core`, `rustiron-journal`, `rustiron-control`, `rustiron-cli`, `rustiron-executor`, and `rustiron-host`) producing 12 binary targets.
The separate unpublished fuzz workspace in `fuzz/Cargo.toml` defines 28 `libFuzzer` targets.

Key audit observations:

- `cargo tree --workspace --duplicates` finds zero duplicate crate versions.
- `.cargo/config.toml` directs `libsqlite3-sys` to link the verified static SQLite 3.54.1 archive (`target/native/sqlite-3.54.1/lib/libsqlite3.a`). Cargo builds skip compiling the SQLite C amalgamation.
- `crates/cli/Cargo.toml` listed `rustiron-core` in both `[dependencies]` and `[dev-dependencies]`.
- `crates/host/Cargo.toml` enabled `rusqlite/backup`, while `crates/core` and `crates/journal` omitted `backup`. Targeted commands (`-p rustiron-journal` or `-p rustiron-cli`) recompiled `rusqlite` and downstream crates because features differed from `--workspace`.
- `crates/cli/build.rs` watches `console/kb` to embed Markdown guides into `rustiron-mcp`. `crates/executor/build.rs` checks whether `lab/` exists. Neither script invalidates builds during normal Rust source edits.
- `console/` builds independently with Bun. Only `console/src/cli-commands.test.ts` and the CI `console` job invoke `cargo build -p rustiron-cli --bins`.

### Toolchain and linker baseline

`rustc 1.99.1` on `x86_64-unknown-linux-gnu` ships and invokes bundled `rust-lld` (`LLD 23.1.1`) by default.
`readelf -p .comment` confirms `rust-lld` links release executables with no extra Cargo configuration.
`ldd` confirms `rustiron-s02-executor` links dynamically only against `libm.so.6`, `libgcc_s.so.1`, `libc.so.6`, and `ld-linux-x86-64.so.2`, with SQLite linked statically.

### Storage and XFS filesystem audit

The primary project drive uses XFS (`agcount=16`, `bsize=4096`, `crc=1`, `finobt=1`, `reflink=1`, `lazy-count=1`) mounted with `rw,noatime,inode64,logbufs=8,logbsize=32k,noquota`.
These settings already suit parallel Cargo I/O: 16 allocation groups match 16 hardware threads, and `noatime` avoids read-triggered inode writes.
Because XFS provides no transparent compression, every byte written to `target/` consumes physical NVMe blocks directly.

An inspection of a long-lived active checkout on XFS measured 41 GiB in `target/` across five subdirectories:

| Directory | Measured size | Primary cause |
| --- | --- | --- |
| `target/product-profile/debug` | 12 GiB | 7.8 GiB stale `incremental/` (241 dirs) + 4.1 GiB `deps/` |
| `target/debug` | 9.1 GiB | 5.6 GiB `deps/` (169 executables = 5.0 GiB) + 3.4 GiB `incremental/` |
| `target/fuzz-host/debug` | 8.1 GiB | 5.8 GiB stale `incremental/` (346 dirs) + 1.7 GiB `deps/` + 537 MiB `examples/` |
| `target/fuzz-instrumented` | 7.1 GiB | 28 ASan + `--build-std` release fuzz binaries (`116 MiB` each) and build outputs |
| `target/features/debug` | 3.9 GiB | 3.5 GiB un-reusable `incremental/` (204 dirs from random temp paths) |
| `target/release` + `target/product-staging` | 334 MiB | Compact release artifacts |
| `target/doc` | 121 MiB | `rustdoc` HTML and search index |

A workstation-global `sccache` directory used another 11 GiB at its 10 GiB configured cap.
`sccache --show-stats` showed a 25.5% Rust hit rate and 66.9% non-cacheable calls (`incremental` and `crate-type (bin)`).

## Identified bottlenecks

1. **Unbounded debug information in development and test builds:** Without a workspace `[profile.dev]`, Cargo defaulted to `debug = 2` for every crate and external dependency. One clean `cargo test --workspace --all-features --no-run` generated 8,621.5 MiB across 14,983 files.
2. **123 separate integration test executables:** Cargo compiled and linked every top-level file under `crates/*/tests/*.rs` as a separate binary (`40` to `71 MiB` each in debug mode). A one-line edit in `rustiron-contracts` forced relinking across all 123 binaries (`15.61 s`, `5,849 MiB` peak RSS).
3. **Critical-path crate compilation:** `cargo build --timings` identified `rustiron-contracts` (`16.88 s` dev, `31.04 s` release from `serde_derive` expansion) and `rustiron-executor` (`12.64 s` dev, `19.12 s` release) as the main serial bottlenecks.
4. **Leaked incremental caches in batch verification scripts:** `scripts/check_features.py` copies sources into a new temporary directory on every run, preventing incremental reuse. `scripts/check_fuzz.py` and `just product-profile` also accumulated gigabytes of stale incremental directories across runs.
5. **Feature-unification mismatch on `rusqlite`:** Targeted single-crate commands omitted `rusqlite/backup` and recompiled `rusqlite` plus dependent workspace libraries alongside `--workspace` builds.
6. **Thread oversubscription at `-j 16` and uncapped `mold`:** Default `-j 16` ran slower than `-j 12` on test builds (`37.34 s` vs `31.27 s`) with 936 MiB higher peak RSS. Parallel linking with uncapped `mold` drove system load above 39.
7. **Workstation `~/.cargo/config.toml` override shadowing `line-tables-only`:** A user-level `[profile.dev] debug = 1` sets `limited` debug info (`-C debuginfo=1`). That setting overrides `Cargo.toml`'s `debug = "line-tables-only"` upward and adds 154 MiB to dev builds and 386 MiB to test builds.

## Implemented optimizations

### 1. Workspace development profile (`Cargo.toml`)

Added `[profile.dev]`, `[profile.dev.package."*"]`, and `[profile.dev.build-override]` in `Cargo.toml`.
Workspace crates emit `debug = "line-tables-only"`, which retains file names and line numbers in `RUST_BACKTRACE=1` output.
Direct panic testing and `readelf -S .debug_line` confirmed line-table emission.
External dependencies and build scripts omit DWARF debug info (`debug = false`).
`[profile.test]` inherits these settings automatically without duplicating artifacts, and `[profile.release]` remains unchanged.

Isolated impact on clean builds (vs `debug = 2`):

- Cold dev `target/`: `1,697.6 MiB` -> `987.5 MiB` (`-41.8%`).
- Cold test `target/`: `8,621.5 MiB` -> `4,051.8 MiB` (`-53.0%`).
- Cold dev wall / CPU: `21.70 s` / `95.5 s` -> `17.06 s` / `69.4 s` (`-21.4%` wall, `-27.3%` CPU).

### 2. Integration test consolidation via `autotests = false`

Six workspace crates (`contracts`, `core`, `control`, `cli`, `journal`, and `executor`) now set `autotests = false` and declare one `[[test]] name = "integration"` harness (`tests/integration.rs`).
`crates/executor/Cargo.toml` keeps `product_profile` as a separate `[[test]]` target for product-profile gates.
`crates/host` stays unchanged to avoid merge conflicts with active v0.5 host-port work.
All existing test files remain at their original paths, preserving `include_str!` paths, documentation links, and export allowlists.
In `crates/journal/tests` and `crates/executor/tests`, `mod support;` now compiles once at the `integration.rs` root instead of 31 separate times.
`crates/executor/tests/admission.rs` updates its subprocess `--exact` filter to `admission::power_loss::w214_power_loss_child`.

Isolated impact on top of the dev profile change:

- Integration test executables: `123` -> `10` (all 2,062 tests preserved and verified with `cargo nextest`).
- Cold test `target/`: `4,051.8 MiB` (`14,983` files) -> `2,054.7 MiB` (`7,489` files, `-49.3%` additional size reduction, `-76.2%` total vs baseline).
- Cold test compile wall / CPU: `33.99 s` / `221.1 s` -> `25.04 s` / `136.6 s` (`-38.1%` wall, `-51.5%` CPU vs baseline).
- Incremental `rustiron-contracts` test rebuild: `15.61 s` (`5,849 MiB` RSS) -> `7.28 s` (`4,064 MiB` RSS, `-53.4%` wall, `-30.5%` RSS).

### 3. Dependency and feature unification

- Added `"backup"` to `[workspace.dependencies] rusqlite` in `Cargo.toml`. `Cargo.lock` stays byte-identical with zero new crates. Targeted commands such as `cargo build -p rustiron-journal --example journal_fixture` reuse compiled `rusqlite` and workspace libraries without recompilation.
- Removed the redundant `rustiron-core.workspace = true` line from `[dev-dependencies]` in `crates/cli/Cargo.toml`.

### 4. Batch gate and CI cache hygiene

- Set `CARGO_INCREMENTAL=0` in `scripts/check_features.py`. `target/features` drops from `3.9 GiB` to `125.1 MiB` (`819` files) with `0.0 MiB` growth across repeated runs (`9.39 s` warm run).
- Set `CARGO_INCREMENTAL=0` in `scripts/check_fuzz.py` and added the matching `[profile.dev]` block to `fuzz/Cargo.toml`. After a full `rust-tc fuzz-check` run, `target/fuzz-host` measures `309 MiB` compared to `8.1 GiB` previously (`-96.2%`), while instrumented release fuzz builds stay unchanged.
- Set `CARGO_INCREMENTAL=0` and unset `CARGO_ENCODED_RUSTFLAGS` in `justfile`'s `product-profile` recipe. Fresh `target/product-profile` size measures `413.6 MiB` (`657` files, `0` incremental session directories) compared to `12 GiB` previously observed.
- Set `CARGO_INCREMENTAL: "0"` in `.github/workflows/ci.yml` so CI caches stay compact and skip un-reusable incremental shards.

## Rejected optimizations and their justification

| Candidate | Measured outcome | Reason for rejection |
| --- | --- | --- |
| `profile.dev.split-debuginfo = "unpacked"` | Saved only `201 MiB` (`5%`) on test target while multiplying file count from `14,983` to `40,431` (`.dwo` shards) | 2.7x inode and metadata blowup degrades XFS directory scans, cleanup, and CI cache archiving |
| `profile.dev.build-override.opt-level = 2` | Cold test CPU increased `+5.9%` (`234.2 s` vs `221.1 s`); cold dev saved only `1.0 s` CPU | Workspace has only two small proc-macros (`serde_derive`, `clap_derive`); optimization cost exceeds macro speedup |
| `profile.dev.package."*".opt-level = 1` | Cold dev wall jumped `+54%` (`26.24 s` vs `17.06 s`), CPU doubled (`142.4 s` vs `69.4 s`), RSS jumped `+587 MiB`; test run saved only `7.6 s` | Unacceptable compile-time and RAM regression for minor test runtime gain |
| `profile.dev.debug = 0` | Saved `192 MiB` on dev target vs `line-tables-only` | Removes file names and line numbers from workspace panic backtraces |
| `profile.release.codegen-units = 16` | Faster cold release wall (`53.38 s` vs `95.68 s`), but `+13%` higher CPU (`500.8 s` vs `443.0 s`), `+17.5%` larger binaries (`50.27 MiB` vs `42.79 MiB`), and `+8.6%` slower `rustiron-review` median (`1.010 ms` vs `0.930 ms`) | Violates production binary size and runtime preservation requirements |
| Mandatory `mold` linker in repo config | `rust-lld` is already built into Rust 1.99.1, matches `mold` on incremental edits (`0.61 s` vs `0.72 s`), produces smaller binaries (`-1.4%` release, `-4.1%` test), and avoids thread oversubscription (`mold` hit load `39.8` under parallel `-j 12` test linking) | External system dependency with worse parallel contention and larger binaries than built-in `rust-lld` |
| Mandatory `sccache` for local Rustiron dev | `0%` hit rate across distinct `CARGO_TARGET_DIR` / worktree paths; same-path clean rebuild saved only `3.08 s` (`14.91 s` vs `17.99 s`) while consuming `10–11 GiB` of disk and blocking incremental compilation when `CARGO_INCREMENTAL=0` (`3.6x` slower executor edits: `4.63 s` vs `1.27 s`) | Poor storage-to-benefit ratio for Rustiron's small external dependency graph |
| Extracting shared `crates/cli/src/lib.rs` | `plan_create` and `plan_summary` compile in parallel across `rustiron`, `rustiron-mcp`, and `rustiron-plan`, off the dev critical path | High churn across CLI modules and `missing_docs` surface for modest release-only CPU savings; revisit if release compile time becomes a priority |
| Replacing `rusqlite` `bundled` feature | `.cargo/config.toml` already overrides C compilation via `SQLITE3_LIB_DIR`; `bundled` supplies `bundled_bindings` without requiring `bindgen` / `libclang` | Removing `bundled` breaks offline pre-generated SQLite bindings |
| Hardcoding `build.jobs` in `.cargo/config.toml` | Optimal job count depends on host core count and concurrent workloads | Must remain machine-local in `~/.cargo/config.toml` so CI and other developers keep appropriate defaults |

## Final Cargo configuration

Root `Cargo.toml` defines separate development and release profiles:

```toml
[profile.dev]
opt-level = 0
debug = "line-tables-only"
incremental = true
debug-assertions = true
overflow-checks = true
lto = false

[profile.dev.package."*"]
debug = false
opt-level = 0

[profile.dev.build-override]
debug = false
opt-level = 0

[profile.release]
lto = "thin"
codegen-units = 1
overflow-checks = true
```

`.cargo/config.toml` keeps only the verified static SQLite 3.54.1 linkage environment variables.
The repository hardcodes no machine-specific linker, job count, or compiler wrapper.

## Local development environment configuration

For an 8-core / 16-thread Linux workstation running concurrent agents, desktop apps, and lab VMs, set `~/.cargo/config.toml` locally:

```toml
[build]
# Use 8 jobs (one per physical core) when multiple agents or VMs run
# concurrently (-41% peak RAM, zero swap pressure). Raise to 12 for solo builds.
jobs = 8

# Rely on Rust 1.99.1's built-in rust-lld linker and Cargo incremental
# compilation instead of global clang/mold overrides or sccache.
```

CAUTION: If `~/.cargo/config.toml` contains `[profile.dev] debug = 1`, remove that block. Cargo maps `debug = 1` to `limited` (`-C debuginfo=1`), which overrides `Cargo.toml`'s `debug = "line-tables-only"` upward and adds `154 MiB` to dev builds and `386 MiB` to test builds.

CAUTION: If you enable `mold` globally for external projects, pass `-C link-arg=-Wl,--thread-count=4` or cap `build.jobs`. Uncapped `mold` spawns `jobs * 16` linker threads during parallel Cargo test links.

Export `TMPDIR=/tmp` when running Rustiron tests so Unix domain socket paths stay below the 108-byte `sun_path` limit on Linux.

## Optional system dependencies

Building and testing Rustiron requires no extra linker or compiler-cache package.
Rust 1.99.1 includes `rust-lld` (`LLD 23.1.1`) as the default linker.

Optional local maintenance tools:

- `cargo-sweep` (`cargo install cargo-sweep --locked`): prunes artifacts older than N days or from obsolete toolchains without deleting active caches.
- `mold`: optional for large external C++ or Rust repositories. Rustiron needs no `mold` override because built-in `rust-lld` links faster under parallel load and produces smaller binaries.
- `sccache`: useful only across multiple large workspaces sharing identical flags with `CARGO_INCREMENTAL=0`. If enabled globally, cap `SCCACHE_CACHE_SIZE` (for example, `4G`) and pass `RUSTC_WRAPPER=""` for Rustiron.

## Recommended development commands

| Command | Intended usage |
| --- | --- |
| `cargo check --locked -p <package>` | Fast compile validation after localized edits |
| `cargo clippy --locked -p <package> --all-targets --all-features -- -D warnings` | Targeted lint validation on the edited crate |
| `TMPDIR=/tmp cargo nextest run --locked -p <package> --all-features` | Fast targeted test execution (process-per-test isolation) |
| `cargo check --locked --workspace --all-targets --all-features` | Workspace-wide compile check after shared contract changes |
| `TMPDIR=/tmp rust-tc quick` | Standard dev gate (`fmt`, `check`, `clippy`, `nextest`, doctests, `product-profile`) |
| `TMPDIR=/tmp rust-tc doctor` | Full Rust gate before committing (`quick` + `cargo-deny`, `cargo-shear`, `check_features`, `cargo doc`) |
| `cargo build --locked --workspace --bins` | Only when executable binaries under `target/debug/` are needed |
| `cargo build --release --locked --workspace --bins` | Release validation and packaging |

## Recommended AI agent validation workflows

Agents working on Rustiron follow a check-first, targeted escalation ladder:

1. **Localized edits:** Run `cargo check --locked -p <package>` first. Then run `TMPDIR=/tmp cargo nextest run --locked -p <package> --all-features` (or filter with `-E 'test(<name>)'`).
2. **Pre-handoff lint on edited crate:** Run `cargo clippy --locked -p <package> --all-targets --all-features -- -D warnings`.
3. **Shared crate or integration edits:** If edits touch `rustiron-contracts`, `rustiron-core`, `rustiron-journal`, or cross-crate protocols, run `cargo check --locked --workspace --all-targets --all-features` and `TMPDIR=/tmp rust-tc quick`.
4. **Final commit gate:** Run `TMPDIR=/tmp rust-tc doctor` and the remaining repository verification gates before committing.

Cache-preservation rules for agents:

- Never run `cargo clean` routinely or delete `target/` while another agent or process may be active.
- Keep `RUSTFLAGS` unchanged during normal builds. Changing `RUSTFLAGS` invalidates caches and duplicates artifacts in `target/debug`.
- Avoid `--release` during iterative edits unless benchmarking or validating release artifacts.
- Set `CARGO_BUILD_JOBS=8` (or use `~/.cargo/config.toml`) when multiple agents run concurrently.
- Never treat `cargo check` as a replacement for functional tests or `rust-tc doctor`.

## Compiler cache management

Measured `sccache 0.19.0` behavior on Rustiron (`P2` profile, `rust-lld`):

| Configuration | Fresh dev build | Edit `cli/main.rs` | Edit `executor/lib.rs` | `sccache` hits / misses / non-cacheable | Extra cache disk |
| --- | --- | --- | --- | --- | --- |
| No `sccache`, incremental ON | `17.59 s` | `0.66 s` | `1.28 s` | N/A | `0 GiB` |
| `sccache`, incremental ON (different target dir / worktree) | `17.09 s` | `0.67 s` | `1.27 s` | `0 / 54 / 38` (`0%` hit) | `10 GiB` cap |
| `sccache`, incremental ON (same target dir after clean) | `14.91 s` | `0.67 s` | `1.27 s` | `54 / 0 / 38` (deps only) | `10 GiB` cap |
| `sccache`, `CARGO_INCREMENTAL=0` (different target dir) | `15.97 s` | `1.16 s` | `4.63 s` | `0 / 60 / 32` (`0%` hit) | `10 GiB` cap |

Strategy by workflow:

1. **Frequent local development:** Use Cargo incremental compilation without `sccache`.
2. **Clean local builds:** A clean dev build without `sccache` takes `15.7 s` (`16.0 s` at `-j 8`). Avoid dedicating 10 GiB of cache storage to save 3 s on infrequent clean builds.
3. **Production and reproducible builds:** `scripts/release/repro_build.py` clears `RUSTC_WRAPPER` and sets `CARGO_INCREMENTAL=0`.
4. **CI/CD builds:** Cache `~/.cargo/registry`, `~/.cargo/git/db`, and `target/` with `CARGO_INCREMENTAL=0`.
5. **Multiple agents in separate worktrees:** Give each worktree its own `target/` directory with `jobs = 8` to prevent Cargo lock contention. Do not rely on `sccache` across worktrees because path-sensitive keys yield 0% hits.

## Build artifact maintenance

Keep `target/` compact on XFS without routine `cargo clean` runs:

- Inspect directory usage before cleaning: `du -h -d 2 target | sort -hr`.
- Remove documentation outputs when not needed: `cargo clean --doc`.
- Remove release artifacts after packaging checks: `cargo clean --release`.
- Remove only workspace crate outputs while keeping compiled dependencies: `cargo clean --workspace`.
- Reclaim stale batch-gate caches when no gate runs: delete old `target/fuzz-check-*` log folders or run `cargo-sweep --time 14` against `target/`.
- Keep `target/native/sqlite-3.54.1` and `target/native-download/` intact so SQLite avoids refetching and recompilation.

NOTE: Never run destructive cleanup against a shared checkout while another agent or test runner is active.

## CI/CD recommendations

`.github/workflows/ci.yml` now sets `CARGO_INCREMENTAL: "0"` globally.
Disabling incremental compilation in CI cuts cached dev `target/` size by ~49% (`987 MiB` to `504 MiB`) and skips writing un-reusable dep-graph shards.

Additional low-risk CI improvements to evaluate in future CI updates:

- Replace raw `actions/cache` on `target/` with `Swatinem/rust-cache` (pinned by commit SHA) so stale fingerprints and old hashed artifacts prune automatically.
- Restore the `rust` job cache key in the `console` job so `console` avoids rebuilding `rustiron-cli` from scratch.

## Known limitations and trade-offs

- **Local variable inspection in debuggers:** `debug = "line-tables-only"` preserves panic backtrace file names and line numbers while omitting local-variable DWARF records in `gdb` or `lldb`. Override temporarily with `CARGO_PROFILE_DEV_DEBUG=2` during interactive debugger sessions.
- **External dependency backtrace detail:** `[profile.dev.package."*"] debug = false` strips DWARF line info from third-party crates. Workspace frames keep file names and line numbers.
- **`target/fuzz-instrumented` size:** Maintained ASan + `--build-std` fuzz targets (`28` binaries) still consume multi-gigabyte storage when `rust-tc fuzz-check` runs because `libFuzzer` builds separate instrumented release binaries.
- **`crates/cli` multi-binary duplication:** `plan_create` and `plan_summary` compile per binary target (`rustiron`, `rustiron-mcp`, `rustiron-plan`) to avoid exposing internal CLI modules as a public library API.
- **Workstation `~/.cargo/config.toml` ownership:** Root owns the workstation's existing `~/.cargo/config.toml`, so this branch does not modify that file. Until the owner updates `~/.cargo/config.toml`, local builds inherit `debug = 1` (`limited`) and `sccache`/`mold` unless overridden via environment variables.
- **Production runtime verification scope:** Release runtime microbenchmarks timed local CLI plan creation, offline review, and loopback coordinator IPC (`n = 40` each) on the Linux workstation. Full AlmaLinux 10 staging, SELinux confinement, and live OLS/WordPress serving benchmarks remain outside this branch's scope.
- **Cross-filesystem note:** Controlled A/B benchmarks ran in an isolated NVMe worktree using `--apparent-size` logical bytes (matching uncompressed XFS allocation). The 41 GiB real-world `target/` audit inspected the primary XFS checkout read-only.

## Rollback instructions

Every optimization lives in discrete, reversible Git commits on this branch:

1. **Revert Cargo profile changes:** Remove `[profile.dev]`, `[profile.dev.package."*"]`, and `[profile.dev.build-override]` from `Cargo.toml` and `fuzz/Cargo.toml`. Cargo restores `debug = 2` everywhere.
2. **Revert integration test consolidation:** Remove `autotests = false` and `[[test]]` blocks from the six crate manifests, and delete the six `tests/integration.rs` files. Restore `mod support;` in `crates/journal/tests/*.rs` and `crates/executor/tests/*.rs`, and restore `"power_loss::w214_power_loss_child"` in `crates/executor/tests/admission.rs`.
3. **Revert feature unification and batch-gate `CARGO_INCREMENTAL=0`:** Remove `"backup"` from root `Cargo.toml`'s `rusqlite` dependency. Remove `CARGO_INCREMENTAL=0` from `scripts/check_features.py`, `scripts/check_fuzz.py`, `justfile`, and `.github/workflows/ci.yml`.
4. **Full branch rollback:** Run `git revert <commit-sha>` on the optimization commits, then run `TMPDIR=/tmp rust-tc doctor`.

## Technical references

- Cargo Profiles Reference: <https://doc.rust-lang.org/cargo/reference/profiles.html>
- Cargo Configuration Reference: <https://doc.rust-lang.org/cargo/reference/config.html>
- Cargo Build Cache Reference: <https://doc.rust-lang.org/cargo/reference/build-cache.html>
- Cargo Workspaces Reference: <https://doc.rust-lang.org/cargo/reference/workspaces.html>
- Cargo Features Reference: <https://doc.rust-lang.org/cargo/reference/features.html>
- Cargo Timings Reference: <https://doc.rust-lang.org/cargo/reference/timings.html>
- The Rust Performance Book (Compile Times): <https://nnethercote.github.io/perf-book/compile-times.html>
- Linux Kernel XFS Administration Guide: <https://docs.kernel.org/admin-guide/xfs.html>
- Mold Linker: <https://github.com/rui314/mold>
- sccache: <https://github.com/mozilla/sccache>
- cargo-sweep: <https://github.com/holmgr/cargo-sweep>

## Reproducible benchmark method and results

### Method

- **Hardware:** AMD Ryzen 7 5800XT (8 cores / 16 threads), 40 GiB DDR4-3200, NVMe SSD, ZRAM swap (`39.1 GiB`), Linux `x86_64`.
- **Toolchain:** `rustc 1.99.1 (58cf8f9c3 2026-10-13)`, `cargo 1.99.1`, `LLVM 23.1.1`, `mold 3.0.0`, `LLD 23.1.5`, `GNU ld 2.47`, `sccache 0.19.0`.
- **Isolation:** Each build ran in a fresh `CARGO_TARGET_DIR` with `--locked --offline` and `TMPDIR=/tmp`. Explicit environment variables (`RUSTC_WRAPPER=""`, `CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=cc`, `CARGO_ENCODED_RUSTFLAGS=""`) isolated clean-repository runs from workstation `~/.cargo/config.toml` overrides.
- **Memory and size instrumentation:** A Python harness sampled `/proc/<pid>/status` (`VmRSS`, `VmSwap`) across the full process tree every `50 ms` alongside `/proc/meminfo` swap deltas. Size checks summed hardlink-deduplicated apparent byte counts matching uncompressed XFS allocation.
- **Incremental edits:** Real codegen-affecting one-line edits targeted `crates/cli/src/main.rs` (leaf), `crates/executor/src/lib.rs` (67k LOC crate), and `crates/contracts/src/lib.rs` (shared root crate), reverted after each run.

### Before-and-after comparison

The "Before" column reports the clean repository default (`debug = 2`, 123 separate test executables, `rust-lld`, no `sccache`, `-j 16`).
The "After" column reports the optimized repository under `-j 16` defaults, plus the recommended local `-j 8` multi-agent workstation setting where measured.

| Metric | Before | After | Improvement |
| --- | --- | --- | --- |
| Cold development build (`--workspace --bins`) | `21.70 s` (`95.5 CPU-s`) | `15.69 s` (`65.3 CPU-s`); `-j 8`: `16.04 s` (`61.9 CPU-s`) | `-27.7%` wall, `-31.6%` CPU (`-35.2%` CPU at `-j 8`) |
| Warm development build (no-op) | `0.10 s` | `0.09 s` | `-10.0%` (parity) |
| Incremental rebuild (leaf `crates/cli/src/main.rs`) | `1.05 s` (`1.6 CPU-s`) | `0.62 s` (`0.9 CPU-s`) | `-41.0%` wall, `-43.8%` CPU |
| Incremental rebuild (`crates/executor/src/lib.rs`) | `1.60 s` (`4.2 CPU-s`) | `1.10 s` (`2.6 CPU-s`) | `-31.3%` wall, `-38.1%` CPU |
| Incremental rebuild (`crates/contracts/src/lib.rs`, `--bins`) | `5.04 s` (`20.7 CPU-s`) | `3.68 s` (`13.9 CPU-s`) | `-27.0%` wall, `-32.9%` CPU |
| Incremental rebuild (`crates/contracts/src/lib.rs`, all tests) | `15.61 s` (`77.8 CPU-s`) | `7.28 s` (`44.4 CPU-s`) | `-53.4%` wall, `-42.9%` CPU |
| Workspace check (`--all-targets --all-features`) | `16.89 s` (`67.5 CPU-s`, `532.3 MiB`) | `14.99 s` (`54.0 CPU-s`, `429.1 MiB`) | `-11.2%` wall, `-20.0%` CPU, `-19.4%` size |
| Test compilation (`--workspace --all-features --no-run`) | `40.44 s` (`281.4 CPU-s`) | `25.04 s` (`136.6 CPU-s`); `-j 8`: `24.79 s` (`123.1 CPU-s`) | `-38.1%` wall, `-51.5%` CPU (`-56.3%` CPU at `-j 8`) |
| Release compilation (`--release --workspace --bins`) | `66.15 s` (`298.1 CPU-s`, `4,472 MiB` RSS) | `58.98 s` (`369.3 CPU-s`, `4,075 MiB` RSS); `-j 8`: `60.49 s` (`296.2 CPU-s`, `3,263 MiB` RSS) | Release profile preserved; `-27.0%` peak RSS at `-j 8` |
| Peak RAM utilization (cold test compile) | `4,604.3 MiB` (incr test: `5,849.0 MiB`) | `4,183.1 MiB` (incr test: `4,064.1 MiB`); `-j 8`: `2,695.2 MiB` | `-9.1%` default (`-30.5%` incr test); `-41.5%` at `-j 8` |
| Target directory size (cold dev / cold full tests) | `1,697.6 MiB` / `8,621.5 MiB` (`14,983` files) | `979.7 MiB` / `2,054.7 MiB` (`7,489` files) | `-42.3%` dev / `-76.2%` tests (`-6.41 GiB`, `-50.0%` files) |
| Total cache and artifact storage | `41 GiB` active `target/` + `11 GiB` `sccache` (`52 GiB`) | `2.83 GiB` (`debug` tests `2.01 GiB` + `features` `125 MiB` + `product-profile` `414 MiB` + `fuzz-host` `309 MiB`) + `0 GiB` `sccache` (instrumented fuzz optional: `3.8 GiB`) | `-93%` on non-instrumented steady-state storage; `features` `-96.8%`, `product-profile` `-96.6%`, `fuzz-host` `-96.2%` |
| Release executable size (all 12 bins total) | `42,789,000 B` (`40.81 MiB`) | `42,789,000 B` (`40.81 MiB`) | `0 B` delta (byte-size identical) |
| Production runtime performance (median, `n = 40`) | `plan create` `1.312 ms`; `review` `0.930 ms`; `IPC doctor` `1.251 ms` | `plan create` `1.274 ms`; `review` `0.949 ms`; `IPC doctor` `1.270 ms` | Unchanged within noise (full AlmaLinux 10 serving benchmarks not run locally) |

### Linker comparison (`P2` profile, no `sccache`)

| Linker | Cold dev (wall / CPU) | Incr CLI (wall / CPU) | Incr executor (wall / CPU) | Cold test (wall / CPU / RSS) | Test `target/` size |
| --- | --- | --- | --- | --- | --- |
| `rust-lld` 23.1.1 (Rust 1.99.1 default) | `16.37 s` / `66.9 s` | `0.61 s` / `0.9 s` | `1.11 s` / `3.4 s` | `36.29 s` (`-j 12`) / `208.6 s` / `3,396 MiB` | `4,051.8 MiB` |
| System `ld.lld` 23.1.5 (`clang`) | `17.36 s` / `70.8 s` | `0.66 s` / `1.0 s` | `1.27 s` / `3.9 s` | `32.62 s` / `221.5 s` / `4,749 MiB` | `4,051.8 MiB` |
| `mold` 3.0.0 (`gcc`) | `25.54 s` / `85.6 s` | `0.72 s` / `0.8 s` | `1.39 s` / `2.5 s` | `34.67 s`–`80.82 s` (load-sensitive) / `189.3–249.9 s` | `4,224.5 MiB` |
| `mold` 3.0.0 (`clang`) | `42.04 s` / `102.6 s` | `1.48 s` / `1.4 s` | `2.99 s` / `4.5 s` | `75.77 s`–`80.89 s` / `240.8–255.7 s` | `4,224.5 MiB` |
| GNU `ld.bfd` 2.47 (`cc`) | `18.20 s` / `76.3 s` | `1.43 s` / `1.6 s` | `2.36 s` / `6.4 s` | `41.49 s` / `336.4 s` / `5,162 MiB` | `3,986.4 MiB` |

### Parallelism comparison (optimized workspace, `rust-lld`, no `sccache`)

| Job count | Cold dev (wall / CPU / RSS) | Cold test (wall / CPU / RSS / swap delta) | Cold release (wall / CPU / RSS / swap delta) |
| --- | --- | --- | --- |
| `-j 8` | `16.04 s` / `61.9 s` / `1,839 MiB` | `24.79 s` / `123.1 s` / `2,695 MiB` / `0.0 MiB` | `60.49 s` / `296.2 s` / `3,263 MiB` / `0.0 MiB` |
| `-j 12` | `15.77 s` / `65.7 s` / `1,974 MiB` | `24.77 s` / `131.6 s` / `3,736 MiB` / `0.0 MiB` | `56.95 s` / `353.1 s` / `3,968 MiB` / `36.7 MiB` |
| `-j 16` (Cargo default) | `15.69 s` / `65.3 s` / `1,988 MiB` | `25.04 s` / `136.6 s` / `4,183 MiB` / `0.0 MiB` | `58.98 s` / `369.3 s` / `4,075 MiB` / `156.6 MiB` |
