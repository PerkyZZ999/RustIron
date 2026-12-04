# 31. Watch security advisories (P09)

Under [D-065](../decisions/D-065-v1-owner-choices.md) and [D-082](../decisions/D-082-release-ownership.md), an agent or operator checks pinned Rust, Bun/npm, AlmaLinux 10, and support-matrix versions against public security advisories on the operator PC. The watcher is read-only and never installs packages, modifies the repository, or authorizes a host change. The owner still reviews and signs every production update.

## Command

Run from the repository root:

```sh
cargo build --locked -p rustiron-host
target/debug/rustiron-host advisory-watch
```

To include a host's merged read-only observation (checking observed stack versions against `crates/control/support-matrix.json` and filtering AlmaLinux 10 errata against observed RPMs):

```sh
target/debug/rustiron-host advisory-watch --observation path/to/observation.json
```

To verify deterministically against a saved offline advisory bundle (no network access):

```sh
target/debug/rustiron-host advisory-watch --offline-bundle path/to/bundle.json
```

## Feeds and bounds

- The watch queries OSV for Rust crate versions in `Cargo.lock` and npm package versions in `console/bun.lock`.
- It follows OSV result pages and fetches the details of each matched advisory.
- It checks the AlmaLinux 10 security errata feed for watched RPMs on the supported x86-64 host.
- The support matrix check reports overdue reviews, end-of-life dates, and observed versions outside the supported range.
- Input and response sizes are bounded. Feed requests use HTTPS, and report summaries omit control characters.

Use `--repo PATH` to read the inputs from a different checkout.
See [W940](../validation/S10-W940/README.md) for the offline comparison and public feed test.

## Exit codes and D-082 response targets

| Exit | Meaning | Next step |
| --- | --- | --- |
| `0` | All feeds and support-matrix checks succeeded with zero findings | Record the clean check |
| `1` | All feeds completed and the watch reported one or more findings | Triage `critical` and `high` within 48 hours, and `moderate` and `low` within seven days. Run the required gates and present the evidence for owner signing. Rehearse host-stack updates on a disposable VM. |
| `2` | Invalid input or an incomplete feed check | Read the input error or `feed_errors`, then retry. |
