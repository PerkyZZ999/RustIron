# Product update

Updated: 2026-11-15, America/Toronto.
This procedure updates the Rustiron payload of an enrolled product host to a new build, and rolls one update back.
[D-049](../decisions/D-049-product-update.md) is the decision. [W409](../validation/S10-W409/README.md) is the lab rehearsal.

Run each command as root in the root shell of the host.
The update keeps the journal, the admission mark, the enrollment, the receipt key, and the sites.
Websites keep serving. Management requests fail while the executor is stopped.

## What the command refuses

- A file mode that differs from `/var/lib/rustiron/install-record.json`.
- A change of the shipped OLS parent template.
- An installed payload file that is not exactly what the install record states.
- A file the release adds whose destination already exists, or whose folder does not exist.
- A release that removes a shipped SELinux module.
- An active capture, probe, or scheduled capture unit.
- An installed OS, OLS, PHP, or MariaDB version outside the new build's [support matrix](../technical/SUPPORT-MATRIX.md) (D-063).

A refused update changes nothing. A changed parent needs its own reviewed procedure.

## Added and removed files

Under [D-062](../decisions/D-062-update-payload-set.md), a release may add and remove payload files. The plan prints `ADD` and `REMOVE` lines next to `CHANGE`. A removed file's copy is kept in the update folder, and a rollback restores it and removes the added files.

An added file may need a new folder inside `/usr/share/rustiron` or `/usr/libexec/rustiron`. The update creates that folder (root, `0755`). A rollback removes it again when it is empty ([W734](../validation/S10-W734/README.md)). The update also creates any install-time state folder that an older host lacks, for example `/etc/rustiron-caddy` for the executor unit. The install record lists it as a state folder, and a rollback removes it when it is empty ([W735](../validation/S10-W735/README.md)). When the sysusers file changes, the update creates its identities. New units are not enabled; enable them as their own page says.

## Before the update

1. Build the new source with the same toolchain steps as the installed build, as the build account. Stage the product and the job tools into a new output folder.
2. Assemble the update root with the new tree's own `rustiron-host assemble-install-root` into a new root-only folder.
3. Record the state:

   ```sh
   cat /var/lib/rustiron/admission/admission-mark
   sha256sum /var/lib/rustiron/install-record.json
   systemctl is-active rustiron-admin-helper rustiron-executor rustiron-coordinator lshttpd
   ```

4. An operation that the journal shows as `running` stays in the journal. Settle it after the update with the new build ([after power loss](11-AFTER-POWER-LOSS.md#recovery-commands)).

## Update

From the new source tree, with the new root, the new management and host job folders, the job tools profile, and the trusted `rustiron-release-v1` allowed-signers file:

```sh
target/product-staging/release/rustiron-host update-product ROOT MANAGEMENT JOBS PROFILE \
  --release-signers /etc/rustiron/release-allowed-signers --release-signer-id RELEASE_SIGNER_ID
target/product-staging/release/rustiron-host update-product ROOT MANAGEMENT JOBS PROFILE \
  --release-signers /etc/rustiron/release-allowed-signers --release-signer-id RELEASE_SIGNER_ID --apply
```

The command refuses unsigned staging roots by default (`H-09`). Disposable lab rehearsals without a release signature must pass `--allow-unsigned-lab` explicitly.

The first command prints each `CHANGE` and the units it would stop, and changes nothing.
The second prints `UPDATE FOLDER`, the file changes, each `ACTIVE` unit, and `PASS update applied`. With `--leave-stopped`, it leaves units stopped for a separate journal migration.
Keep the printed update folder name.

## Check

```sh
cat /var/lib/rustiron/admission/admission-mark
systemd-run --wait --pipe --quiet /usr/libexec/rustiron/rustiron-executor observe
```

The admission mark is unchanged. `observe` reads the same host, epoch, sites, and operations.

## Console files the bundle does not change

The bundle replaces the management payload and the Console source. It does not change the files the install wizard writes for the Console: the observation script, the Console backup script, their systemd units, and `/etc/rustiron/release-allowed-signers`. On a host installed before 0.6, install them as the 0.6 wizard writes them, so the Host updates page can run the signed check and the Console data is backed up daily:

- `/usr/local/libexec/rustiron-console/rustiron-console-observe` and `rustiron-console-backup` from `packaging/console/`, mode 0755;
- `rustiron-console-backup.service` and `.timer` in `/etc/systemd/system/`, then `systemctl enable --now rustiron-console-backup.timer`;
- the release signers at `/etc/rustiron/release-allowed-signers`, mode 0644.

Do not change the mode of `/etc/rustiron` itself: it stays 0700, and the executor refuses its commands while the folder is open to other users. Run `restorecon` on the new files.

## Journal schema change

The updater does not change the journal ([D-049](../decisions/D-049-product-update.md)). A build that raises the journal schema needs its own migration step after the update.

- Builds from [W442](../validation/S10-W442/README.md) on use journal v21, from [W457](../validation/S10-W457/README.md) v22, from [W462](../validation/S10-W462/README.md) v23, from [W464](../validation/S10-W464/README.md) v24, from [W479](../validation/S10-W479/README.md) v25, from [W489](../validation/S10-W489/README.md) v26, from [W491](../validation/S10-W491/README.md) v27, from [W494](../validation/S10-W494/README.md) v28, from [W498](../validation/S10-W498/README.md) v29, from [W501](../validation/S10-W501/README.md) v30, from [W508](../validation/S10-W508/README.md) v31, and from [W514](../validation/S10-W514/README.md) v32. The frozen M1 candidate uses v20.
- Until the migration, the new executor refuses the older journal and exits, so `observe` fails.
- After the migration, an older executor refuses the new journal, so a rollback to an older build no longer works.

W457 rehearsed the migration from v21 to v22 on a lab product host. After the update:

1. Run `systemctl is-active rustiron-executor`. An updater from [W458](../validation/S10-W458/README.md) on fails the update when a unit stops within 3 s of its start; an older one could pass before the executor exited (W457-F1). Check again a few seconds after the update.
2. Stop the services: `systemctl stop rustiron-coordinator rustiron-executor rustiron-admin-helper`.
3. Keep a copy of `/var/lib/rustiron/executor/fixture-journal.sqlite` in a root-only folder.
4. Run `/usr/libexec/rustiron/rustiron-executor migrate`. It exits 0 on success.
5. Run `restorecon -R /var/lib/rustiron`.
6. Start the services: `systemctl start rustiron-admin-helper rustiron-executor rustiron-coordinator`.
7. A few seconds later, check that all three are active, and that the admission mark count did not change.

The migration from v20 is not rehearsed on a product host.

## Roll back

```sh
target/product-staging/release/rustiron-host update-product --rollback /var/lib/rustiron/updates/STAMP
target/product-staging/release/rustiron-host update-product --rollback /var/lib/rustiron/updates/STAMP --apply
```

The rollback refuses when an installed file or the install record changed after that update.
The update folder stays as evidence. The [uninstaller](12-UNINSTALL.md) archives it with the other state.

## Unified release bundles and one-command updater (W647)

Maintainers use `rustiron-host release-bundle` to pack a staged management root, sign and verify the bundle, and update the signed channel index. [Release procedure](../../scripts/release/README.md#unified-signed-release-bundles)

Use the installed `rustiron-host updater` for status, signed channel checks, offline verification, updates, and rollback. On a v0.4 host, use the trusted `target/product-staging/release/rustiron-host` from the product build. Keep it available if you plan to roll back to v0.4, whose payload omits the installed executable. [W935](../validation/S10-W935/README.md) [W918](../validation/S10-W918/README.md) · [W919](../validation/S10-W919/README.md) · [W920](../validation/S10-W920/README.md) · [W921](../validation/S10-W921/README.md) · [W922](../validation/S10-W922/README.md)

```sh
/usr/libexec/rustiron/rustiron-host updater status
/usr/libexec/rustiron/rustiron-host updater check \
  --release-signers /etc/rustiron/release-allowed-signers --release-signer-id RELEASE_SIGNER_ID
/usr/libexec/rustiron/rustiron-host updater verify --bundle rustiron-X.Y.Z-almalinux10-x86_64.tar.gz \
  --release-signers /etc/rustiron/release-allowed-signers --release-signer-id RELEASE_SIGNER_ID
/usr/libexec/rustiron/rustiron-host updater plan --bundle rustiron-X.Y.Z-almalinux10-x86_64.tar.gz \
  --release-signers /etc/rustiron/release-allowed-signers --release-signer-id RELEASE_SIGNER_ID
/usr/libexec/rustiron/rustiron-host updater apply --bundle rustiron-X.Y.Z-almalinux10-x86_64.tar.gz \
  --release-signers /etc/rustiron/release-allowed-signers --release-signer-id RELEASE_SIGNER_ID
/usr/libexec/rustiron/rustiron-host updater rollback --update-dir /var/lib/rustiron/updates/STAMP
/usr/libexec/rustiron/rustiron-host updater rollback --update-dir /var/lib/rustiron/updates/STAMP --apply
```

For `plan --json`, stdout contains the plan JSON and stderr shows the product checks and planned file changes. The plan uses private scratch space and reports any required journal migration.

Run the native updater as root. If the plan reports that the signed release raises the schema, review the migration and add `--migrate-journal`. The retained update folder contains `fixture-journal.before-migrate.sqlite` when a migration took place. The updater keeps the recovery marker through migration, the Console swap, service checks, and version recording.

When the signed bundle includes the Console and the managed working directory is present, the updater retains `console.before.tar.gz` and prepares the new tree beside the active tree. Bun runs under the Console service account. The updater reuses installed dependencies when the lockfile matches and runs a frozen install when it changes. The swap preserves `.live` and leaves the managed environment and databases in their configured state directories. Pass `--skip-console` to apply only the management payload.

Preview a completed release rollback before passing `--apply`. The updater checks the installed payload and release record, retained copies, and any Console archive. It restores prior release tracking when the update retained it. A rollback creates its own recovery folder and keeps the live journal and admission mark. When the prior payload used a different schema, reconcile the journal and admission state before returning to that payload.

For rollback points from older tools that lack recorded schemas, confirm the prior payload supports the live journal schema and supply that number with `--legacy-journal-schema` on both commands. An update folder containing a pre-migration journal requires manual reconciliation. Status reports an untracked version after a legacy rollback that lacks a prior version record.

The updater verifies the outer bundle signature and the inner `management/SHA256SUMS.sig` in `rustiron-release-v1`. Applying an older release requires `--allow-downgrade`. Without `--manifest-file` or `--manifest-url`, `check` verifies the signed index from GitHub Releases. `--write-result FILE` also writes the result as JSON with mode 0644 for the Console. [Published release index](https://github.com/PerkyZZ999/RustIron/releases/latest/download/releases.json)

## After a failure

Read `/var/lib/rustiron/updates/.pending` for the transaction folder. An interrupted update keeps this marker and both source updaters refuse another attempt while it exists. The folder contains the prior install record, copies of the replaced and removed files, and `update.json`. The manifest records the intended changes and the units selected to stop.

Inspect the current install record, file bytes and modes, and unit states. A `started` manifest can describe a partially replaced payload. A `complete` manifest with a pending marker can mean file replacement and record publication finished before the units were confirmed active.

For a Console interruption, compare the installed directory and the retained workspace against the directory inodes in `console-swap.json`. Check the source archive digest in `console-update.json`. If the updater retained a prior unit file, use `console-unit.before` to verify the unit change. Treat the workspace as part of the recovery evidence until serving and release state are reconciled.

Reconcile each affected file with the manifest, retained record, and verified release. When restoring the previous payload, check the retained copies against the old record before restoring them. Verify each added file against the release before removing it. Check SELinux labels and any affected policy, identity, or service state before restarting units. Check the journal and admission mark before resuming management. After reconciliation, preserve the marker in its transaction folder so the next update can proceed. [Interrupted update rehearsal](../validation/S10-W917/README.md)
