---
title: "Update RustIron"
description: "Update a server in one command with automatic rollback, and see how releases are signed."
category: "updates-releases"
order: 25
readMinutes: 5
runbooks: ["Runbook 14","Runbook 16","Runbook 31"]
keywords: ["update","upgrade","rollback","release","bundle","updater","version","advisory","journal"]
consoleLinks: [{"to":"/host/updates","label":"Host updates"},{"to":"/host/services","label":"Services"}]
---

## Updating a host with rustiron-host updater {#one-command-updater}

The installed `rustiron-host updater` updates both the Rust control plane (binaries, helper, coordinator, SELinux policies, systemd units) and the Console Admin Panel atomically — always preserving /etc/rustiron-console/env, Better Auth & Mail SQLite databases, and node_modules.

The Host updates page shows the installed version, the latest signed version, and whether an update is available. The Console observation feed runs the signed `updater check` every 6 hours with the release signers in /etc/rustiron/release-allowed-signers, and retries a failed check after an hour. The page only reports; plan and apply the update from the server.

- Every update verifies two layers of rustiron-release-v1 OpenSSH signatures (both the outer bundle tarball and the inner SHA256SUMS manifest) before touching the host.
- Anti-downgrade protection refuses older versions by default; journal schema changes require explicit --migrate-journal.
- If anything fails or misbehaves, rollback restores both the previous control plane and previous Console directory cleanly.

:::note[Hosts installed before 0.6]
The bundle does not change the Console's observation script, its backup timer, or the release signers. On a host installed with an earlier wizard, copy the release signers to /etc/rustiron/release-allowed-signers (mode 0644), and install `packaging/console/rustiron-console-observe`, `rustiron-console-backup`, and the `rustiron-console-backup` service and timer as the 0.6 wizard writes them. Keep the /etc/rustiron folder itself at mode 0700: the executor refuses its commands while that folder is open to other users.
:::

```sh title="Check current version, preview update plan, apply, or roll back" where="Server (root)"
sudo /usr/libexec/rustiron/rustiron-host updater status
sudo /usr/libexec/rustiron/rustiron-host updater plan --bundle ./rustiron-X.Y.Z-almalinux10-x86_64.tar.gz --release-signers /etc/rustiron/release-allowed-signers --release-signer-id release
sudo /usr/libexec/rustiron/rustiron-host updater apply --bundle ./rustiron-X.Y.Z-almalinux10-x86_64.tar.gz --release-signers /etc/rustiron/release-allowed-signers --release-signer-id release
sudo /usr/libexec/rustiron/rustiron-host updater rollback --update-dir /var/lib/rustiron/updates/<stamp>
sudo /usr/libexec/rustiron/rustiron-host updater rollback --update-dir /var/lib/rustiron/updates/<stamp> --apply
```

## Cutting & signing a release bundle (maintainers) {#release-bundler}

When you are ready to publish a new RustIron release, run `rustiron-host release-bundle` to pack a reproducible tarball, sign it offline with your release key in namespace rustiron-release-v1, verify it, and update your releases.json channel index.

```sh title="Pack, sign offline, verify, and index a release bundle" where="Build / maintainer"
rustiron-host release-bundle sign ./staged/SHA256SUMS --key ~/.ssh/rustiron-release
rustiron-host release-bundle pack --version X.Y.Z --git-commit <commit> --management-root ./staged --console-dir console --out-dir ./releases
rustiron-host release-bundle sign ./releases/rustiron-X.Y.Z-almalinux10-x86_64.tar.gz --key ~/.ssh/rustiron-release
rustiron-host release-bundle verify ./releases/rustiron-X.Y.Z-almalinux10-x86_64.tar.gz --release-signers ./release-allowed-signers --release-signer-id release
rustiron-host release-bundle index --index ./releases/releases.json --bundle ./releases/rustiron-X.Y.Z-almalinux10-x86_64.tar.gz --bundle-url https://releases.example.com/rustiron/rustiron-X.Y.Z-almalinux10-x86_64.tar.gz
rustiron-host release-bundle sign ./releases/releases.json --key ~/.ssh/rustiron-release
```
