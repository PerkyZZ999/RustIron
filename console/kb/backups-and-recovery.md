---
title: "Backups & restores"
description: "Take encrypted backups, schedule them, read their results, and restore a site."
category: "recovery-migration"
order: 21
readMinutes: 5
runbooks: ["Runbook 01","Runbook 10","Runbook 13","Runbook 22","Runbook 26"]
keywords: ["backup","restore","restic","snapshot","retention","compliance","object lock","probe","recovery","schedule"]
consoleLinks: [{"to":"/recovery","label":"Backups"},{"to":"/recovery/schedules","label":"Scheduled capture"},{"to":"/recovery/store","label":"Backup store"}]
---

## Why RustIron backups survive a compromised host {#immutable-backups}

Backup captures use restic client-side encryption to an S3-compatible store (such as RustFS) with Object Lock COMPLIANCE retention. Crucially, the source host holds append-only credentials and cannot delete, forget, or shorten retention on existing snapshots.

```sh title="Create a one-off backup capture plan" where="Workstation (operator)"
rustiron plan create product-backup-capture \
  --plan-id <plan_id> --host-id <host_id> --host-epoch <epoch> \
  --profile-digest <sha256> --requester <requester> \
  --site-id wpblog --destination-id <dest_id> --destination-policy-digest <sha256> \
  --recipe-id site_files_db_v1 \
  --valid-from <unix> --expires-at <unix> > ./plan.json
```

```sh title="Create a daily standing capture grant (D-035, <= 35 days)" where="Workstation (operator)"
rustiron plan create product-standing-capture \
  --plan-id <plan_id> --host-id <host_id> --host-epoch <epoch> \
  --profile-digest <sha256> --requester <requester> \
  --site-id wpblog --destination-id <dest_id> --destination-policy-digest <sha256> \
  --recipe-id site_files_db_v1 --first-window-start <unix> \
  --period-seconds 86400 --window-seconds 3600 --max-runs 30 \
  --valid-from <unix> --expires-at <unix> > ./plan.json
```

## Reading the 7-field Recovery Evidence strip {#seven-evidence-fields}

A snapshot file alone does not prove recoverability. RustIron tracks seven independent verification fields for every site — shown on Websites and Backups:

- 1. Artifacts present — encrypted files and database dump recorded in the store.
- 2. Integrity verified — SHA-256 and restic repository checksums match.
- 3. Decryption tested — repository key decrypted the capture cleanly.
- 4. App consistency — database marker matched the captured site state.
- 5. Isolated restore — contained restore probe unpacked cleanly without touching the live site.
- 6. Health checks — restored workload answered HTTP/database verification probes.
- 7. Independent copy — retention lock / off-host copy confirmed.

```sh title="Run a non-destructive contained restore probe" where="Workstation (operator)"
rustiron plan create product-restore-probe \
  --plan-id <plan_id> --host-id <host_id> --host-epoch <epoch> \
  --profile-digest <sha256> --requester <requester> \
  --site-id wpblog --destination-id <dest_id> --destination-policy-digest <sha256> \
  --snapshot-id <snapshot_id> --profile-id local_no_egress_v1 \
  --valid-from <unix> --expires-at <unix> > ./plan.json
```
