---
title: "WordPress sites"
description: "Create, tune, update, and remove isolated WordPress sites."
category: "hosting"
order: 14
readMinutes: 5
runbooks: ["Runbook 15","Runbook 24","Runbook 25","Runbook 34"]
keywords: ["wordpress","site","provision","lsphp","php","lscache","page cache","quota","eject","delete","clone"]
consoleLinks: [{"to":"/sites","label":"Sites"},{"to":"/sites/new","label":"Add website wizard"}]
---

## Provision a new WordPress website {#provision-wp}

Use the Add Website wizard (/sites/new) or run rustiron plan create site-provision to generate a signed provisioning plan. RustIron creates a dedicated system user, unique SELinux MCS context, isolated LSPHP 8.4 pool, per-site MariaDB database and credentials, OpenLiteSpeed vhost, and XFS disk quota.

```sh title="Generate a WordPress site-provision plan" where="Workstation (operator)"
rustiron plan create site-provision \
  --plan-id <plan_id> --host-id <host_id> --host-epoch <epoch> \
  --profile-digest <sha256> --requester <requester> \
  --site-id wpblog --hostname blog.example.com \
  --recipe wordpress713_v1 --recipe-digest <sha256> \
  --observed-at <unix> --valid-from <unix> --expires-at <unix> > ./plan.json
```

## LiteSpeed Page Cache & WordPress updates {#tuning-updates}

Per-site maintenance controls live under Sites -\> \[Site\] -\> Maintenance. The LiteSpeed Page Cache opt-in and opt-out run through config-activate, which names every site the new settings serve; RustIron sets the PHP workers itself; WordPress core, plugin, and theme updates run unprivileged as the site account and roll back cleanly if post-update health probes fail.

```sh title="Turn the page cache on for one site" where="Workstation (operator)"
rustiron plan create config-activate \
  --plan-id <plan_id> --host-id <host_id> --host-epoch <epoch> \
  --profile-digest <sha256> --requester <requester> \
  --site-id shop --site-id wpblog \
  --expected-generation <gen> --expected-digest <sha256> --observed-at <unix> \
  --valid-from <unix> --expires-at <unix> --compensation-until <unix> \
  --page-cache-on wpblog \
  --page-cache-recipe-digest 3665c57f288174dddba0be23a5b43a554c11a226ec681171f79334e5c1dad767 > ./plan.json
```

## Eject vs. Delete a site {#eject-vs-delete}

RustIron separates handing a site back to manual administration (eject) from removing it permanently (delete).

- Eject (site-eject): stops RustIron management while preserving the website files, MariaDB database, standalone OLS vhost, and TLS certificates intact.
- Delete: requires a fresh (\< 24 h) verified backup capture before removing the live site root, PHP pool, and database.

```sh title="Prepare a non-destructive site-eject plan" where="Workstation (operator)"
rustiron plan create site-eject \
  --plan-id <plan_id> --host-id <host_id> --host-epoch <epoch> \
  --profile-digest <sha256> --requester <requester> \
  --site-id wpblog \
  --expected-generation <gen> --expected-digest <sha256> --observed-at <unix> \
  --valid-from <unix> --expires-at <unix> --compensation-until <unix> > ./plan.json
```
