---
title: "Move sites to RustIron"
description: "Import WordPress sites from CyberPanel, or move WordPress content to EmDash."
category: "recovery-migration"
order: 22
readMinutes: 5
runbooks: ["Runbook 33","Runbook 37"]
keywords: ["migrate","migration","cyberpanel","import","wxr","emdash","cutover","declaration","scrub"]
consoleLinks: [{"to":"/migration","label":"Migration"},{"to":"/apps","label":"Apps"}]
---

## Import a WordPress site from CyberPanel {#cyberpanel-import}

CyberPanel migrations never modify your source VPS, DNS, or email. Export the site offline, inventory it against live target host observations, sign an OperatorDeclaration (SSHSIG), and inspect every dry-run refusal (such as extra databases or missing PHP extensions) before importing.

:::note[Post-import cleanup (import_scrub)]
After verifying HTTP parity on the target server, run import_scrub to remove staged archives and leftover source credentials cleanly.
:::

```sh title="Generate a CyberPanel migration dry-run & import plan" where="Workstation (operator)"
rustiron-plan migrate ./observation.json ./declaration.json ./target.json \
  --target-observation ./target-observation.json \
  --declaration-sig ./declaration.json.sig \
  --allowed-signers ~/.ssh/allowed_signers --principal <operator>
```

## Migrate WordPress content to EmDash CMS {#wp-to-emdash}

Use `rustiron-host wordpress-to-emdash` to prepare a migration plan from a WordPress WXR export and captured uploads. Verify the media digests, redirects, and publication status against the target after import.

```sh title="Plan an offline WordPress -> EmDash WXR migration" where="Workstation (operator)"
target/product-staging/release/rustiron-host wordpress-to-emdash plan \
  --wxr ./wordpress-export.xml \
  --media-dir ./wp-content/uploads \
  --source-origin https://old.example.test --target-origin https://new.example.test \
  --out ./emdash-migration-plan
```
