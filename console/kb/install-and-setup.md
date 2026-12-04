---
title: "Install RustIron"
description: "Set up RustIron on a fresh AlmaLinux 10 server and create your first Console admin."
category: "getting-started"
order: 2
readMinutes: 5
runbooks: ["Runbook 05","Runbook 09","Runbook 38"]
keywords: ["install","wizard","almalinux","enroll","setup","token","admin","bootstrap","first-run"]
consoleLinks: [{"to":"/users","label":"Users & access"},{"to":"/host/diagnoses","label":"Host diagnoses"}]
---

## 1. Run the AlmaLinux 10 installation wizard {#install-wizard}

On a fresh AlmaLinux 10 x86_64 server with Enforcing SELinux, run the installation wizard from the product build. It inspects the OS, SELinux, and the stack (OpenLiteSpeed, LSPHP 8.4, MariaDB, firewalld, Certbot) and prints the installation blueprint: staging, signature checks, installation, enrollment of your operator signing key, the rustiron firewalld zone, and the Console service. With `--apply`, it writes the bounded host-preparation files that the blueprint marks as automated.

```sh title="Interactive installation wizard (recommended)" where="Server (root)"
sudo target/product-staging/release/rustiron-host install-wizard --interactive
```

```sh title="Dry-run plan without modifying the server" where="Server (root)"
sudo target/product-staging/release/rustiron-host install-wizard --plan
```

```sh title="Non-interactive preparation with explicit host settings & Console domain" where="Server (root)"
sudo target/product-staging/release/rustiron-host install-wizard \
  --host-id prod-01 \
  --public-ipv4 203.0.113.10 \
  --issuer operator \
  --console-domain console.example.com \
  --apply
```

## 2. Create your Console Admin account {#first-admin}

When RUSTIRON_CONSOLE_AUTH_REQUIRED=1 and RUSTIRON_CONSOLE_SETUP_TOKEN are set in /etc/rustiron-console/env, the Console stays completely locked behind a standalone setup gate until the first Admin account is created. Public self-registration is permanently disabled (403).

:::caution[Keep signing keys on your workstation]
Your Better Auth Console account controls access to the web UI. Production infrastructure changes still require offline SSHSIG signatures from your operator key.
:::

```sh title="Inspect the one-time setup token on the server (never share publicly)" where="Server (root)"
sudo grep '^RUSTIRON_CONSOLE_SETUP_TOKEN=' /etc/rustiron-console/env
```

## 3. Verify enrollment and host health {#verify-health}

After installation completes, confirm the executor, coordinator, SELinux confinement, and firewall zone are healthy.

```sh title="Run read-only diagnosis and firewall zone check" where="Server (root)"
sudo target/product-staging/release/rustiron-host firewall-zone --check
sudo systemctl is-active rustiron-executor rustiron-coordinator rustiron-console
```
