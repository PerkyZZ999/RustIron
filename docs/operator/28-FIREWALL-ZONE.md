# Apply the Rustiron firewall zone

This procedure makes `rustiron` the default firewalld zone and puts `public` back. [D-095](../decisions/D-095-cp08-v1-scope.md) · [Firewall design](../technical/FIREWALL.md) · [Native rehearsal](../validation/S10-W930/README.md)

The zone allows SSH on the enrolled port, HTTP, and HTTPS. It adds DNS and DHCPv6 replies when enrolled, and UDP 443 for HTTP/3 when Caddy is enrolled. The zone rejects other unsolicited connections, including Cockpit.

## Before you start

- Keep a second way into the host, such as the provider's console, until step 4 passes.
- Find the port where `sshd` listens on a non-loopback address with `ss -Htlnp | grep sshd`.
- Find whether the provider gives IPv6 by DHCPv6. If unsure, enroll `--firewall-dhcpv6-client`: it allows only DHCPv6 replies to the host.
- The default zone must be `public` (the AlmaLinux default) or `rustiron`. The tool does not take over another zone.
- Run the staged host tool from the source tree. [Build instructions](../../packaging/README.md#rustiron-product-staging)

## Step 1: enroll the section

For a new host, add `--firewall-ssh-port PORT` (and `--firewall-dhcpv6-client` if needed) to the `policy` command of [page 9](09-PRODUCT-ENROLLMENT.md). For an enrolled host, as root, from the source tree of the installed build:

```sh
install -d -m 0700 /root/firewall-update
target/product-staging/release/rustiron-host enrollment-policy firewall --policy /etc/rustiron/policy.json \
    --out /root/firewall-update/policy.json --firewall-ssh-port 22 --firewall-dhcpv6-client
systemctl stop rustiron-executor.service
install -o root -g root -m 0600 /root/firewall-update/policy.json /etc/rustiron/policy.json
restorecon -R /etc/rustiron
systemctl start rustiron-executor.service
```

The tool prints the old and the new section and changes nothing else.

## Step 2: read the plan

```sh
target/product-staging/release/rustiron-host firewall-zone
```

It prints the zone file and the plan, and changes nothing. Check the services and the SSH port.

## Step 3: apply

```sh
target/product-staging/release/rustiron-host firewall-zone --apply
```

A successful apply prints `verified: <interfaces> in zone rustiron; allowed ...`. If a change fails, the tool attempts to restore the previous zone file and default. When it returns to `public`, it makes sure the active enrolled SSH port is allowed in runtime and permanent rules.

| Refusal | Meaning |
| --- | --- |
| `sshd does not listen on TCP port N` | Enroll the port that `sshd` uses |
| `the default zone is 'X'` | Another default zone is set. Find out why before you change it |
| `X is bound to zone 'Y' permanently` | An interface is bound to another zone in firewalld. Remove the binding, or stop |
| `verification failed` | The live zone differed from the enrolled policy. Read the message for the rollback result |
| `rollback incomplete` | Follow [Recover an interrupted change](#recover-an-interrupted-change) |

## Step 4: check access

From another terminal, open a new SSH session. Request a site over HTTP and HTTPS. Keep the first session open until both work.

Run the command of step 3 again after a policy change. It prints `unchanged` when the zone already matches.

## Check for drift

```sh
target/product-staging/release/rustiron-host firewall-zone --check
```

It changes nothing. Each difference from the enrolled zone prints as a `drift:` line and the exit is 1: a zone file edited by hand, a service or port added at runtime, another default zone, or an interface in another zone. Run step 3 again to repair it; a runtime addition also goes away with `firewall-cmd --reload`. `verified:` and exit 0 mean the host matches the policy.

## Put `public` back

```sh
target/product-staging/release/rustiron-host firewall-zone --restore
target/product-staging/release/rustiron-host firewall-zone --restore --apply
```

The first command prints the plan. The second preserves access on SSH, sets `public` as the default, removes `/etc/firewalld/zones/rustiron.xml`, and reloads. Do this before the [uninstaller](12-UNINSTALL.md).

## Recover an interrupted change

Keep your current SSH session or use the host console. With a pending change, `firewall-zone --restore --apply` restores the previous default and zone file recorded before the interrupted operation. Look for `recovered:` and test a new SSH connection. Then preview the change you still want. If recovery fails, retain `/etc/firewalld/zones/.rustiron-firewall-pending` and investigate the reported fault before you retry.
