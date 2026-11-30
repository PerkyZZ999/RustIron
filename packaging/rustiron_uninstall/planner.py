"""The uninstaller's plan (W845): the notes and ordered actions of one run,
built from the checked facts.
"""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from rustiron_uninstall import checks
from rustiron_uninstall import host_facts
from rustiron_uninstall import steps


def stay_notes(facts):
    """What stays on the host, and what the installation never made."""
    target, record = facts.target, facts.record
    notes = [f"ABSENT /{name}" for name, present in sorted(facts.present.items()) if not present]
    notes.extend(f"KEEP /{name} (serving)" for name in facts.kept_payload)
    notes.extend(
        f"KEEP module {module} (serving)" for module in sorted(set(record["modules"]) - set(facts.removed_modules))
    )
    notes.extend(f"ABSENT module {module}" for module in facts.removed_modules if module not in facts.loaded)
    for root in (host_facts.SITES, host_facts.PROBES):
        if (target / root).is_dir():
            notes.extend(f"TENANT /{root}/{entry.name} stays in place" for entry in sorted((target / root).iterdir()))
    if facts.keep:
        accounts = ", ".join(facts.accounts) or "no site"
        notes.append(
            f"KEEP /{host_facts.installer.OLS_PARENT} (Rustiron parent), /{host_facts.INCLUDE}, /{host_facts.EJECTED}, /{host_facts.TLS}, "
            f"/{host_facts.STATE}/ols-package, and the site PHP units of {accounts}"
        )
        notes.append(
            "NOTE lshttpd.service keeps running. Without the drop-ins it has the package "
            "KillMode=none: a stop is graceful, and old OLS processes can serve for a short time"
        )
    if facts.restored:
        which = "standalone" if facts.standalone_bytes else "package"
        notes.append(f"RESTORED /{host_facts.installer.OLS_PARENT} holds the {which} parent already")
    if facts.standalone_bytes:
        notes.append(f"NOTE the standalone parent of /{host_facts.installer.OLS_PARENT}, for review:")
        notes.extend(f"  | {line}" for line in facts.standalone_bytes.decode().splitlines())
        notes.append(
            "NOTE the standalone sites lose the Rustiron isolation: OLS runs their PHP in "
            "unconfined_service_t as the site account, with no per-site SELinux category, "
            "PHP unit sandbox, network refusal, or cgroup limit (D-037)"
        )
    return notes


def stop_actions(facts, query, act):
    """Stop OLS and the site units (package parent), then the management units."""
    if not facts.keep:
        ports = facts.ports

        def stop_ols(runner):
            runner("/usr/bin/systemctl", "stop", "lshttpd.service")
            host_facts.installer.wait_closed(ports, host_facts.LISTENER_CLOSE_SECONDS, host_facts.LISTEN_TABLES)

        shown = ", ".join(map(str, ports)) or "none"
        act(f"STOP lshttpd.service, then wait until no listener uses port {shown}", stop_ols)
        for account in facts.accounts:
            units = (
                f"rustiron-site-php@{account}.socket",
                f"rustiron-site-sandbox-check@{account}.timer",
                f"rustiron-site-php@{account}.service",
            )
            act(
                f"STOP and DISABLE {' '.join(units)}",
                lambda runner, units=units: steps.stop_and_disable(runner, query, units),
            )
    try:
        relays = [line.split()[0] for line in query(*host_facts.RELAY_INSTANCES).splitlines() if line.split()]
    except (OSError, subprocess.SubprocessError):
        relays = []
    management = [*host_facts.management_units(facts.record, facts.present), *relays]
    if management:
        act(
            f"STOP and DISABLE {' '.join(management)}", lambda runner: steps.stop_and_disable(runner, query, management)
        )


def parent_actions(facts, act):
    """Lift the flag of the kept Rustiron parent, or restore the package parent."""
    name = host_facts.installer.OLS_PARENT
    if facts.keep:
        act(
            f"UNPIN /{name} (Rustiron parent stays, immutable flag lifted)",
            lambda runner: runner("/usr/bin/chattr", "-i", f"/{name}"),
        )
        return
    parent = facts.record["package_parent"]
    for site in facts.standalone:
        standalone_vhost_action(facts, site, parent, act)
    if facts.restored:
        act(
            f"RESTORECON -F /{name} (the label of a restore that a failed run left)",
            lambda runner: runner("/usr/sbin/restorecon", "-F", "-v", f"/{name}"),
        )
        return
    if facts.standalone_bytes:
        standalone_parent_action(facts, parent, act)
        return
    path, content = facts.target / name, facts.package_bytes

    def restore(runner):
        runner("/usr/bin/chattr", "-i", f"/{name}")
        steps.replace_file(path, content, parent["uid"], parent["gid"], parent["mode"])
        runner("/usr/sbin/restorecon", "-F", "-v", f"/{name}")
        steps.check_parent_label(facts.target, parent["selinux_type"])
        if host_facts.file_digest(path) != parent["sha256"]:
            raise ValueError(f"/{name} differs from the package parent after the restore")
        steps.report_config_test(runner)

    act(
        f"RESTORE /{name} from /{host_facts.installer.PACKAGE_PARENT_COPY} sha256={parent['sha256']} "
        f"owner {parent['uid']}:{parent['gid']} mode {parent['mode']:04o} type {parent['selinux_type']}, "
        "then report the OLS configuration test",
        restore,
    )


def standalone_vhost_action(facts, site, parent, act):
    """D-037 (W387): copy one standalone vhost into the OLS vhost folder, with the package owner."""
    folder = facts.target / host_facts.OLS_VHOSTS / site.account
    content = facts.vhosts[site.account]
    chain = facts.chains.get(site.account, ())

    def copy(runner):
        if host_facts.preflight.metadata(folder) is None:
            folder.mkdir(mode=0o750)
        os.chown(folder, parent["uid"], parent["gid"])
        folder.chmod(0o750)
        target = folder / host_facts.STANDALONE_FILE
        if host_facts.preflight.metadata(target) is None:
            steps.write_exclusive(target, content, parent["uid"], parent["gid"], parent["mode"])
        if host_facts.installer.read_regular(target, host_facts.VHOST_LIMIT) != content:
            raise ValueError(
                f"/{host_facts.OLS_VHOSTS}/{site.account}/{host_facts.STANDALONE_FILE} differs from the ejected vhost"
            )
        # D-064 (W471): the chain and key; the key stays root-only. An HTTP-only
        # site has no chain (an empty tuple), so nothing is written for it.
        for name, data, mode in zip(("fullchain.pem", "key.pem"), chain, (0o644, 0o600), strict=False):
            path = folder / name
            if host_facts.preflight.metadata(path) is None:
                steps.write_exclusive(path, data, facts.owner, facts.owner, mode)
            if host_facts.installer.read_regular(path, host_facts.TLS_LIMIT) != data:
                raise ValueError(f"/{host_facts.OLS_VHOSTS}/{site.account}/{name} differs from the installed chain")
        runner("/usr/sbin/restorecon", "-R", "-F", "-v", f"/{host_facts.OLS_VHOSTS}/{site.account}")

    handed = (
        (
            f", and /{host_facts.TLS}/{site.account}/live/fullchain.pem and key.pem (mode 0600) beside it; "
            "the operator renews them from now on (D-064)"
        )
        if chain
        else ""
    )
    act(
        f"COPY /{host_facts.EJECTED}/{site.account}/vhost.conf -> /{host_facts.OLS_VHOSTS}/{site.account}/{host_facts.STANDALONE_FILE} "
        f"sha256={hashlib.sha256(content).hexdigest()} owner {parent['uid']}:{parent['gid']} "
        f"mode {parent['mode']:04o}{handed}",
        copy,
    )


def standalone_parent_action(facts, parent, act):
    """D-037 (W387): write the standalone parent with the owner, mode, and label of the package parent."""
    name, content = host_facts.installer.OLS_PARENT, facts.standalone_bytes
    digest = hashlib.sha256(content).hexdigest()

    def write(runner):
        runner("/usr/bin/chattr", "-i", f"/{name}")
        steps.replace_file(facts.target / name, content, parent["uid"], parent["gid"], parent["mode"])
        runner("/usr/sbin/restorecon", "-F", "-v", f"/{name}")
        steps.check_parent_label(facts.target, parent["selinux_type"])
        if host_facts.file_digest(facts.target / name) != digest:
            raise ValueError(f"/{name} differs from the standalone parent after the write")
        steps.report_config_test(runner, "the standalone parent")

    act(
        f"WRITE /{name} (standalone parent sha256={digest}, owner {parent['uid']}:{parent['gid']} "
        f"mode {parent['mode']:04o} type {parent['selinux_type']}), then report the OLS configuration "
        "test",
        write,
    )


def serve_actions(facts, act):
    """D-037 (W387): start OLS with the standalone parent and probe each standalone site."""
    if facts.keep or not facts.standalone:
        return
    name, address = facts.listener
    accounts = " ".join(site.account for site in facts.standalone)

    def serve(runner):
        runner("/usr/bin/systemctl", "start", "lshttpd.service")
        for site in facts.standalone:
            if site.static or site.tls:
                # Use the marker on HTTP before checking the same site and
                # handed-over leaf on HTTPS. An HTTP-only site needs its marker.
                for hostname in site.hostname.split(","):
                    host_facts.probe_site(address, hostname, site.account, static=True, https_redirect=site.tls)
                if site.tls:
                    leaf = checks.static_chain_leaf(facts.chains[site.account][0])
                    for hostname in site.tls_hostname.split(","):
                        host_facts.probe_site(
                            facts.tls_listener[1], hostname, site.account, static=site.static, leaf=leaf
                        )
            else:
                host_facts.probe_site(address, site.hostname, site.account)

    act(f"START lshttpd.service, then probe {accounts} through listener {name} on {address}", serve)


def evidence_actions(facts, options, act):
    """Move each evidence path to the archive, or delete it with --destroy-evidence."""
    target, archive, owner = facts.target, facts.archive, facts.owner
    shown = f"/{archive.relative_to(target)}"
    if facts.keep and not options.destroy_evidence:
        act(
            f"COPY /{host_facts.RECORD} -> {shown}/{host_facts.RECORD}",
            lambda runner: shutil.copy2(
                target / host_facts.RECORD,
                steps.private_folders(archive, host_facts.STATE, owner) / Path(host_facts.RECORD).name,
            ),
        )
    # W392 (D-042): the receipt private key never moves into the archive, so
    # no one signs a receipt for this installation after it is removed. The
    # public key stays in the archive and in the operator's off-host record.
    receipt_key = f"{host_facts.installer.RECEIPT_KEY_DIR}/ed25519"
    if (
        not options.destroy_evidence
        and "etc/rustiron" in facts.evidence
        and host_facts.preflight.metadata(target / receipt_key) is not None
    ):
        act(
            f"DELETE /{receipt_key} (the receipt private key; the archive keeps the public key)",
            lambda runner: (target / receipt_key).unlink(),
        )
    # W510 (D-083): the alert push link is a credential of the owner's Kuma
    # monitor, not evidence. It never moves into the archive.
    if (
        not options.destroy_evidence
        and "etc/rustiron" in facts.evidence
        and host_facts.preflight.metadata(target / host_facts.ALERT_PUSH_LINK) is not None
    ):
        act(
            f"DELETE /{host_facts.ALERT_PUSH_LINK} (the alert push link; a credential, not evidence)",
            lambda runner: (target / host_facts.ALERT_PUSH_LINK).unlink(),
        )
    for name in facts.evidence:
        if options.destroy_evidence:
            act(f"DELETE /{name} (--destroy-evidence)", lambda runner, name=name: steps.delete(target / name))
        else:
            act(
                f"ARCHIVE /{name} -> {shown}/{name}",
                lambda runner, name=name: steps.move_into(archive, target, name, owner),
            )


def removal_actions(facts, act):
    """Remove the recorded files and the folders that the installation made."""
    target, record, owner = facts.target, facts.record, facts.owner
    for name, entry in sorted(record["payload"].items()):
        if facts.present[name] and name not in facts.kept_payload:
            act(
                f"REMOVE /{name} sha256={entry['sha256']}",
                lambda runner, name=name, entry=entry: steps.remove_payload(target, name, entry, owner),
            )
    needed = {str(parent) for name in facts.kept_payload for parent in Path(name).parents}
    for directory in sorted(record["created_directories"], key=lambda name: (-name.count("/"), name)):
        if directory not in needed and (target / directory).is_dir():
            act(f"RMDIR /{directory}", lambda runner, directory=directory: (target / directory).rmdir())
    for root in [host_facts.PROBES] + ([] if facts.keep else [host_facts.SITES]):
        path = target / root
        if root in record["state_directories"] and path.is_dir() and not any(path.iterdir()):
            act(f"RMDIR /{root} (empty)", lambda runner, path=path: path.rmdir())
    if not facts.keep:
        act(
            f"CLEAN /{host_facts.SITE_SOCKETS} (the sockets of the stopped site units) and /{host_facts.SANDBOX_LOCK}",
            lambda runner: steps.clean_runtime(target),
        )


def selinux_actions(facts, options, act):
    """Port labels, then modules, then the labels that the modules gave."""
    for kind, protocol, port in facts.port_labels:
        act(
            f"SEMANAGE delete port {kind} {protocol} {port}",
            lambda runner, arguments=("-t", kind, "-p", protocol, port): runner(
                "/usr/sbin/semanage", "port", "-d", *arguments
            ),
        )
    modules = [module for module in facts.removed_modules if module in facts.loaded]
    if modules:
        act(f"SEMODULE remove {' '.join(modules)}", lambda runner: runner("/usr/sbin/semodule", "-r", *modules))
    if not facts.keep:
        for name in facts.record["relabelled"]:
            act(f"RESTORECON /{name}", lambda runner, name=name: runner("/usr/sbin/restorecon", "-v", f"/{name}"))
        if facts.record["sites_mount_kept"]:
            act(
                f"RESTORECON /{host_facts.SITES} (the folder only)",
                lambda runner: runner("/usr/sbin/restorecon", "-v", f"/{host_facts.SITES}"),
            )
    if not options.destroy_evidence:
        shown = f"/{facts.archive.relative_to(facts.target)}"
        act(f"RESTORECON -R {shown}", lambda runner: runner("/usr/sbin/restorecon", "-R", shown))


def account_actions(facts, query, act):
    """Remove the identities that the sysusers file made."""
    for user in facts.record["users"]:
        if host_facts.existing(query, "passwd", user):
            act(f"USERDEL {user}", lambda runner, user=user: runner("/usr/sbin/userdel", user))
    for group in facts.record["groups"]:
        if host_facts.existing(query, "group", group):
            # userdel can remove the user's own group first.
            act(
                f"GROUPDEL {group}",
                lambda runner, group=group: (
                    runner("/usr/sbin/groupdel", group) if host_facts.existing(query, "group", group) else None
                ),
            )


def build_plan(target, options, query, owner=0, stamp=None):
    """Check the host and list each action; change nothing. Refuse with every reason."""
    if options.ols_parent not in ("keep", "package"):
        raise host_facts.Refused(["choose the OLS parent: --ols-parent keep or --ols-parent package"])
    record = host_facts.load_record(target, owner)
    stamp = stamp or time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    facts = host_facts.Facts(
        target, record, options.ols_parent == "keep", target / host_facts.ARCHIVE_ROOT / f"uninstall-{stamp}", owner
    )
    notes, problems = [], []
    checks.check_installation(facts, problems)
    checks.check_sites(facts, options, notes, problems)
    checks.check_parent(facts, problems)
    checks.check_journal(target, options, query, notes, problems)
    checks.check_selinux(facts, query, problems)
    checks.check_evidence(facts, options, problems)
    if problems:
        raise host_facts.Refused(problems)
    notes.extend(stay_notes(facts))

    actions = []

    def act(text, function):
        actions.append((text, function))

    archive = facts.archive
    if not options.destroy_evidence:
        if host_facts.preflight.metadata(target / host_facts.ARCHIVE_ROOT) is None:
            act(
                f"MKDIR /{host_facts.ARCHIVE_ROOT} mode 0700",
                lambda runner: steps.create_private(target / host_facts.ARCHIVE_ROOT, owner),
            )
        act(f"MKDIR /{archive.relative_to(target)} mode 0700", lambda runner: steps.create_private(archive, owner))
    stop_actions(facts, query, act)
    if not options.destroy_evidence:
        for name, text in (
            ("selinux-local-ports.txt", facts.ports_text),
            ("selinux-local-fcontexts.txt", facts.fcontexts_text),
        ):
            act(
                f"SAVE {name} (local SELinux labels before the removal)",
                lambda runner, name=name, text=text: steps.write_exclusive(
                    archive / name, text.encode(), owner, owner, 0o400
                ),
            )
    parent_actions(facts, act)
    evidence_actions(facts, options, act)
    removal_actions(facts, act)
    selinux_actions(facts, options, act)
    account_actions(facts, query, act)
    # D-059: the installer masked the certbot package's timer. W471-F2: the
    # unmask returns it to the package state (its preset enables it; it starts
    # at the next boot). It renews only lineages in /etc/letsencrypt, which
    # Rustiron never wrote.
    act(
        f"UNMASK {host_facts.CERTBOT_TIMER} (back to the package state; not started now)",
        lambda runner: runner("/usr/bin/systemctl", "unmask", host_facts.CERTBOT_TIMER),
    )
    act("DAEMON-RELOAD", lambda runner: runner("/usr/bin/systemctl", "daemon-reload"))
    act("CHECK lshttpd.service is the package unit with no drop-in", lambda runner: check_unit(query))
    serve_actions(facts, act)
    if facts.keep:
        reduced = reduced_record(target, record, facts.kept_payload)
        act(
            f"RECORD /{host_facts.RECORD} (what stays: {len(facts.kept_payload)} files, "
            f"modules {' '.join(host_facts.SERVING_MODULES)})",
            lambda runner: steps.replace_file(target / host_facts.RECORD, reduced, owner, owner, 0o400),
        )
    if not options.destroy_evidence:
        act(
            f"MANIFEST /{archive.relative_to(target)}/MANIFEST and METADATA",
            lambda runner: steps.write_manifest(archive, owner),
        )
    return host_facts.Plan(notes, actions, [site.account for site in facts.standalone])


def reduced_record(target, record, kept_payload):
    """The record of the serving set that --ols-parent keep leaves."""
    needed = {str(parent) for name in kept_payload for parent in Path(name).parents}
    reduced = dict(record)
    reduced["payload"] = {name: record["payload"][name] for name in kept_payload}
    reduced["created_directories"] = sorted(name for name in record["created_directories"] if name in needed)
    reduced["state_directories"] = sorted(
        name
        for name in record["state_directories"]
        if name in host_facts.SERVING_STATE or (name == host_facts.PROBES and (target / host_facts.PROBES).is_dir())
    )
    reduced["modules"] = sorted(host_facts.SERVING_MODULES)
    reduced["users"] = []
    reduced["groups"] = []
    reduced["serving_kept"] = True
    return (json.dumps(reduced, indent=1, sort_keys=True) + "\n").encode()


def check_unit(query):
    mismatches = list(
        host_facts.preflight.ols_unit_mismatches(
            host_facts.preflight.OLS_UNIT_FRESH,
            lambda: query(
                "/usr/bin/systemctl",
                "show",
                *(f"--property={name}" for name in host_facts.preflight.OLS_UNIT_FRESH),
                host_facts.preflight.OLS_UNIT,
            ),
        )
    )
    if mismatches:
        raise ValueError("; ".join(mismatches))
