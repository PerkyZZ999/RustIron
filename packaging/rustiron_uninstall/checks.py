"""The uninstaller's refusal checks (W845): each adds a reason to `problems`
when the host is not in a state the plan may change.
"""

import hashlib
import ipaddress
import json
import ssl
import stat
import subprocess

from rustiron_uninstall import host_facts


def check_installation(facts, problems):
    """Recorded files, installed folders, and Rustiron unit paths."""
    target, record = facts.target, facts.record
    facts.kept_payload = [name for name in host_facts.SERVING_PAYLOAD if facts.keep and name in record["payload"]]
    for name, entry in sorted(record["payload"].items()):
        try:
            facts.present[name] = host_facts.payload_present(target, name, entry, facts.owner)
        except (OSError, ValueError) as error:
            problems.append(str(error))
    problems.extend(host_facts.unknown_entries(target, record, facts.kept_payload))
    try:
        facts.accounts, facts.site_dropins, facts.enrollment = host_facts.scan_units(target, record)
    except host_facts.Refused as refused:
        problems.extend(refused.reasons)


def check_sites(facts, options, notes, problems):
    """The served sites against the parent choice and its acknowledgement.

    D-037 (W387): with the package parent, a site that site_eject made
    standalone keeps serving and needs no acknowledgement.
    """
    try:
        facts.sites, facts.ports, facts.listener, facts.tls_listener = host_facts.include_listener(facts.target)
    except host_facts.Refused as refused:
        problems.extend(refused.reasons)
    legacy = {}
    for site in facts.sites:
        if site.ejected:
            content, reason = host_facts.standalone_vhost(facts.target, site.account, facts.owner)
            site.standalone = content is not None
            if content is not None:
                facts.vhosts[site.account] = content
                site.tls = content.endswith(host_facts.ssl_block(f"/{host_facts.OLS_VHOSTS}/{site.account}").encode())
                site.static_names = host_facts.static_name_count(content)
            else:
                legacy[site.account] = reason
    for site in facts.sites:
        how = "ejected" if site.ejected else "not ejected"
        if site.static:
            action = "SERVES" if facts.keep else "STANDALONE"
            notes.append(f"{action} {site.account} keeps serving as a static vhost")
        elif facts.keep and site.standalone:
            notes.append(
                f"SERVES {site.account} (ejected) through /{host_facts.INCLUDE}/current and {site.config}; "
                f"OLS starts its PHP as {site.account}"
            )
        elif facts.keep:
            notes.append(
                f"SERVES {site.account} ({how}) through /{host_facts.INCLUDE}/current, {site.config}, "
                f"rustiron-site-php@{site.account}.socket, and the rustiron_php module"
            )
        elif site.standalone:
            notes.append(
                f"STANDALONE {site.account} keeps serving: OLS starts its PHP as {site.account} "
                f"from /{host_facts.OLS_VHOSTS}/{site.account}/{host_facts.STANDALONE_FILE}"
            )
        else:
            notes.append(f"UNSERVED {site.account} ({how}): the package parent does not load the Rustiron include")
    managed = [site.account for site in facts.sites if not site.ejected]
    if facts.keep and managed and not options.leave_managed_sites:
        problems.append(
            f"sites served and not ejected: {', '.join(managed)}. Eject them, or pass "
            "--leave-managed-sites to leave them served as-is by the Rustiron-rendered include"
        )
    if facts.keep:
        return
    unserved = [site.account for site in facts.sites if not site.standalone]
    if unserved and not options.unserve_sites:
        problems.append(
            f"sites served by the Rustiron include: {', '.join(unserved)}. "
            "The package parent stops serving them; pass --unserve-sites to accept that"
        )
        problems.extend(legacy[account] for account in unserved if account in legacy)
    facts.standalone = [site for site in facts.sites if site.standalone]
    check_standalone(facts, problems)


def check_standalone(facts, problems):
    """The listener, the maps, and free OLS vhost folders for the standalone sites."""
    if not facts.standalone:
        return
    name, address = facts.listener or (None, None)
    if not host_facts.LISTENER.fullmatch(name or "") or not host_facts.ADDRESS.fullmatch(address or ""):
        problems.append(f"the include defines no single listener for the standalone sites: {facts.listener}")
        facts.listener = None
    vhosts = facts.target / host_facts.OLS_VHOSTS
    if not vhosts.is_dir() or vhosts.is_symlink():
        problems.append(f"/{host_facts.OLS_VHOSTS} is not the OLS package's vhost folder")
    if any(site.tls for site in facts.standalone):
        tls_name, tls_address = facts.tls_listener or (None, None)
        if not host_facts.LISTENER.fullmatch(tls_name or "") or not host_facts.ADDRESS.fullmatch(tls_address or ""):
            problems.append(
                f"the include defines no single TLS listener for the standalone sites: {facts.tls_listener}"
            )
    for site in facts.standalone:
        http_names = (site.hostname or "").split(",")
        tls_names = (site.tls_hostname or "").split(",")
        if (
            not host_facts.ACCOUNT.fullmatch(site.account)
            or len(http_names) != (site.static_names or 1)
            or len(set(http_names)) != len(http_names)
            or not all(host_facts.HOSTNAME.fullmatch(name) for name in http_names)
            or (site.tls and tls_names != http_names)
            or (site.static and not static_listener_scope(facts, site, http_names[0]))
        ):
            problems.append(f"{site.account} has no valid listener map in the include")
        if site.tls:
            try:
                facts.chains[site.account] = host_facts.installed_chain(
                    facts.target, site.account, facts.owner, verify_digest=site.static
                )
                # W511: the leaf pins the HTTPS probe of every handed-over site.
                static_chain_leaf(facts.chains[site.account][0])
            except (OSError, ValueError) as error:
                problems.append(f"{site.account}: {error}")
        folder = facts.target / host_facts.OLS_VHOSTS / site.account
        if host_facts.preflight.metadata(folder) is None:
            continue
        expected = {host_facts.STANDALONE_FILE: facts.vhosts[site.account]}
        if site.account in facts.chains:
            expected.update(zip(("fullchain.pem", "key.pem"), facts.chains[site.account], strict=True))
        try:
            same = (
                not folder.is_symlink()
                and sorted(entry.name for entry in folder.iterdir()) == sorted(expected)
                and all(
                    host_facts.installer.read_regular(folder / name, host_facts.VHOST_LIMIT) == content
                    for name, content in expected.items()
                )
            )
        except (OSError, ValueError):
            same = False
        if not same:
            problems.append(
                f"/{host_facts.OLS_VHOSTS}/{site.account} exists and is not the standalone vhost of a "
                "failed run; move it away first"
            )


def static_listener_scope(facts, site, primary):
    """Bind the standalone vhost to its primary map and enrolled lab listener scope."""
    domains = [
        words[1:]
        for line in facts.vhosts[site.account].splitlines()
        if (words := line.split()) and words[0].lower() == b"vhdomain"
    ]
    if domains != [[primary.encode()]] or not is_loopback(facts.listener):
        return False
    if site.tls:
        return is_loopback(facts.tls_listener)
    return site.static_names == 1 and site.tls_hostname is None


def is_loopback(listener):
    if listener is None:
        return False
    try:
        return ipaddress.ip_address(listener[1].rpartition(":")[0].strip("[]")).is_loopback
    except (ValueError, AttributeError):
        return False


def static_chain_leaf(chain):
    end = b"-----END CERTIFICATE-----"
    first, separator, _ = chain.partition(end)
    if not separator or not first.startswith(b"-----BEGIN CERTIFICATE-----"):
        raise ValueError("the standalone chain has no leaf certificate")
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert((first + end).decode("ascii"))).digest()


def shipped_bytes(facts):
    """The shipped parent text: the installed template, or the live parent while it is the shipped one."""
    shipped = facts.record["shipped_parent_sha256"]
    for name in (host_facts.installer.PARENT_TEMPLATE, host_facts.installer.OLS_PARENT):
        try:
            content = host_facts.installer.read_regular(facts.target / name)
        except (OSError, ValueError):
            continue
        if hashlib.sha256(content).hexdigest() == shipped:
            return content
    return None


def check_parent(facts, problems):
    """For the package parent: the shipped parent now, and the kept package copy."""
    if facts.keep:
        return
    parent = facts.record.get("package_parent")
    try:
        found = host_facts.file_digest(facts.target / host_facts.installer.OLS_PARENT)
    except OSError as error:
        found = None
        problems.append(f"unreadable /{host_facts.installer.OLS_PARENT}: {error.strerror}")
    if facts.standalone and facts.listener is not None:
        # D-037 (W387): the standalone parent replaces the package parent.
        shipped = shipped_bytes(facts)
        if shipped is None:
            problems.append("the shipped parent text is not available to render the standalone parent")
        else:
            facts.standalone_bytes = host_facts.standalone_parent(
                shipped, facts.standalone, facts.listener, facts.tls_listener
            )
    # A run that failed after the restore finds the package or standalone bytes already.
    wanted = (
        hashlib.sha256(facts.standalone_bytes).hexdigest()
        if facts.standalone_bytes
        else parent["sha256"]
        if parent is not None
        else None
    )
    facts.restored = wanted is not None and found == wanted
    if found is not None and found != facts.record["shipped_parent_sha256"] and not facts.restored:
        problems.append(f"/{host_facts.installer.OLS_PARENT} is not the shipped parent; restore refused")
    if parent is None:
        problems.append("the install record has no package parent to restore")
        return
    try:
        facts.package_bytes = host_facts.installer.read_regular(facts.target / host_facts.installer.PACKAGE_PARENT_COPY)
    except (OSError, ValueError) as error:
        problems.append(f"unreadable /{host_facts.installer.PACKAGE_PARENT_COPY}: {error}")
        return
    if hashlib.sha256(facts.package_bytes).hexdigest() != parent["sha256"]:
        problems.append(f"/{host_facts.installer.PACKAGE_PARENT_COPY} differs from the recorded package parent")


def check_journal(target, options, query, notes, problems):
    """No unresolved operation, unless the operator accepts archiving it."""
    journal = target / host_facts.JOURNAL
    if not ((target / host_facts.EXECUTOR).is_file() and journal.is_dir() and any(journal.iterdir())):
        return
    try:
        unresolved = host_facts.unresolved_operations(json.loads(query(*host_facts.OBSERVE)))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        unresolved = [f"the journal observation failed ({error})"]
    if unresolved and not options.accept_unresolved:
        problems.append(
            "unresolved operations: "
            + ", ".join(unresolved)
            + ". Settle them first (docs/operator/11-AFTER-POWER-LOSS.md), or pass "
            "--accept-unresolved to archive them unresolved"
        )
    notes.extend(f"UNRESOLVED {line}" for line in unresolved)


def check_selinux(facts, query, problems):
    """The modules to remove and the local labels that name their types."""
    removed = set(facts.record["modules"]) - (set(host_facts.SERVING_MODULES) if facts.keep else set())
    facts.removed_modules = sorted(removed)
    removed_ports = {kind for module in removed for kind in host_facts.MODULE_PORT_TYPES.get(module, ())}
    known_ports = {kind for kinds in host_facts.MODULE_PORT_TYPES.values() for kind in kinds}
    try:
        facts.ports_text = query("/usr/sbin/semanage", "port", "-l", "-C")
        facts.fcontexts_text = query("/usr/sbin/semanage", "fcontext", "-l", "-C")
        modules = query("/usr/sbin/semodule", "-l")
    except (OSError, subprocess.SubprocessError) as error:
        problems.append(f"SELinux query failed: {error}")
        return
    facts.loaded = {line.split()[0] for line in modules.splitlines() if line.split()}
    # W634 (H-11): refuse unknown loaded rustiron_* SELinux modules that are not
    # tracked in the install record so uninstall never leaves untracked policy loaded.
    recorded_modules = set(facts.record["modules"])
    unknown_modules = sorted(mod for mod in facts.loaded if mod.startswith("rustiron_") and mod not in recorded_modules)
    for mod in unknown_modules:
        problems.append(f"unknown loaded Rustiron SELinux module not in install record: {mod}")
    for kind, protocol, port in host_facts.local_ports(facts.ports_text):
        if kind in removed_ports:
            facts.port_labels.append((kind, protocol, port))
        elif kind.startswith("rustiron_") and kind not in known_ports:
            problems.append(f"local port label {kind} {protocol} {port} names an unknown Rustiron type")
    for line in facts.fcontexts_text.splitlines():
        if "rustiron_" in line:
            problems.append(f"local file context rule names a Rustiron type: {line.strip()}")


def check_evidence(facts, options, problems):
    """The evidence paths, and an archive on the same file system."""
    target = facts.target
    evidence = []
    if facts.keep:
        evidence.extend(("etc/rustiron", host_facts.CADDY_INCLUDE))
        if (target / host_facts.STATE).is_dir():
            evidence.extend(
                f"{host_facts.STATE}/{entry.name}"
                for entry in sorted((target / host_facts.STATE).iterdir())
                if entry.name not in host_facts.KEPT_STATE_ENTRIES
            )
    else:
        evidence.extend(
            (
                "etc/rustiron",
                host_facts.STATE,
                host_facts.INCLUDE,
                host_facts.CADDY_INCLUDE,
                host_facts.EJECTED,
                host_facts.TLS,
                *facts.site_dropins,
            )
        )
    # D-059: the certbot account's state; with the kept parent, the include
    # still names the installed chains, so /etc/rustiron-tls stays.
    evidence.extend((host_facts.ACME_STATE, host_facts.COORDINATOR_STATE, *facts.enrollment))
    facts.evidence = [
        name for name in dict.fromkeys(evidence) if host_facts.preflight.metadata(target / name) is not None
    ]
    if options.destroy_evidence:
        return
    if host_facts.preflight.metadata(facts.archive) is not None:
        problems.append(f"/{facts.archive.relative_to(target)} exists")
    info = host_facts.preflight.metadata(target / host_facts.ARCHIVE_ROOT)
    if info is not None and (
        not stat.S_ISDIR(info.st_mode) or info.st_uid != facts.owner or stat.S_IMODE(info.st_mode) != 0o700
    ):
        problems.append(f"/{host_facts.ARCHIVE_ROOT} must be a root-owned folder with mode 0700")
    device = (target / "var/lib").stat().st_dev
    for name in facts.evidence:
        if (target / name).parent.stat().st_dev != device:
            problems.append(f"/{name} is on another file system than /{host_facts.ARCHIVE_ROOT}")
