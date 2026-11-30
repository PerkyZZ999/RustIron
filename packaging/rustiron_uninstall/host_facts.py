"""The uninstaller's host facts (W385, split out by W845): constants, the install
record, the OLS include and standalone facts, site probes, and unit scans.

Nothing here changes the host.
"""

import dataclasses
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import time


# The packaging folder: install-product.py and preflight live there.
HERE = Path(__file__).resolve().parent.parent


def load_script(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


installer = load_script("install_product", HERE / "install-product.py")


preflight = installer.preflight


RECORD = installer.INSTALL_RECORD


RECORD_LIMIT = 256 * 1024


ARCHIVE_ROOT = "var/lib/rustiron-archive"


UNIT_DIR = "etc/systemd/system"


INCLUDE = "etc/rustiron-ols"


CADDY_INCLUDE = "etc/rustiron-caddy"


EJECTED = "etc/rustiron-ejected"


# D-059: installed certificate chains, and the certbot account's state.
TLS = "etc/rustiron-tls"


ACME_STATE = "var/lib/rustiron-acme"


# D-083 (W510): the root-only push link of the alert check-in.
ALERT_PUSH_LINK = "etc/rustiron/alert-push.url"


# D-059: the installer masks the certbot package's own renewal timer.
CERTBOT_TIMER = "certbot-renew.timer"


TLS_LIMIT = 64 * 1024


STATE = "var/lib/rustiron"


COORDINATOR_STATE = "var/lib/rustiron-coordinator"


# The enrollment drop-in of docs/operator/09-PRODUCT-ENROLLMENT.md step 7.
HELPER_DROPIN = f"{UNIT_DIR}/rustiron-admin-helper.service.d"


SITE_SOCKETS = "run/rustiron-sites"


# The lock file of check-site-sandbox (W046).
SANDBOX_LOCK = "run/rustiron-check-site-sandbox.lock"


SITE_SOCKET = re.compile(r"rs_[a-z][a-z0-9_]{0,31}\.sock")


SITES = preflight.SITES_ROOT


PROBES = "srv/restore-probes"


# What a served site needs after the uninstallation with --ols-parent keep.
# The PHP template starts check-site-sandbox before each pool. The
# rustiron_php module needs a type of rustiron_admin (W383), and
# rustiron_admin and rustiron_executor need types of each other, so the
# three modules stay together.
SERVING_PAYLOAD = (
    f"{UNIT_DIR}/rustiron-site-php@.service",
    f"{UNIT_DIR}/rustiron-site-php@.socket",
    f"{UNIT_DIR}/rustiron-site-sandbox-check@.service",
    f"{UNIT_DIR}/rustiron-site-sandbox-check@.timer",
    "usr/libexec/rustiron/check-site-sandbox",
)


SERVING_MODULES = ("rustiron_admin", "rustiron_executor", "rustiron_php")


SERVING_STATE = (INCLUDE, f"{INCLUDE}/generations", EJECTED, SITES, STATE, f"{STATE}/ols-package")


KEPT_STATE_ENTRIES = ("ols-package", "install-record.json")


# Port types that a module defines. A local port label of a removed type
# blocks the module removal, so it goes first.
MODULE_PORT_TYPES = {
    "rustiron_admin": ("rustiron_ols_port_t",),
    "rustiron_store_relay": ("rustiron_store_port_t",),
}


# The OLS boot guard refuses a manual stop (RefuseManualStop=yes); it is a
# finished oneshot, and nothing starts it once its drop-in is gone.
BOOT_GUARD = "rustiron-ols-boot-guard.service"


# How long OLS may take to close its listeners after a stop. With the package
# KillMode=none, systemd reports the unit stopped while the graceful stop
# still runs; in W385 the old processes kept the listener for about 2 s.
LISTENER_CLOSE_SECONDS = 120


LISTEN_TABLES = ("/proc/net/tcp", "/proc/net/tcp6")


RELAY_INSTANCES = (
    "/usr/bin/systemctl",
    "list-units",
    "--all",
    "--plain",
    "--no-legend",
    "--full",
    "rustiron-store-relay@*",
    "rustiron-mail-relay@*",
)


OBSERVE = (
    "/usr/bin/systemd-run",
    "--wait",
    "--pipe",
    "--quiet",
    "/usr/libexec/rustiron/rustiron-executor",
    "observe",
)


EXECUTOR = "usr/libexec/rustiron/rustiron-executor"


JOURNAL = f"{STATE}/executor"


# The states that docs/operator/11-AFTER-POWER-LOSS.md lists as not settled.
UNRESOLVED = ("intent", "running", "verifying", "compensating", "needs_attention", "cleanup_incomplete")


SITE_DROPIN = re.compile(r"rustiron-site-php@(rs_[a-z][a-z0-9_]{0,31})\.service\.d")


SITE_LINK = re.compile(
    r"rustiron-(?:site-php@(rs_[a-z][a-z0-9_]{0,31})\.socket|"
    r"site-sandbox-check@(rs_[a-z][a-z0-9_]{0,31})\.timer)"
)


GENERATION = re.compile(r"generations/[A-Za-z0-9_-]{1,64}")


INCLUDE_LIMIT = 1024 * 1024


HEX64 = re.compile(r"[0-9a-f]{64}")


# D-037 (W387): the standalone configuration of ejected sites. Each vhost
# goes to the OLS package's own vhost folder; the parent names it there.
OLS_VHOSTS = "usr/local/lsws/conf/vhosts"


STANDALONE_FILE = "vhconf.conf"


VHOST_LIMIT = 256 * 1024


ACCOUNT = re.compile(r"rs_[a-z][a-z0-9_]{0,31}")


HOSTNAME = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")


LISTENER = re.compile(r"[A-Za-z0-9_]{1,64}")


ADDRESS = re.compile(r"(?:\*|[0-9.]{7,15}|\[[0-9a-f:]{2,39}\]):[0-9]{1,5}")


STANDALONE_HEADER = (
    "# Standalone OpenLiteSpeed server configuration for ejected sites (D-037).\n"
    "# The product uninstaller wrote this file. The operator owns it now.\n"
    "# It keeps the reviewed server settings, with WebAdmin disabled, and serves\n"
    "# each ejected site from conf/vhosts/<account>/vhconf.conf. Static sites\n"
    "# keep scripts disabled. The package parent is in the archive.\n\n"
)


# How long the started OLS has to answer for each standalone site.
PROBE_SECONDS = 60


STATIC_VHOST_NAMES = {
    b"# Standalone static vhost": 2,
    b"# Standalone single-name static vhost": 1,
}


class Refused(Exception):
    def __init__(self, reasons):
        super().__init__("; ".join(reasons))
        self.reasons = list(reasons)


@dataclasses.dataclass
class Options:
    ols_parent: str | None = None
    leave_managed_sites: bool = False
    unserve_sites: bool = False
    destroy_evidence: bool = False
    accept_unresolved: bool = False


@dataclasses.dataclass
class Site:
    account: str
    config: str
    ejected: bool
    hostname: str | None = None
    # D-037 (W387): ejected with the standalone vhost that site_eject renders.
    standalone: bool = False
    # D-064 (W471): its standalone vhost serves the installed chain.
    tls: bool = False
    tls_hostname: str | None = None
    static_names: int | None = None

    @property
    def static(self):
        return self.static_names is not None


@dataclasses.dataclass
class Plan:
    notes: list
    actions: list
    # D-037 (W387): the accounts that the standalone parent serves.
    standalone: list = dataclasses.field(default_factory=list)


def check_record(record):
    """The record names only paths, modules, and identities of the product."""
    problems = []
    if not isinstance(record, dict) or record.get("schema") != installer.INSTALL_RECORD_SCHEMA:
        return ["unrecognized install record"]
    payload = record.get("payload")
    if not isinstance(payload, dict):
        return ["install record has no payload"]
    for name, entry in payload.items():
        if installer.PAYLOAD_MODES.get(name) is None:
            problems.append(f"install record names /{name}, which is not a product file")
        elif (
            not isinstance(entry, dict)
            or entry.get("mode") != installer.PAYLOAD_MODES[name]
            or not HEX64.fullmatch(str(entry.get("sha256")))
        ):
            problems.append(f"install record entry for /{name} is not valid")
    allowed = {
        "created_directories": installer.payload_directories(),
        "state_directories": set(installer.STATE_DIRS),
        "modules": set(preflight.MODULES),
        "users": set(installer.SYSUSERS_USERS),
        "groups": set(installer.SYSUSERS_GROUPS),
        "relabelled": {installer.LSPHP},
    }
    for key, names in allowed.items():
        value = record.get(key)
        if not isinstance(value, list) or not all(isinstance(name, str) for name in value):
            problems.append(f"install record has no list {key}")
            continue
        for name in value:
            if name not in names:
                problems.append(f"install record names {name} in {key}, which the product does not make")
    for key in ("sites_mount_kept", "serving_kept"):
        if not isinstance(record.get(key), bool):
            problems.append(f"install record has no {key}")
    if not HEX64.fullmatch(str(record.get("shipped_parent_sha256"))):
        problems.append("install record has no shipped parent digest")
    parent = record.get("package_parent")
    if parent is not None and not (
        isinstance(parent, dict)
        and HEX64.fullmatch(str(parent.get("sha256")))
        and all(isinstance(parent.get(key), int) for key in ("uid", "gid", "mode"))
        and 0 <= parent["mode"] <= 0o777
        and (parent.get("selinux_type") is None or isinstance(parent["selinux_type"], str))
    ):
        problems.append("install record has an invalid package parent entry")
    return problems


def load_record(target, owner=0):
    path = target / RECORD
    try:
        info = path.lstat()
        content = installer.read_regular(path, RECORD_LIMIT)
    except FileNotFoundError:
        raise Refused([f"no install record /{RECORD}: install-product.py did not install this host"]) from None
    except (OSError, ValueError) as error:
        raise Refused([f"unreadable install record /{RECORD}: {error}"]) from None
    if info.st_uid != owner or info.st_mode & 0o022:
        raise Refused([f"install record /{RECORD} is not owned by root or is writable by others"])
    try:
        record = json.loads(content)
    except ValueError:
        raise Refused([f"install record /{RECORD} is not JSON"]) from None
    problems = check_record(record)
    if problems:
        raise Refused(problems)
    return record


def file_digest(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(descriptor, "rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def payload_present(target, name, entry, owner=0):
    """True for the installed file, False when absent; refuse anything else."""
    path = target / name
    info = preflight.metadata(path)
    if info is None:
        return False
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or (info.st_uid, info.st_gid) != (owner, owner)
        or stat.S_IMODE(info.st_mode) != entry["mode"]
        or file_digest(path) != entry["sha256"]
    ):
        raise ValueError(f"/{name} differs from the installed file")
    return True


def served_sites(target):
    """The virtual hosts that the live Rustiron include serves, in file order."""
    return include_facts(target)[0]


def listener_ports(target):
    """The TCP ports of the listeners that the live Rustiron include defines."""
    return include_facts(target)[1]


def include_facts(target):
    """(sites, listener ports) of the live Rustiron include; both empty without `current`."""
    sites, ports, _listener, _tls = include_listener(target)
    return sites, ports


def include_listener(target):
    """(sites with hostnames, listener ports, plain listener, TLS listener) of the include.

    Each listener is (name, address) or None.
    """
    link = target / INCLUDE / "current"
    if not link.is_symlink():
        if preflight.metadata(link) is not None:
            raise Refused([f"/{INCLUDE}/current is not a link"])
        return [], [], None, None
    destination = os.readlink(link)
    if not GENERATION.fullmatch(destination):
        raise Refused([f"/{INCLUDE}/current names {destination!r}, not a generation"])
    vhosts = target / INCLUDE / destination / "vhosts.conf"
    try:
        text = installer.read_regular(vhosts, INCLUDE_LIMIT).decode("utf-8")
    except (OSError, ValueError, UnicodeDecodeError) as error:
        raise Refused([f"unreadable /{INCLUDE}/{destination}/vhosts.conf: {error}"]) from None
    sites, ports, account, listeners, maps, secure = [], [], None, [], [], []
    in_listener = False
    for line in text.splitlines():
        words = line.split()
        if len(words) == 2 and words[0] == "address" and words[1].rpartition(":")[2].isdecimal():
            ports.append(int(words[1].rpartition(":")[2]))
            if in_listener and listeners[-1][1] is None:
                listeners[-1] = (listeners[-1][0], words[1])
        if len(words) == 3 and words[0] == "listener" and words[2] == "{":
            listeners.append((words[1], None))
            secure.append(False)
            maps.append({})
            in_listener = True
        elif words == ["}"]:
            in_listener = False
        elif words == ["secure", "1"] and in_listener:
            secure[-1] = True
        elif len(words) == 3 and words[0] == "map" and in_listener:
            if words[1] in maps[-1]:
                raise Refused([f"duplicate listener map for {words[1]}"])
            maps[-1][words[1]] = words[2]
        elif len(words) == 3 and words[0] == "virtualHost" and words[2] == "{":
            account = words[1]
        elif account and len(words) == 2 and words[0] == "configFile":
            ejected = words[1] == f"/{EJECTED}/{account}/vhost.conf"
            sites.append(Site(account, words[1], ejected))
            account = None
    # D-059: the plain listener, and the one TLS listener when there is one.
    plain = [i for i, is_tls in enumerate(secure) if not is_tls]
    tls = [i for i, is_tls in enumerate(secure) if is_tls]
    listener = listeners[plain[0]] if len(plain) == 1 and len(tls) <= 1 else None
    for site in sites:
        if listener is not None:
            site.hostname = maps[plain[0]].get(site.account)
        if len(tls) == 1:
            site.tls_hostname = maps[tls[0]].get(site.account)
    return sites, sorted(set(ports)), listener, (listeners[tls[0]] if len(tls) == 1 else None)


def static_name_count(content):
    return STATIC_VHOST_NAMES.get(content.partition(b"\n")[0])


def standalone_vhost(target, account, owner=0):
    """(bytes, None) for a standalone vhost of an ejected site, else (None, the reason).

    A standalone site serves static files or starts PHP through OLS as its
    site account. A vhost copied by an earlier eject still uses managed PHP.
    """
    path = target / EJECTED / account / "vhost.conf"
    try:
        info = path.lstat()
        content = installer.read_regular(path, VHOST_LIMIT)
        text = content.decode("utf-8")
    except (OSError, ValueError, UnicodeDecodeError) as error:
        return None, f"unreadable /{EJECTED}/{account}/vhost.conf: {error}"
    if info.st_uid != owner or info.st_mode & 0o022 or info.st_nlink != 1:
        return None, f"/{EJECTED}/{account}/vhost.conf is not a root-owned file"
    # D-064 (W470): the one vhssl block that site_eject renders names the
    # installed chain; the hand-over points it at the copies.
    static = static_name_count(content) is not None
    installed = ssl_block(f"/{TLS}/{account}/live")
    tls_copy = ""
    if text.endswith(installed):
        text = text.removesuffix(installed)
        tls_copy = ssl_block(f"/{OLS_VHOSTS}/{account}")
    lines = {line.strip() for line in text.splitlines()}
    standalone = static or {f"extUser {account}", f"extGroup {account}"} <= lines
    config_lines = (line for line in lines if not (static and line.startswith("vhDomain ")))
    if not standalone or any("rustiron" in line.lower() for line in config_lines):
        return None, f"{account} was ejected before W387; its vhost uses the Rustiron PHP unit"
    if static and re.search(r"^\s*vhssl\b", text, re.MULTILINE | re.IGNORECASE):
        return None, f"{account} has an unexpected standalone TLS block"
    return (text + tls_copy).encode(), None


def ssl_block(folder):
    """The vhost SSL block of D-059 for the chain in `folder`."""
    return f"vhssl {{\n keyFile {folder}/key.pem\n certFile {folder}/fullchain.pem\n certChain 1\n}}\n"


def installed_chain(target, account, owner=0, *, verify_digest=False):
    """D-064: (fullchain bytes, key bytes) of the site's live chain, or raise ValueError."""
    folder = target / TLS / account / "live"
    if not folder.is_symlink() or not HEX64.fullmatch(os.readlink(folder)):
        raise ValueError(f"/{TLS}/{account}/live is not the link to an installed chain")
    files = []
    for name in ("fullchain.pem", "key.pem"):
        path = folder / name
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_nlink != 1:
            raise ValueError(f"/{TLS}/{account}/live/{name} is not a root-owned file")
        files.append(installer.read_regular(path, TLS_LIMIT))
    if b"-----BEGIN CERTIFICATE-----" not in files[0] or b"PRIVATE KEY-----" not in files[1]:
        raise ValueError(f"/{TLS}/{account}/live does not hold a chain and a key")
    if verify_digest and hashlib.sha256(files[0]).hexdigest() != os.readlink(folder):
        raise ValueError(f"/{TLS}/{account}/live chain does not match its installed digest")
    return tuple(files)


def standalone_parent(shipped, sites, listener, tls_listener=None):
    """The standalone parent: the shipped server settings, a virtual host for each site, one listener.

    The comment lines and the include line of the shipped parent go. The
    virtual host lines are the ones that the executor renders for a site.
    """
    body, blank = [], True
    for line in shipped.decode("utf-8").splitlines():
        if line.lstrip().startswith("#") or line.startswith("include "):
            continue
        if not line.strip():
            if not blank:
                body.append("")
            blank = True
            continue
        body.append(line)
        blank = False
    text = STANDALONE_HEADER + "\n".join(body).rstrip("\n") + "\n\n"
    ordered = sorted(sites, key=lambda site: site.account)
    for site in ordered:
        scripts = int(not site.static)
        text += (
            f"virtualHost {site.account} {{\n vhRoot /{SITES}/{site.account}/\n"
            f" configFile $SERVER_ROOT/conf/vhosts/{site.account}/{STANDALONE_FILE}\n"
            f" allowSymbolLink 0\n enableScript {scripts}\n restrained 1\n setUIDMode 0\n}}\n"
        )
    name, address = listener
    text += f"listener {name} {{\n address {address}\n secure 0\n"
    for site in ordered:
        text += f" map {site.account} {site.hostname}\n"
    text += "}\n"
    # D-064 (W471): the TLS listener of the sites whose chain was handed over.
    secure = [site for site in ordered if site.tls]
    if secure and tls_listener is not None:
        tls_name, tls_address = tls_listener
        folder = f"/{OLS_VHOSTS}/{secure[0].account}"
        text += (
            f"listener {tls_name} {{\n address {tls_address}\n secure 1\n"
            f" keyFile {folder}/key.pem\n certFile {folder}/fullchain.pem\n certChain 1\n"
        )
        for site in secure:
            text += f" map {site.account} {site.tls_hostname}\n"
        text += "}\n"
    return text.encode()


def probe_address(address):
    """The local address to probe a listener on: a wildcard host becomes 127.0.0.1."""
    host, _, port = address.rpartition(":")
    return f"127.0.0.1:{port}" if host in ("*", "0.0.0.0") else address


def php_answered(status, redirect_by, page):
    """The PHP login page shows a working PHP: the WordPress login form (200), or the
    WordPress redirect of a site that is not installed yet (302 with X-Redirect-By).
    Both need the site's PHP and its database connection. The PHP source is never one."""
    if "<?php" in page:
        return False
    return (status == 200 and "loginform" in page) or (status == 302 and redirect_by == "WordPress")


def site_response(address, hostname, path, leaf):
    host, _, port = probe_address(address).rpartition(":")
    connection = http.client.HTTPConnection(host.strip("[]"), int(port), timeout=10)
    try:
        if leaf is not None:
            # The lab does not install the private CA in the host trust store.
            # Pin the leaf from the trusted, copied chain and send the exact SNI.
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            connection.connect()
            connection.sock = context.wrap_socket(connection.sock, server_hostname=hostname)
            if hashlib.sha256(connection.sock.getpeercert(binary_form=True)).digest() != leaf:
                raise OSError("TLS leaf differs from the handed-over certificate")
        connection.request("GET", path, headers={"Host": hostname})
        response = connection.getresponse()
        return (
            response.status,
            response.getheader("X-Redirect-By", ""),
            response.read(1024 * 1024).decode("utf-8", "replace"),
            response.getheader("Location", ""),
        )
    finally:
        connection.close()


def probe_site(address, hostname, account, *, static=False, leaf=None, https_redirect=False):
    """A standalone site answers with its marker and, for WordPress, its login.
    With `https_redirect`, the exact redirect of the marker to the same name over
    HTTPS also answers (W511-F3): the site's own rules apply to its marker after the
    eject; the HTTPS probe with the pinned leaf checks the marker itself."""
    deadline = time.monotonic() + PROBE_SECONDS
    last = "no answer"
    while True:
        try:
            marker_status, _, marker, location = site_response(address, hostname, "/rustiron-site.txt", leaf)
            last = f"marker {marker_status}"
            accepted = marker_status == 200 and marker.strip() == account
            if not accepted and https_redirect and marker_status in (301, 302, 307, 308):
                accepted = location == f"https://{hostname}/rustiron-site.txt"
                static = True
            if accepted and not static:
                status, redirect_by, page, _ = site_response(address, hostname, "/wp-login.php", leaf)
                last += f", PHP login page {status}"
                accepted = php_answered(status, redirect_by, page)
            if accepted:
                listener = "HTTPS" if leaf is not None else "HTTP"
                print(f"PROBE {account} {hostname}: {listener} {last}", flush=True)
                return
        except (OSError, http.client.HTTPException) as error:
            last = str(error)
        if time.monotonic() > deadline:
            raise ValueError(f"{account} does not answer through {address}: {last}")
        time.sleep(1)


def unresolved_operations(observation):
    """Every `operation_id state` pair at any depth whose state is not settled."""
    found = []

    def walk(value):
        if isinstance(value, dict):
            if value.get("state") in UNRESOLVED and isinstance(value.get("operation_id"), str):
                found.append(f"{value['operation_id']} {value['state']}")
            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for child in value:
                walk(child)

    walk(observation)
    return found


def management_units(record, present):
    """The installed management timers, then services, that are present, without
    templates and the guard. W511-F4 (P08): an enabled timer (the scheduled capture,
    the WordPress jobs, the alert check-in) is stopped and disabled first, so it
    neither starts a removed service nor leaves its enable link behind."""
    names = {".timer": [], ".service": []}
    for name in sorted(record["payload"]):
        unit = Path(name).name
        kind = Path(unit).suffix
        if (
            name.startswith("usr/lib/systemd/system/")
            and present.get(name)
            and kind in names
            and "@" not in unit
            and unit != BOOT_GUARD
        ):
            names[kind].append(unit)
    return [*names[".timer"], *names[".service"]]


def management_unit_names(record):
    names = []
    for name in record["payload"]:
        if name.startswith("usr/lib/systemd/system/"):
            names.append(Path(name).name)
    return names


def is_management_unit(name, units):
    for unit in units:
        if name == unit:
            return True
        if "@." in unit:
            prefix, suffix = unit.split("@.", 1)
            if name.startswith(prefix + "@") and name.endswith("." + suffix):
                return True
    return False


def scan_units(target, record):
    """Classify each Rustiron path in the unit folders; refuse unknown ones.

    Returns (site accounts, site drop-in folders, enrollment folders).
    """
    units = management_unit_names(record)
    accounts, dropins, enrollment, problems = set(), [], [], []
    for root in preflight.UNIT_ROOTS:
        folder = target / root
        if not folder.is_dir() or folder.is_symlink():
            continue
        for entry in sorted(folder.iterdir()):
            relative = f"{root}/{entry.name}"
            if entry.name.startswith("rustiron-"):
                site = SITE_DROPIN.fullmatch(entry.name)
                if relative in record["payload"]:
                    continue
                if relative == HELPER_DROPIN:
                    enrollment.append(relative)
                elif root == UNIT_DIR and site:
                    accounts.add(site.group(1))
                    dropins.append(relative)
                else:
                    problems.append(f"/{relative} was not installed")
            elif entry.suffix in {".wants", ".requires", ".upholds"} and entry.is_dir():
                for link in sorted(entry.glob("rustiron-*")):
                    site = SITE_LINK.fullmatch(link.name)
                    if site:
                        accounts.add(site.group(1) or site.group(2))
                    elif not is_management_unit(link.name, units):
                        problems.append(f"/{root}/{entry.name}/{link.name} was not installed")
    if problems:
        raise Refused(problems)
    return sorted(accounts), dropins, enrollment


def unknown_entries(target, record, kept):
    """Entries of installed folders that neither the record nor a kept file names."""
    payload = set(record["payload"]) | set(kept)
    created = set(record["created_directories"])
    problems = []
    for directory in sorted(created):
        path = target / directory
        if not path.is_dir() or path.is_symlink():
            continue
        for entry in sorted(path.iterdir()):
            relative = f"{directory}/{entry.name}"
            if relative not in payload and relative not in created:
                problems.append(f"/{relative} was not installed")
    return problems


def local_ports(text):
    """(type, protocol, port) for each local port label line."""
    labels = []
    for line in text.splitlines():
        words = line.replace(",", " ").split()
        if len(words) >= 3 and words[1] in ("tcp", "udp", "sctp", "dccp") and words[0].endswith("_t"):
            labels.extend((words[0], words[1], port) for port in words[2:])
    return labels


def existing(query, database, name):
    try:
        return query("/usr/bin/getent", database, name).strip()
    except (OSError, subprocess.SubprocessError):
        return ""


@dataclasses.dataclass
class Facts:
    """What the read-only checks found; the actions use it."""

    target: Path
    record: dict
    keep: bool
    archive: Path
    owner: int
    present: dict = dataclasses.field(default_factory=dict)
    kept_payload: list = dataclasses.field(default_factory=list)
    accounts: list = dataclasses.field(default_factory=list)
    site_dropins: list = dataclasses.field(default_factory=list)
    enrollment: list = dataclasses.field(default_factory=list)
    sites: list = dataclasses.field(default_factory=list)
    ports: list = dataclasses.field(default_factory=list)
    package_bytes: bytes | None = None
    restored: bool = False
    ports_text: str = ""
    fcontexts_text: str = ""
    loaded: set = dataclasses.field(default_factory=set)
    removed_modules: list = dataclasses.field(default_factory=list)
    port_labels: list = dataclasses.field(default_factory=list)
    evidence: list = dataclasses.field(default_factory=list)
    # D-037 (W387): with the package parent, the standalone sites, their
    # vhost bytes, the listener, and the standalone parent bytes.
    listener: tuple | None = None
    standalone: list = dataclasses.field(default_factory=list)
    vhosts: dict = dataclasses.field(default_factory=dict)
    standalone_bytes: bytes | None = None
    # D-064 (W471): the TLS listener, and each TLS standalone site's chain and key.
    tls_listener: tuple | None = None
    chains: dict = dataclasses.field(default_factory=dict)
