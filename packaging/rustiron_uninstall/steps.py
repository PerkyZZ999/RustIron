"""The uninstaller's file and unit steps (W845): the effects that the plan's
actions run, each on a path that the install record or the host facts name.
"""

import os
from pathlib import Path
import shutil
import stat
import subprocess

from rustiron_uninstall import host_facts


def create_private(path, owner=0):
    path.mkdir(mode=0o700)
    os.chown(path, owner, owner)
    path.chmod(0o700)


def private_folders(archive, relative, owner=0):
    """Create each missing folder of `relative` below the archive, mode 0700."""
    folder = archive
    for part in Path(relative).parts:
        folder = folder / part
        if host_facts.preflight.metadata(folder) is None:
            create_private(folder, owner)
    return folder


def move_into(archive, target, relative, owner=0):
    private_folders(archive, Path(relative).parent, owner)
    os.rename(target / relative, archive / relative)


def delete(path):
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink()


def write_exclusive(path, content, uid, gid, mode):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    descriptor = os.open(path, flags, 0o600)
    with os.fdopen(descriptor, "wb") as written:
        written.write(content)
        written.flush()
        os.fchown(written.fileno(), uid, gid)
        os.fchmod(written.fileno(), mode)
        os.fsync(written.fileno())


def replace_file(path, content, uid, gid, mode):
    staged = path.with_name(f"{path.name}.rustiron-uninstall")
    write_exclusive(staged, content, uid, gid, mode)
    try:
        os.rename(staged, path)
    except BaseException:
        staged.unlink(missing_ok=True)
        raise
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def write_manifest(archive, owner=0):
    """MANIFEST: sha256sum lines for each file. METADATA: kind, owner, mode of each entry."""
    sums, metadata = [], []
    for path in sorted(archive.rglob("*")):
        relative = str(path.relative_to(archive))
        info = path.lstat()
        kind = "dir" if stat.S_ISDIR(info.st_mode) else "link" if stat.S_ISLNK(info.st_mode) else "file"
        metadata.append(f"{kind} {info.st_uid}:{info.st_gid} {stat.S_IMODE(info.st_mode):04o} {relative}")
        if kind == "file":
            sums.append(f"{host_facts.file_digest(path)}  {relative}")
    write_exclusive(archive / "MANIFEST", ("\n".join(sums) + "\n").encode(), owner, owner, 0o400)
    write_exclusive(archive / "METADATA", ("\n".join(metadata) + "\n").encode(), owner, owner, 0o400)


def clean_runtime(target):
    """Remove what the stopped site units leave in /run (W385).

    systemd keeps a socket file after the socket unit stops. Only sockets
    named after a site account and the sandbox check lock go; any other
    entry keeps the folder.
    """
    sockets = target / host_facts.SITE_SOCKETS
    if sockets.is_dir() and not sockets.is_symlink():
        for entry in sockets.iterdir():
            if host_facts.SITE_SOCKET.fullmatch(entry.name) and stat.S_ISSOCK(entry.lstat().st_mode):
                entry.unlink()
        if not any(sockets.iterdir()):
            sockets.rmdir()
    lock = target / host_facts.SANDBOX_LOCK
    info = host_facts.preflight.metadata(lock)
    if info is not None and stat.S_ISREG(info.st_mode):
        lock.unlink()


def stop_and_disable(runner, query, units):
    """Stop the loaded units, then disable each one that `systemctl is-enabled` reports enabled."""
    loaded = []
    for unit in units:
        try:
            if query("/usr/bin/systemctl", "show", "-p", "LoadState", "--value", unit).strip() == "loaded":
                loaded.append(unit)
        except (OSError, subprocess.SubprocessError):
            continue
    units = loaded
    if not units:
        return
    runner("/usr/bin/systemctl", "stop", *units)
    enabled = []
    for unit in units:
        try:
            if query("/usr/bin/systemctl", "is-enabled", unit).strip() == "enabled":
                enabled.append(unit)
        except (OSError, subprocess.SubprocessError):
            continue
    if enabled:
        runner("/usr/bin/systemctl", "disable", *enabled)


def remove_payload(target, name, entry, owner):
    if host_facts.payload_present(target, name, entry, owner):
        (target / name).unlink()


def report_config_test(runner, which="the package parent"):
    """Run `openlitespeed -t` once and print its result; it is not a gate.

    W385: the package parent of openlitespeed 1.9.4 gives exit status 1 with
    only two WARN lines for the Example virtual host, and OLS starts with it.
    """
    try:
        runner("/usr/local/lsws/bin/openlitespeed", "-t")
        print(f"NOTE OLS configuration test of {which}: exit status 0", flush=True)
    except subprocess.CalledProcessError as error:
        print(f"NOTE OLS configuration test of {which}: exit status {error.returncode}", flush=True)


def check_parent_label(target, expected):
    path = target / host_facts.installer.OLS_PARENT
    try:
        found = host_facts.preflight.selinux_type(path)
    except OSError:
        return
    if expected and found != expected:
        raise ValueError(f"/{host_facts.installer.OLS_PARENT} has SELinux type {found}, expected {expected}")
