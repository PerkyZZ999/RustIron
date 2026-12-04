// W890 (item 129): split from platform-data.ts. Diagnosis findings from a live observation.
import type { Machine, Observation } from "./live";
import { type DiagnosisFinding } from "./platform-types";

function clockFinding(clock: NonNullable<Machine["clock"]>): DiagnosisFinding {
  const synced = clock.synchronized === true;
  const state = synced ? "ok" : clock.synchronized === false ? "warn" : "unknown";
  const subject = synced
    ? "synchronized"
    : clock.synchronized === false
      ? "unsynchronized"
      : "unknown";
  return {
    id: "live-clock",
    state,
    check: "Clock",
    subject,
    owner: "host",
    seen: "live",
    reason: "Grant validity windows and ACME renewal require an accurate clock.",
    action: synced ? "No action required." : "Check chronyd status on the host.",
  };
}

function databaseFinding(db: NonNullable<Machine["database"]>): DiagnosisFinding {
  const ok = db.ping === "responding";
  return {
    id: "live-db",
    state: ok ? "ok" : db.ping === "not_responding" ? "fail" : "unknown",
    check: "Database",
    subject: `MariaDB ${db.ping}`,
    owner: "host",
    seen: "live",
    reason: `Local socket check against ${db.socket}.`,
    action: ok ? "No action required." : "Inspect mariadb.service on the host.",
  };
}

function selinuxFinding(selinux: string | null): DiagnosisFinding {
  const normalized = selinux?.trim().toLowerCase() ?? "";
  const enforcing = normalized === "enforcing";
  return {
    id: "live-selinux",
    state: enforcing ? "ok" : normalized ? "fail" : "unknown",
    check: "SELinux",
    subject: selinux ?? "unobserved",
    owner: "host",
    seen: "live",
    reason: "Observed from /sys/fs/selinux/enforce via rustiron-control.",
    action: enforcing
      ? "No action required."
      : "Restore enforcing mode before running production sites.",
  };
}

function sshReadableFinding(ssh: NonNullable<Machine["ssh"]>): DiagnosisFinding {
  const hardened =
    ssh.password_authentication === "no" &&
    ssh.kbd_interactive_authentication !== "yes" &&
    ssh.permit_root_login !== "yes";
  if (hardened) {
    return {
      id: "live-ssh",
      state: "ok",
      check: "SSH",
      subject: `key-only (${ssh.permit_root_login ?? "restricted"}, password auth off)`,
      owner: "host",
      seen: "live",
      reason: "Effective sshd -T authentication policy observed on this host.",
      action: "No action required.",
    };
  }
  return {
    id: "live-ssh",
    state: "warn",
    check: "SSH",
    subject: `root=${ssh.permit_root_login ?? "?"} · password=${ssh.password_authentication ?? "?"}`,
    owner: "host",
    seen: "live",
    reason: "Effective sshd -T authentication policy observed on this host.",
    action:
      "Disable SSH password authentication and root password login in /etc/ssh/sshd_config.d/01-rustiron-ssh.conf.",
    command:
      "sudo sshd -T | grep -Ei '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin)'",
  };
}

function isUnitActive(services: Machine["services"] | undefined, unit: string): boolean {
  return Boolean(services?.some((s) => s.unit === unit && s.active === "active"));
}

function sshFinding(ssh: Machine["ssh"], services?: Machine["services"]): DiagnosisFinding | null {
  if (!ssh) return null;
  if (ssh.readable) return sshReadableFinding(ssh);
  const running = isUnitActive(services, "sshd.service");
  return {
    id: "live-ssh",
    state: "unknown",
    check: "SSH",
    subject: running
      ? "sshd.service running · policy check is root-only"
      : "sshd -T requires privileged host observation",
    owner: "host",
    seen: "live",
    reason: running
      ? "sshd.service is active on the host, while effective sshd -T directives stay root-only by security design. The unprivileged Console never escalates to read them."
      : "Unprivileged observation cannot inspect root-only sshd -T effective settings; verify SSH policy directly on the server as root.",
    action: "Verify SSH policy as root.",
    command: "sudo sshd -T | grep -Ei '^(passwordauthentication|permitrootlogin)'",
  };
}

function firewallReadableFinding(firewall: NonNullable<Machine["firewall"]>): DiagnosisFinding {
  const zone = firewall.default_zone ?? "unknown";
  const svcList = firewall.services?.length ? ` (${firewall.services.join(", ")})` : "";
  if (firewall.state === "running") {
    return {
      id: "live-firewalld",
      state: "ok",
      check: "firewalld",
      subject: `running · zone ${zone}${svcList}`,
      owner: "host",
      seen: "live",
      reason: "Active firewalld daemon state and default zone observed via firewall-cmd.",
      action: "No action required.",
    };
  }
  return {
    id: "live-firewalld",
    state: "fail",
    check: "firewalld",
    subject: `state ${firewall.state ?? "stopped"}`,
    owner: "host",
    seen: "live",
    reason: "Active firewalld daemon state and default zone observed via firewall-cmd.",
    action:
      "Start firewalld and verify the Rustiron zone with rustiron-host firewall-zone --check.",
    command: "sudo systemctl status firewalld",
  };
}

function firewallFinding(
  firewall: Machine["firewall"],
  services?: Machine["services"],
): DiagnosisFinding | null {
  if (!firewall) return null;
  if (firewall.readable) return firewallReadableFinding(firewall);
  const running = isUnitActive(services, "firewalld.service");
  return {
    id: "live-firewalld",
    state: "unknown",
    check: "firewalld",
    subject: running
      ? "firewalld.service running · zone rules are root-only"
      : "firewall-cmd requires privileged host observation",
    owner: "host",
    seen: "live",
    reason: running
      ? "firewalld.service is active on the host, while D-Bus zone rules stay root-only by security design. Verify active zones from the server shell as root."
      : "Unprivileged accounts cannot query firewalld D-Bus state; Rustiron keeps this honest instead of assuming the firewall is active.",
    action: "Inspect active zones as root.",
    command: "sudo firewall-cmd --get-active-zones && sudo firewall-cmd --zone=rustiron --list-all",
  };
}

function storageFinding(disk: Machine["disk"]): DiagnosisFinding | null {
  if (!disk || !disk.total_bytes || disk.total_bytes <= 0 || disk.available_bytes == null) {
    return null;
  }
  const freePct = Math.max(
    0,
    Math.min(100, Math.round((disk.available_bytes / disk.total_bytes) * 100)),
  );
  const state: DiagnosisFinding["state"] = freePct < 10 ? "fail" : freePct < 15 ? "warn" : "ok";
  return {
    id: "live-storage",
    state,
    check: "Storage",
    subject: `${disk.path} · ${freePct}% free`,
    owner: "host",
    seen: "live",
    reason: "Filesystem headroom observed via rustiron-control.",
    action:
      state === "ok"
        ? "No action required."
        : "Free disk space or expand host storage before backups or updates stall.",
  };
}

function postgresqlFinding(pg: Machine["postgresql"]): DiagnosisFinding | null {
  if (!pg || !pg.installed) return null;
  if ((pg.listeners_beyond_loopback ?? 0) > 0) {
    return {
      id: "live-pg18-bind",
      state: "fail",
      check: "PostgreSQL 18",
      subject: `${pg.listeners_beyond_loopback} external listener(s) on :5432`,
      owner: "host",
      seen: "live",
      reason: "PostgreSQL 18 must listen strictly on 127.0.0.1:5432 and never bind externally.",
      action: "Set listen_addresses = '127.0.0.1' in postgresql.conf and restart postgresql-18.",
      command: "sudo systemctl restart postgresql-18 && ss -tlnp '( sport = :5432 )'",
      runbook: "PostgreSQL 18 guide",
      guideSlug: "postgresql-18",
    };
  }
  const ok = pg.ping === "responding";
  return {
    id: "live-pg18",
    state: ok ? "ok" : pg.ping === "not_responding" ? "fail" : "unknown",
    check: "PostgreSQL 18",
    subject: ok ? "127.0.0.1:5432 responding · loopback only" : `PostgreSQL 18 ${pg.ping}`,
    owner: "host",
    seen: "live",
    reason: "Loopback pg_isready and socket listener check on 127.0.0.1:5432.",
    action: ok ? "No action required." : "Inspect postgresql-18.service logs on the host.",
    runbook: "PostgreSQL 18 guide",
    guideSlug: "postgresql-18",
  };
}

function caddyFinding(caddy: Machine["caddy"]): DiagnosisFinding | null {
  if (!caddy || !caddy.installed) return null;
  const adminExposed = (caddy.admin_port_listeners ?? 0) > 0;
  return {
    id: "live-caddy",
    state: adminExposed ? "fail" : "ok",
    check: "Caddy ingress",
    subject: adminExposed
      ? "admin API listener detected on :2019"
      : "confined · admin API disabled",
    owner: "rustiron",
    seen: "live",
    reason: adminExposed
      ? "Caddy must expose its admin API only on /run/rustiron-caddy/admin.sock, never TCP :2019."
      : "Confined rustiron-caddy runs without an admin API listener.",
    action: adminExposed
      ? "Confirm `admin unix//run/rustiron-caddy/admin.sock` in /etc/rustiron-caddy/current/Caddyfile and reload rustiron-caddy.service."
      : "No action required.",
    runbook: "Full-stack & Caddy guide",
    guideSlug: "fullstack-caddy",
  };
}

function machineFindings(machine: Machine): DiagnosisFinding[] {
  const out: DiagnosisFinding[] = [selinuxFinding(machine.selinux)];
  if (machine.clock) out.push(clockFinding(machine.clock));
  const ssh = sshFinding(machine.ssh, machine.services);
  if (ssh) out.push(ssh);
  const fw = firewallFinding(machine.firewall, machine.services);
  if (fw) out.push(fw);
  if (machine.database) out.push(databaseFinding(machine.database));
  const pg = postgresqlFinding(machine.postgresql);
  if (pg) out.push(pg);
  const caddy = caddyFinding(machine.caddy);
  if (caddy) out.push(caddy);
  const disk = storageFinding(machine.disk);
  if (disk) out.push(disk);
  return out;
}

function observationFindings(observation: Observation): DiagnosisFinding[] {
  const out: DiagnosisFinding[] = [];
  for (const site of observation.sites) {
    if (site.state !== "quarantined") continue;
    out.push({
      id: `live-site-${site.site_id}`,
      state: "fail",
      check: "Site provision",
      subject: `${site.hostname} · quarantined`,
      owner: "rustiron",
      seen: "live",
      reason: site.failed_step
        ? `Provision stopped at step ${site.failed_step}.`
        : "Site is quarantined in the journal.",
      action: "Inspect the provision operation and retire or recover it explicitly.",
    });
  }
  const unclaimed = observation.captures.filter((c) => c.unclaimed_snapshot_id).length;
  if (unclaimed > 0) {
    out.push({
      id: "live-unclaimed",
      state: "warn",
      check: "Unclaimed snapshots",
      subject: `${unclaimed} capture(s) with unclaimed snapshot`,
      owner: "rustiron",
      seen: "live",
      reason: "A failed capture left an unclaimed snapshot in the backup store.",
      action: "Reconcile with the retention authority.",
      runbook: "Backups & recovery guide",
      guideSlug: "backups-and-recovery",
    });
  }
  return out;
}

/** Derives honest diagnoses from a live host observation without guessing unreadable checks. */
export function liveFindings(
  observation: Observation,
  machine: Machine | null,
): DiagnosisFinding[] {
  const out = [...(machine ? machineFindings(machine) : []), ...observationFindings(observation)];
  if (out.length > 0) return out;
  return [
    {
      id: "live-none",
      state: "unknown",
      check: "Host diagnoses",
      subject: "No detailed machine status in this observation",
      owner: "host",
      seen: "live",
      reason: "Run rustiron-control --diagnose on the host for complete findings.",
      action: "Include --host-status in the observation capture.",
    },
  ];
}
