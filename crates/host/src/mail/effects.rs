//! Ordered host and site relay operations.

use std::{collections::BTreeMap, io, os::fd::OwnedFd, path::Path, time::Duration};

use rustix::{
    fs::{self, AtFlags, FileType, FlockOperation},
    process::{Gid, Uid},
};

use crate::{
    command::{fixed_command, query_piped, wait},
    target::Target,
};

use super::{
    files::{self, Config, PluginSite},
    plan::{self, Account, DISCARD, DROPIN, POSTFIX_STATE},
};

const POSTFIX: &str = "/usr/sbin/postfix";
const POSTCONF: &str = "/usr/sbin/postconf";
const SYSTEMCTL: &str = "/usr/bin/systemctl";
const TMPFILES: &str = "/usr/bin/systemd-tmpfiles";
const SEMANAGE: &str = "/usr/sbin/semanage";
const RESTORECON: &str = "/usr/sbin/restorecon";
const GETENT: &str = "/usr/bin/getent";
const SS: &str = "/usr/sbin/ss";
const TIMEOUT: Duration = Duration::from_secs(60);
const MANAGED_POSTFIX: &str = "postfix.service";
const SYSTEMD_DIR: &str = "etc/systemd/system";

pub(super) struct Host {
    target: Target,
    _lock: OwnedFd,
}

impl Host {
    pub(super) fn open(root: bool, changing: bool) -> io::Result<Self> {
        if !root {
            return Err(io::Error::other(
                "root:root is required to apply or check relay state",
            ));
        }
        let target = Target::open()?;
        let directory = target.folder(Path::new("etc/postfix"))?;
        let lock = if changing {
            FlockOperation::NonBlockingLockExclusive
        } else {
            FlockOperation::NonBlockingLockShared
        };
        fs::flock(&directory, lock)?;
        Ok(Self {
            target,
            _lock: directory,
        })
    }

    pub(super) fn configure(&self, settings: &BTreeMap<&str, String>) -> io::Result<()> {
        files::check_sasl(&self.target, !settings["relayhost"].is_empty())?;
        files::ensure_directory(&self.target, "etc/postfix/rustiron")?;
        let args: Vec<_> = settings
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect();
        let mut command = vec!["-e"];
        command.extend(args.iter().map(String::as_str));
        // Postfix must never start with the stock listener before its loopback policy is written.
        run(POSTCONF, &command)?;
        run(RESTORECON, &["-R", POSTFIX_STATE])?;
        run(SYSTEMCTL, &["enable", MANAGED_POSTFIX])?;
        run(SYSTEMCTL, &["restart", MANAGED_POSTFIX])?;
        run(RESTORECON, &["-R", "/var/lib/postfix"])?;
        run(POSTFIX, &["check"])?;
        self.check_host()?;
        println!("Configured the host Postfix relay.");
        Ok(())
    }

    pub(super) fn enable(
        &self,
        account: &Account,
        domain: &str,
        required_level: Option<&str>,
        rate: u16,
        install_plugin: bool,
    ) -> io::Result<()> {
        self.check_host()?;
        let identity = self.site(account)?;
        if required_level.is_some_and(|required| required != identity.level) {
            return Err(io::Error::other(
                "requested MCS level differs from the site PHP unit",
            ));
        }
        let plugin = if install_plugin {
            Some((
                PluginSite::open(&self.target, account)?,
                files::read_plugin(&self.target)?,
            ))
        } else {
            None
        };
        let socket = account.unit("socket");
        let service = account.unit("service");
        let map = account.sender_map();
        let tmpfiles = account.tmpfiles();
        let sender = plan::sender_map_text(domain);
        let mapping = fcontext(account)?;
        let master = master_entry(account)?;

        // Confirm that existing dedicated files belong to this relay before changing its units.
        self.ensure_managed(account, master.as_deref())?;
        if let Some((site, bytes)) = plugin {
            site.install(&bytes, identity.uid, identity.gid, &identity.level)?;
        }
        stop_units(&socket, &service)?;
        run(SYSTEMCTL, &["disable", &socket])?;

        files::ensure_directory(&self.target, "etc/postfix/rustiron")?;
        Config::open(&self.target, map)?.replace(&sender)?;
        let entry = format!(
            "{}={}",
            account.postfix_service(),
            plan::master_service(account, rate)
        );
        run(POSTCONF, &["-M", &entry])?;
        run(RESTORECON, &["-R", POSTFIX_STATE])?;
        run(POSTFIX, &["check"])?;
        run(SYSTEMCTL, &["reload", MANAGED_POSTFIX])?;

        for (unit, section) in [(&socket, "Socket"), (&service, "Service")] {
            let directory = format!("{SYSTEMD_DIR}/{unit}.d");
            files::ensure_directory(&self.target, &directory)?;
            Config::open(&self.target, format!("/{directory}/{DROPIN}"))?
                .replace(&plan::dropin(section, &identity.level))?;
        }
        Config::open(&self.target, tmpfiles.clone())?.replace(&account.tmpfiles_text())?;
        let pattern = account.runtime_pattern();
        if mapping.as_deref() != Some(identity.level.as_str()) {
            let action = if mapping.is_some() { "-m" } else { "-a" };
            run(
                SEMANAGE,
                &[
                    "fcontext",
                    action,
                    "-t",
                    "rustiron_mail_run_t",
                    "-r",
                    &identity.level,
                    &pattern,
                ],
            )?;
        }
        run(TMPFILES, &["--create", &tmpfiles])?;
        run(RESTORECON, &["-R", &account.runtime()])?;
        run(SYSTEMCTL, &["daemon-reload"])?;
        check_units(account, &identity.level)?;
        if let Err(error) = run(SYSTEMCTL, &["start", &socket])
            .and_then(|()| run(RESTORECON, &["-R", &account.runtime()]))
            .and_then(|()| self.check_site(account))
            .and_then(|()| run(SYSTEMCTL, &["enable", &socket]))
        {
            stop_units(&socket, &service)?;
            return Err(error);
        }
        println!(
            "Enabled relay for {} with sender domain {domain}.",
            account.name()
        );
        Ok(())
    }

    pub(super) fn disable(&self, account: &Account, remove_plugin: bool) -> io::Result<()> {
        let socket = account.unit("socket");
        let service = account.unit("service");
        let master = master_entry(account)?;
        let mapping = fcontext(account)?;
        self.ensure_managed(account, master.as_deref())?;
        stop_units(&socket, &service)?;
        if loaded(&socket)? {
            run(SYSTEMCTL, &["disable", &socket])?;
        }
        if master.is_some() {
            run(POSTCONF, &["-MX", &account.postfix_service()])?;
        }
        for path in site_configuration(account) {
            Config::open(&self.target, path)?.remove()?;
        }
        if mapping.is_some() {
            run(SEMANAGE, &["fcontext", "-d", &account.runtime_pattern()])?;
        }
        run(SYSTEMCTL, &["daemon-reload"])?;
        if master.is_some() && property(MANAGED_POSTFIX, "ActiveState")? == "active" {
            run(SYSTEMCTL, &["reload", MANAGED_POSTFIX])?;
        }
        if remove_plugin {
            match PluginSite::open(&self.target, account) {
                Ok(site) => site.remove()?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                Err(error) => return Err(error),
            }
        }
        if master_entry(account)?.is_some() || property(&socket, "ActiveState")? == "active" {
            return Err(io::Error::other(
                "the site relay is still configured or active",
            ));
        }
        println!("Disabled relay for {}.", account.name());
        Ok(())
    }

    pub(super) fn check(&self, accounts: &[Account]) -> io::Result<()> {
        self.check_host()?;
        for account in accounts {
            self.check_site(account)?;
        }
        println!("Verified the requested host and site relay configuration.");
        Ok(())
    }

    fn check_host(&self) -> io::Result<()> {
        if property(MANAGED_POSTFIX, "ActiveState")? != "active" {
            return Err(io::Error::other("Postfix is not active"));
        }
        let listeners = query(SS, &["-H", "-ltn", "sport", "=", ":25"])?;
        if !listeners
            .lines()
            .map(|line| line.split_ascii_whitespace().nth(3))
            .eq([Some("127.0.0.1:25")])
        {
            return Err(io::Error::other("SMTP must listen on 127.0.0.1:25 only"));
        }
        let relay = value("relayhost")?;
        let rate: u16 = value("smtpd_client_message_rate_limit")?
            .parse()
            .ok()
            .filter(|rate| (1..=600).contains(rate))
            .ok_or_else(|| io::Error::other("invalid Postfix message rate limit"))?;
        let settings = if relay.is_empty() {
            plan::host_settings(None, 587, rate)
        } else {
            let (host, port) = relay
                .strip_prefix('[')
                .and_then(|relay| relay.split_once("]:"))
                .ok_or_else(|| io::Error::other("invalid configured Postfix smarthost"))?;
            let host = plan::dns_name(host).map_err(io::Error::other)?;
            let port = port
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(|| io::Error::other("invalid configured Postfix smarthost port"))?;
            plan::host_settings(Some(&host), port, rate)
        };
        for (parameter, expected) in settings {
            let configured = value(parameter)?;
            if parameter == "relay_transport"
                && expected == DISCARD
                && configured == "relay"
                && query(POSTCONF, &["-xh", "relay_domains"])?
                    .trim()
                    .is_empty()
            {
                // Existing lab configuration discarded the default route with no relay domains.
                continue;
            }
            if configured != expected {
                return Err(io::Error::other(format!(
                    "Postfix setting {parameter} differs from the relay policy"
                )));
            }
        }
        files::check_sasl(&self.target, !relay.is_empty())?;
        Ok(())
    }

    fn check_site(&self, account: &Account) -> io::Result<()> {
        let identity = self.site(account)?;
        let socket = account.unit("socket");
        check_units(account, &identity.level)?;
        if property(&socket, "ActiveState")? != "active"
            || fcontext(account)?.as_deref() != Some(&identity.level)
        {
            return Err(io::Error::other(format!(
                "relay socket or MCS scope differs for {}",
                account.name()
            )));
        }
        let runtime = account.runtime();
        let runtime_path = runtime.trim_start_matches('/');
        let directory = self.target.folder(Path::new(runtime_path))?;
        let folder_stat = fs::fstat(&directory)?;
        let socket_stat = fs::statat(&directory, "smtp", AtFlags::SYMLINK_NOFOLLOW)?;
        for (stat, kind, permissions) in [
            (folder_stat, FileType::Directory, 0o750),
            (socket_stat, FileType::Socket, 0o660),
        ] {
            if FileType::from_raw_mode(stat.st_mode) != kind
                || stat.st_mode & 0o7777 != permissions
                || stat.st_uid != 0
                || stat.st_gid != identity.gid.as_raw()
            {
                return Err(io::Error::other(format!(
                    "wrong relay socket ownership or mode at {runtime}"
                )));
            }
        }
        files::check_runtime_label(&directory, &identity.level)?;
        let master = master_entry(account)?
            .ok_or_else(|| io::Error::other("the site's Postfix service is missing"))?;
        self.ensure_managed(account, Some(&master))?;
        let paths = site_configuration(account);
        if Config::open(&self.target, paths[0].clone())?
            .read()?
            .is_none()
        {
            return Err(io::Error::other("the site's Postfix sender map is missing"));
        }
        for (path, expected) in paths[1..].iter().zip([
            plan::dropin("Socket", &identity.level),
            plan::dropin("Service", &identity.level),
            account.tmpfiles_text(),
        ]) {
            if Config::open(&self.target, path.clone())?.read()?.as_deref() != Some(&expected) {
                return Err(io::Error::other(format!("managed file {path} differs")));
            }
        }
        Ok(())
    }

    fn ensure_managed(&self, account: &Account, master: Option<&str>) -> io::Result<()> {
        let paths = site_configuration(account);
        let sender = Config::open(&self.target, paths[0].clone())?.read()?;
        if let Some(text) = &sender {
            let domain = plan::managed_sender_map_domain(text)
                .ok_or_else(|| io::Error::other(format!("unrecognized sender map {}", paths[0])))?;
            plan::sender_domain(domain).map_err(io::Error::other)?;
        }
        if let Some(master) = master {
            let rate = master
                .split_ascii_whitespace()
                .last()
                .and_then(|field| field.strip_prefix("smtpd_client_message_rate_limit="))
                .and_then(|rate| rate.parse::<u16>().ok())
                .filter(|rate| (1..=600).contains(rate))
                .ok_or_else(|| io::Error::other("unrecognized site Postfix service"))?;
            if !master
                .split_ascii_whitespace()
                .eq(plan::master_service(account, rate).split_ascii_whitespace())
            {
                return Err(io::Error::other("unrecognized site Postfix service"));
            }
        }
        for path in &paths[1..] {
            if Config::open(&self.target, path.clone())?
                .read()?
                .is_some_and(|text| !plan::is_managed(&text))
            {
                return Err(io::Error::other(format!(
                    "unrecognized relay configuration at {path}"
                )));
            }
        }
        Ok(())
    }

    fn site(&self, account: &Account) -> io::Result<Site> {
        let name = account.name();
        let passwd = query(GETENT, &["passwd", name])?;
        let fields: Vec<_> = passwd.trim_end().split(':').collect();
        let [user, _, uid, gid, _, _, _] = fields.as_slice() else {
            return Err(io::Error::other("invalid site account record"));
        };
        let uid: u32 = uid.parse().map_err(io::Error::other)?;
        let gid: u32 = gid.parse().map_err(io::Error::other)?;
        let group = query(GETENT, &["group", name])?;
        let fields: Vec<_> = group.trim_end().split(':').collect();
        let [group, _, group_id, ..] = fields.as_slice() else {
            return Err(io::Error::other("invalid site group record"));
        };
        if *user != name
            || *group != name
            || uid == 0
            || gid == 0
            || group_id.parse::<u32>().ok() != Some(gid)
        {
            return Err(io::Error::other(
                "site account and dedicated primary group are required",
            ));
        }
        let unit = format!("rustiron-site-php@{name}.service");
        if property(&unit, "User")? != name || property(&unit, "NeedDaemonReload")? == "yes" {
            return Err(io::Error::other(
                "site PHP unit or effective service account cannot be verified",
            ));
        }
        let level =
            plan::site_level(&property(&unit, "SELinuxContext")?).map_err(io::Error::other)?;
        Ok(Site {
            uid: Uid::from_raw(uid),
            gid: Gid::from_raw(gid),
            level,
        })
    }
}

struct Site {
    uid: Uid,
    gid: Gid,
    level: String,
}

fn site_configuration(account: &Account) -> [String; 4] {
    [
        account.sender_map(),
        format!("/{SYSTEMD_DIR}/{}.d/{DROPIN}", account.unit("socket")),
        format!("/{SYSTEMD_DIR}/{}.d/{DROPIN}", account.unit("service")),
        account.tmpfiles(),
    ]
}

fn run(executable: &str, args: &[&str]) -> io::Result<()> {
    let mut child = fixed_command(executable)
        .args(args)
        .spawn()
        .map_err(|error| io::Error::other(format!("{executable}: {error}")))?;
    let status = wait(&mut child, TIMEOUT)?;
    if status.success() {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "{executable} {} returned {status}",
        args.first().unwrap_or(&"")
    )))
}

fn query(executable: &str, args: &[&str]) -> io::Result<String> {
    let bytes = query_piped(executable, args, TIMEOUT, 1024 * 1024)
        .map_err(|error| io::Error::other(format!("{executable}: {error}")))?;
    String::from_utf8(bytes).map_err(io::Error::other)
}

fn value(parameter: &str) -> io::Result<String> {
    Ok(query(POSTCONF, &["-h", parameter])?.trim_end().to_owned())
}

fn property(unit: &str, name: &str) -> io::Result<String> {
    Ok(
        query(SYSTEMCTL, &["show", "--property", name, "--value", unit])?
            .trim_end()
            .to_owned(),
    )
}

fn check_units(account: &Account, level: &str) -> io::Result<()> {
    let context = format!("system_u:system_r:rustiron_mail_relay_t:{level}");
    let listen = format!("{}/smtp (Stream)", account.runtime());
    check_properties(
        &account.unit("socket"),
        &[
            ("Listen", &listen),
            ("SocketMode", "0660"),
            ("SocketUser", "root"),
            ("SocketGroup", account.name()),
            ("SELinuxContext", &context),
        ],
    )?;
    let unit = account.unit("service");
    check_properties(
        &unit,
        &[
            ("RestrictAddressFamilies", "AF_UNIX"),
            ("NoNewPrivileges", "yes"),
            ("DynamicUser", "yes"),
            ("SupplementaryGroups", "postdrop"),
            ("SELinuxContext", &context),
        ],
    )?;
    let proxy = "/usr/lib/systemd/systemd-socket-proxyd";
    let expected = format!(
        "{{ path={proxy} ; argv[]={proxy} --connections-max=8 /var/spool/postfix/public/rustiron-{} ; ignore_errors=no ;",
        account.name()
    );
    let command = property(&unit, "ExecStart")?;
    if !command.starts_with(&expected) || command.matches("argv[]=").count() != 1 {
        return Err(io::Error::other(
            "relay proxy does not target the fixed site Postfix socket",
        ));
    }
    Ok(())
}

fn check_properties(unit: &str, expected: &[(&str, &str)]) -> io::Result<()> {
    let mut args = vec!["show", "--all"];
    for (name, _) in expected {
        args.extend(["--property", name]);
    }
    args.push(unit);
    let text = query(SYSTEMCTL, &args)?;
    for (name, expected_value) in expected {
        let values = text.lines().filter_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key == *name).then_some(value)
        });
        if !values.eq([*expected_value]) {
            return Err(io::Error::other(format!(
                "{unit} effective {name} differs from relay policy"
            )));
        }
    }
    Ok(())
}

fn loaded(unit: &str) -> io::Result<bool> {
    match property(unit, "LoadState")?.as_str() {
        "loaded" => Ok(true),
        "not-found" => Ok(false),
        _ => Err(io::Error::other(format!(
            "unrecognized systemd load state for {unit}"
        ))),
    }
}

fn stop_units(socket: &str, service: &str) -> io::Result<()> {
    let mut args = vec!["stop"];
    for unit in [socket, service] {
        if loaded(unit)? {
            args.push(unit);
        }
    }
    if args.len() > 1 {
        run(SYSTEMCTL, &args)?;
    }
    Ok(())
}

fn master_entry(account: &Account) -> io::Result<Option<String>> {
    let name = format!("rustiron-{}", account.name());
    let services = query(POSTCONF, &["-M"])?;
    let mut matches = services.lines().filter(|entry| {
        let mut fields = entry.split_ascii_whitespace();
        fields.next() == Some(&name) && fields.next() == Some("unix")
    });
    let found = matches.next();
    if matches.next().is_some() {
        return Err(io::Error::other("duplicate site Postfix master entries"));
    }
    Ok(found.map(str::to_owned))
}

fn fcontext(account: &Account) -> io::Result<Option<String>> {
    let pattern = account.runtime_pattern();
    let labels = query(SEMANAGE, &["fcontext", "-l", "-C"])?;
    let mut matches = labels.lines().filter_map(|line| {
        let mut fields = line.split_ascii_whitespace();
        (fields.next() == Some(&pattern)).then(|| fields.last().unwrap_or_default())
    });
    let Some(label) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_some() {
        return Err(io::Error::other(
            "multiple SELinux path rules target the site relay",
        ));
    }
    let level = label
        .split_once(":object_r:rustiron_mail_run_t:")
        .ok_or_else(|| io::Error::other("existing SELinux relay path rule has an unexpected type"))?
        .1;
    plan::mcs_level(level).map(Some).map_err(io::Error::other)
}
