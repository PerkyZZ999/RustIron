//! Render the fixed D-071 Postfix and systemd configuration.

use std::collections::BTreeMap;

use crate::inventory::valid_site_account;

pub(super) const POSTFIX_STATE: &str = "/etc/postfix/rustiron";
pub(super) const SASL_PATH: &str = "/etc/postfix/rustiron/sasl_passwd";
pub(super) const RUN_ROOT: &str = "/run/rustiron-mail";
pub(super) const DROPIN: &str = "10-rustiron-site.conf";
pub(super) const DISCARD: &str = "discard:rustiron-lab-discard";
const MANAGED: &str = "# Managed by Rustiron D-071 mail-relay.py";

#[derive(Clone)]
pub(super) struct Account(String);

impl Account {
    pub(super) fn parse(value: &str) -> Result<Self, String> {
        if valid_site_account(value) {
            Ok(Self(value.to_owned()))
        } else {
            Err("expected a Rustiron site account (rs_<site>)".into())
        }
    }

    pub(super) fn name(&self) -> &str {
        &self.0
    }

    pub(super) fn postfix_service(&self) -> String {
        format!("rustiron-{}/unix", self.0)
    }

    pub(super) fn sender_map(&self) -> String {
        format!("{POSTFIX_STATE}/sender-{}.pcre", self.0)
    }

    pub(super) fn unit(&self, suffix: &str) -> String {
        format!("rustiron-mail-relay@{}.{suffix}", self.0)
    }

    pub(super) fn runtime(&self) -> String {
        format!("{RUN_ROOT}/{}", self.0)
    }

    pub(super) fn runtime_pattern(&self) -> String {
        format!("{}(/.*)?", self.runtime())
    }

    pub(super) fn tmpfiles(&self) -> String {
        format!("/etc/tmpfiles.d/rustiron-mail-{}.conf", self.0)
    }

    pub(super) fn tmpfiles_text(&self) -> String {
        format!(
            "{MANAGED}\nd {RUN_ROOT} 0755 root root -\nd {} 0750 root {} -\n",
            self.runtime(),
            self.0
        )
    }
}

pub(super) fn sender_domain(input: &str) -> Result<String, String> {
    let host = dns_name(input)?;
    let valid = host.rsplit_once('.').is_some_and(|(_, tld)| {
        tld.len() >= 2 && tld.bytes().all(|byte| byte.is_ascii_lowercase())
    });
    if !valid {
        return Err("sender domain requires a DNS suffix".into());
    }
    Ok(host)
}

pub(super) fn dns_name(input: &str) -> Result<String, String> {
    let input = input.trim().to_ascii_lowercase();
    let valid = input.len() <= 253
        && input.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        });
    if !valid {
        return Err("expected a DNS name with no empty or invalid labels".into());
    }
    Ok(input)
}

pub(super) fn mcs_level(input: &str) -> Result<String, String> {
    fn category(input: &str) -> Option<u16> {
        let number = input.strip_prefix('c')?;
        if number.is_empty()
            || !number.bytes().all(|byte| byte.is_ascii_digit())
            || (number != "0" && number.starts_with('0'))
        {
            return None;
        }
        number.parse::<u16>().ok().filter(|value| *value < 1024)
    }

    let valid =
        input
            .strip_prefix("s0:")
            .is_some_and(|categories| match categories.split_once(',') {
                Some((first, second)) => category(first)
                    .zip(category(second))
                    .is_some_and(|(first, second)| first < second),
                None => category(categories).is_some(),
            });
    if !valid {
        return Err("expected an ordered SELinux site level such as s0:c219".into());
    }
    Ok(input.to_owned())
}

pub(super) fn site_level(context: &str) -> Result<String, String> {
    mcs_level(
        context
            .strip_prefix("system_u:system_r:rustiron_php_t:")
            .ok_or("site PHP unit has no Rustiron SELinux context")?,
    )
}

pub(super) fn sender_map_text(domain: &str) -> String {
    let escaped = domain.replace('.', r"\.");
    format!(
        "{MANAGED} for domain {domain}\n/^[^@\\s]+@{escaped}$/i OK\n/./ REJECT 554 5.7.1 Sender domain not permitted for this site\n"
    )
}

pub(super) fn managed_sender_map_domain(text: &str) -> Option<&str> {
    let domain = text
        .lines()
        .next()?
        .strip_prefix(MANAGED)?
        .strip_prefix(" for domain ")?;
    let canonical = sender_domain(domain).ok()?;
    let expected = sender_map_text(&canonical);
    // The Python generator also escaped literal hyphens.
    let legacy = expected.lines().nth(1)?.replace('-', r"\-");
    (text == expected || text == expected.replace(expected.lines().nth(1)?, &legacy))
        .then_some(domain)
}

pub(super) fn is_managed(text: &str) -> bool {
    text.lines().next() == Some(MANAGED)
}

pub(super) fn master_service(account: &Account, rate: u16) -> String {
    let name = account.name();
    let map = account.sender_map();
    format!(
        "rustiron-{name} unix n - n - 2 smtpd \
         -o syslog_name=postfix/rustiron-{name} \
         -o smtpd_sender_restrictions=check_sender_access,pcre:{map},reject \
         -o smtpd_relay_restrictions=check_sender_access,pcre:{map},reject \
         -o smtpd_recipient_restrictions=permit \
         -o smtpd_client_message_rate_limit={rate}"
    )
}

pub(super) fn dropin(section: &str, level: &str) -> String {
    format!(
        "{MANAGED}\n[{section}]\nSELinuxContext=system_u:system_r:rustiron_mail_relay_t:{level}\n"
    )
}

pub(super) fn host_settings(
    relay_host: Option<&str>,
    port: u16,
    rate: u16,
) -> BTreeMap<&'static str, String> {
    let mut settings = [
        ("inet_interfaces", "loopback-only"),
        ("inet_protocols", "ipv4"),
        ("mydestination", ""),
        (
            "local_transport",
            "error:local delivery disabled by Rustiron D-071",
        ),
        ("mynetworks", "127.0.0.0/8"),
        ("smtpd_banner", "$myhostname ESMTP"),
        ("anvil_rate_time_unit", "60s"),
        ("message_size_limit", "10485760"),
        ("transport_maps", ""),
        ("sender_dependent_default_transport_maps", ""),
        ("sender_dependent_relayhost_maps", ""),
    ]
    .into_iter()
    .map(|(name, value)| (name, value.to_owned()))
    .collect::<BTreeMap<_, _>>();
    settings.insert("smtpd_client_message_rate_limit", rate.to_string());
    if let Some(host) = relay_host {
        settings.insert("relayhost", format!("[{host}]:{port}"));
        settings.extend([
            ("default_transport", "smtp".into()),
            ("relay_transport", "relay".into()),
            ("smtp_sasl_auth_enable", "yes".into()),
            ("smtp_sasl_password_maps", format!("texthash:{SASL_PATH}")),
            ("smtp_sasl_security_options", "noanonymous".into()),
            ("smtp_tls_security_level", "encrypt".into()),
            ("smtp_tls_CAfile", "/etc/pki/tls/certs/ca-bundle.crt".into()),
        ]);
    } else {
        settings.extend([
            ("relayhost", String::new()),
            ("default_transport", DISCARD.into()),
            ("relay_transport", DISCARD.into()),
            ("smtp_sasl_auth_enable", "no".into()),
            ("smtp_sasl_password_maps", String::new()),
            ("smtp_tls_security_level", "may".into()),
        ]);
    }
    settings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_values_that_could_escape_the_fixed_configuration() {
        for account in ["rs_", "rs_a/../rs_b", "rs_a\n", "-rs_a"] {
            assert!(Account::parse(account).is_err(), "{account:?}");
        }
        for host in [
            "x..test",
            "x.test:587",
            "x.test\nsmtp_tls_security_level=none",
            "-x.test",
        ] {
            assert!(dns_name(host).is_err(), "{host:?}");
        }
        assert!(sender_domain("192.0.2.1").is_err());
        assert_eq!(
            sender_domain(" Site.Example.Test ").unwrap(),
            "site.example.test"
        );
        for level in [
            "s0",
            "s0:c1024",
            "s0:c01",
            "s0:c4,c4",
            "s0:c7,c4",
            "s0:c1,c2,c3",
        ] {
            assert!(mcs_level(level).is_err(), "{level}");
        }
        assert_eq!(
            site_level("system_u:system_r:rustiron_php_t:s0:c91,c101").unwrap(),
            "s0:c91,c101"
        );
    }

    #[test]
    fn renders_each_transport_and_per_site_boundary() {
        let lab = host_settings(None, 587, 30);
        assert_eq!(lab["inet_interfaces"], "loopback-only");
        assert_eq!(lab["default_transport"], DISCARD);
        assert_eq!(lab["relay_transport"], DISCARD);
        assert!(lab["transport_maps"].is_empty());
        let relay = host_settings(Some("relay.example.test"), 587, 40);
        assert_eq!(relay["relayhost"], "[relay.example.test]:587");
        assert_eq!(relay["smtp_tls_security_level"], "encrypt");
        assert_eq!(
            relay["smtp_sasl_password_maps"],
            format!("texthash:{SASL_PATH}")
        );
        let account = Account::parse("rs_cp02").unwrap();
        assert!(
            sender_map_text("cp02.example.test").contains(r"/^[^@\s]+@cp02\.example\.test$/i OK")
        );
        assert!(master_service(&account, 25).contains("rustiron-rs_cp02 unix n - n - 2 smtpd"));
        assert!(master_service(&account, 25).ends_with("smtpd_client_message_rate_limit=25"));
        assert!(dropin("Socket", "s0:c219").contains("rustiron_mail_relay_t:s0:c219"));
    }

    #[test]
    fn recognizes_legacy_sender_map_without_accepting_permissive_drift() {
        let expected = sender_map_text("my-site.example.test");
        assert_eq!(
            managed_sender_map_domain(&expected.replace("@my-site", "@my\\-site")),
            Some("my-site.example.test")
        );
        assert!(managed_sender_map_domain(&expected.replace("REJECT", "OK")).is_none());
    }
}
