//! Render the standalone OLS parent from verified site and listener facts.

use std::{fmt::Write, io};

use super::{
    files::VHOSTS,
    include::{Listener, Site},
};

const STANDALONE_HEADER: &str = concat!(
    "# Standalone OpenLiteSpeed server configuration for ejected sites (D-037).\n",
    "# The product uninstaller wrote this file. The operator owns it now.\n",
    "# It keeps the reviewed server settings, with WebAdmin disabled, and serves\n",
    "# each ejected site from conf/vhosts/<account>/vhconf.conf. Static sites\n",
    "# keep scripts disabled. The package parent is in the archive.\n\n",
);

pub(super) fn parent(
    shipped: &[u8],
    mut sites: Vec<&Site>,
    http: &Listener,
    https: Option<&Listener>,
) -> io::Result<String> {
    let mut body = String::new();
    let mut blank = true;
    for line in std::str::from_utf8(shipped)
        .map_err(io::Error::other)?
        .lines()
    {
        if line.trim_start().starts_with('#') || line.starts_with("include ") {
            continue;
        }
        if line.trim().is_empty() {
            if !blank {
                body.push('\n');
            }
            blank = true;
        } else {
            writeln!(body, "{line}").map_err(io::Error::other)?;
            blank = false;
        }
    }
    let mut text = format!("{STANDALONE_HEADER}{}\n\n", body.trim_end_matches('\n'));
    sites.sort_unstable_by_key(|site| &site.account);
    for site in &sites {
        let account = &site.account;
        let scripts = u8::from(site.static_names.is_none());
        writeln!(text, "virtualHost {account} {{\n vhRoot /srv/sites/{account}/\n configFile $SERVER_ROOT/conf/vhosts/{account}/vhconf.conf\n allowSymbolLink 0\n enableScript {scripts}\n restrained 1\n setUIDMode 0\n}}")
            .map_err(io::Error::other)?;
    }
    let Listener { name, address } = http;
    writeln!(text, "listener {name} {{\n address {address}\n secure 0")
        .map_err(io::Error::other)?;
    for site in &sites {
        let hostname = site
            .hostname
            .as_deref()
            .ok_or_else(|| io::Error::other("missing HTTP map"))?;
        writeln!(text, " map {} {hostname}", site.account).map_err(io::Error::other)?;
    }
    text.push_str("}\n");

    let secure: Vec<_> = sites.into_iter().filter(|site| site.tls).collect();
    if let Some(first) = secure.first() {
        let Listener { name, address } =
            https.ok_or_else(|| io::Error::other("missing TLS listener"))?;
        let folder = format!("/{VHOSTS}/{}", first.account);
        writeln!(text, "listener {name} {{\n address {address}\n secure 1\n keyFile {folder}/key.pem\n certFile {folder}/fullchain.pem\n certChain 1")
            .map_err(io::Error::other)?;
        for site in secure {
            let hostname = site
                .tls_hostname
                .as_deref()
                .ok_or_else(|| io::Error::other("missing TLS map"))?;
            writeln!(text, " map {} {hostname}", site.account).map_err(io::Error::other)?;
        }
        text.push_str("}\n");
    }
    Ok(text)
}
