//! Check the handed-over OpenLiteSpeed vhosts through their real listeners.

use std::{
    io, thread,
    time::{Duration, Instant},
};

use super::{Report, include::Site, tls::leaf_fingerprint};
use crate::command::{HOST_TIMEOUT, query_piped};

const MARKER: &str = "/rustiron-site.txt";
const CERTIFICATES: &str = "\n--- curl peer certificates ---\n";
const PROBE_LIMIT: usize = 1024 * 1024;

pub(super) fn standalone(report: &Report) -> io::Result<()> {
    let (_, http) = report
        .http_listener()
        .ok_or_else(|| io::Error::other("missing OLS HTTP listener"))?;
    for copy in &report.standalone {
        let site = report
            .sites
            .iter()
            .find(|site| site.account == copy.account)
            .ok_or_else(|| io::Error::other("missing checked standalone site"))?;
        for hostname in checked_names(site.hostname.as_deref())? {
            wait_for_site(http, hostname, site, None)?;
        }
        if let Some(leaf) = &copy.leaf_sha256 {
            let https = report
                .https
                .as_ref()
                .ok_or_else(|| io::Error::other("missing OLS HTTPS listener"))?;
            for hostname in checked_names(site.tls_hostname.as_deref())? {
                wait_for_site(&https.address, hostname, site, Some(leaf))?;
            }
        }
    }
    Ok(())
}

fn checked_names(names: Option<&str>) -> io::Result<impl Iterator<Item = &str>> {
    Ok(names
        .ok_or_else(|| io::Error::other("missing checked hostname"))?
        .split(','))
}

fn wait_for_site(address: &str, hostname: &str, site: &Site, leaf: Option<&str>) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match site_answers(address, hostname, site, leaf) {
            Ok(result) => {
                let scheme = if leaf.is_some() { "HTTPS" } else { "HTTP" };
                println!("PROBE {} {hostname}: {scheme} {result}", site.account);
                return Ok(());
            }
            Err(error) if Instant::now() >= deadline => {
                return Err(io::Error::other(format!(
                    "{} does not answer through {address}: {error}",
                    site.account
                )));
            }
            Err(_) => thread::sleep(Duration::from_secs(1)),
        }
    }
}

fn site_answers(
    address: &str,
    hostname: &str,
    site: &Site,
    leaf: Option<&str>,
) -> io::Result<String> {
    let response = request(address, hostname, MARKER, leaf)?;
    if leaf.is_none()
        && site.tls
        && matches!(response.status, 301 | 302 | 307 | 308)
        && response.location == format!("https://{hostname}{MARKER}")
    {
        return Ok(format!("marker {}", response.status));
    }
    if response.status != 200 || response.body.trim() != site.account {
        return Err(io::Error::other(format!(
            "unexpected marker response {}",
            response.status
        )));
    }
    if site.static_names.is_some() {
        return Ok("marker 200".into());
    }
    let login = request(address, hostname, "/wp-login.php", leaf)?;
    if login.body.contains("<?php")
        || !((login.status == 200 && login.body.contains("loginform"))
            || (login.status == 302 && login.redirect_by == "WordPress"))
    {
        return Err(io::Error::other(format!(
            "unexpected PHP login response {}",
            login.status
        )));
    }
    Ok(format!("marker 200, PHP login page {}", login.status))
}

struct Response<'a> {
    status: u16,
    redirect_by: &'a str,
    location: &'a str,
    body: &'a str,
}

struct OwnedResponse {
    status: u16,
    redirect_by: String,
    location: String,
    body: String,
}

fn request(
    address: &str,
    hostname: &str,
    path: &str,
    leaf: Option<&str>,
) -> io::Result<OwnedResponse> {
    let (host, port) = address
        .rsplit_once(':')
        .ok_or_else(|| io::Error::other("invalid OLS listener address"))?;
    let host = match host {
        "*" | "0.0.0.0" => "127.0.0.1",
        "[::]" => "[::1]",
        _ => host,
    };
    let endpoint = format!("{hostname}:{port}:{host}");
    let scheme = if leaf.is_some() { "https" } else { "http" };
    let url = format!("{scheme}://{hostname}:{port}{path}");
    let host_header = format!("Host: {hostname}");
    let certificates = format!("{CERTIFICATES}%{{certs}}");
    let mut args = vec![
        "--disable",
        "--noproxy",
        "*",
        "--silent",
        "--show-error",
        "--include",
        "--http1.1",
        "--max-time",
        "8",
        "--resolve",
        &endpoint,
        "--header",
        &host_header,
    ];
    if leaf.is_some() {
        args.extend(["--insecure", "--write-out", &certificates]);
    }
    args.extend(["--", &url]);
    let bytes = query_piped("/usr/bin/curl", &args, HOST_TIMEOUT, PROBE_LIMIT)?;
    let result = String::from_utf8_lossy(&bytes);
    let http = if let Some(expected) = leaf {
        let (http, certificates) = result
            .rsplit_once(CERTIFICATES)
            .ok_or_else(|| io::Error::other("missing peer certificate on HTTPS response"))?;
        let (_, pem) = certificates
            .split_once("-----BEGIN CERTIFICATE-----")
            .ok_or_else(|| io::Error::other("missing peer leaf on HTTPS response"))?;
        let (leaf, _) = pem
            .split_once("-----END CERTIFICATE-----")
            .ok_or_else(|| io::Error::other("incomplete peer leaf on HTTPS response"))?;
        let pem = format!("-----BEGIN CERTIFICATE-----{leaf}-----END CERTIFICATE-----\n");
        if leaf_fingerprint(pem.as_bytes())? != expected {
            return Err(io::Error::other(
                "TLS leaf differs from the handed-over certificate",
            ));
        }
        http
    } else {
        &result
    };
    let response = parse_response(http)?;
    Ok(OwnedResponse {
        status: response.status,
        redirect_by: response.redirect_by.to_owned(),
        location: response.location.to_owned(),
        body: response.body.to_owned(),
    })
}

fn parse_response(http: &str) -> io::Result<Response<'_>> {
    let (header, body) = http
        .split_once("\r\n\r\n")
        .ok_or_else(|| io::Error::other("missing HTTP headers"))?;
    let mut lines = header.lines();
    let status = lines
        .next()
        .and_then(|line| line.strip_prefix("HTTP/1."))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| io::Error::other("invalid HTTP status"))?;
    let mut response = Response {
        status,
        redirect_by: "",
        location: "",
        body,
    };
    for (name, value) in lines.filter_map(|line| line.split_once(':')) {
        if name.eq_ignore_ascii_case("location") {
            response.location = value.trim();
        } else if name.eq_ignore_ascii_case("x-redirect-by") {
            response.redirect_by = value.trim();
        }
    }
    Ok(response)
}
