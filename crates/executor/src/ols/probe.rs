//! W881 (item 120): HTTP and HTTPS probes of the served sites.

use super::*;

/// One HTTP/1.0 GET to the lab listener with a Host header; returns status
/// code and body. No redirects are followed and nothing else is sent.
pub fn get(address: &str, hostname: &str, path: &str) -> Result<(u16, String), ExecutorError> {
    get_response(address, hostname, path).map(|(status, _, body)| (status, body))
}

/// [`get`] that also returns the status line and headers (W368).
pub fn get_response(
    address: &str,
    hostname: &str,
    path: &str,
) -> Result<(u16, String, String), ExecutorError> {
    let addr: SocketAddr = address.parse().map_err(|_| ExecutorError::Unavailable)?;
    let mut stream =
        TcpStream::connect_timeout(&addr, PROBE_TIMEOUT).map_err(|_| ExecutorError::StepFailed)?;
    let deadline = std::time::Instant::now() + PROBE_TIMEOUT;
    stream
        .set_write_timeout(Some(PROBE_TIMEOUT))
        .map_err(|_| ExecutorError::StepFailed)?;
    let request = format!("GET {path} HTTP/1.0\r\nHost: {hostname}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|_| ExecutorError::StepFailed)?;
    const LIMIT: usize = 1 << 20;
    let mut response = Vec::new();
    let mut chunk = [0_u8; 4096];
    while response.len() < LIMIT {
        let left = deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(ExecutorError::StepFailed)?;
        stream
            .set_read_timeout(Some(left))
            .map_err(|_| ExecutorError::StepFailed)?;
        let want = (LIMIT - response.len()).min(chunk.len());
        match stream.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => response.extend_from_slice(&chunk[..n]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(ExecutorError::StepFailed),
        }
    }
    parse_response(&String::from_utf8_lossy(&response))
}

/// W511-F1 (P08): [`get_response`] through a TLS listener, by `openssl
/// s_client` with the hostname as SNI and `Host`. Nothing is verified: the
/// listener and the name select the site's own vhost, and only its answer
/// is read. For a site whose HTTP answer sends the client to HTTPS.
pub fn get_response_tls(
    tls_address: &str,
    hostname: &str,
    path: &str,
) -> Result<(u16, String, String), ExecutorError> {
    let _: SocketAddr = tls_address
        .parse()
        .map_err(|_| ExecutorError::Unavailable)?;
    let request = format!("GET {path} HTTP/1.0\r\nHost: {hostname}\r\nConnection: close\r\n\r\n");
    // `-ign_eof`: the end of the request on stdin does not close the
    // session; the server closes it after the HTTP/1.0 answer.
    let text = crate::provision::spawn(
        "/usr/bin/openssl",
        &[
            "s_client",
            "-connect",
            tls_address,
            "-servername",
            hostname,
            "-quiet",
            "-ign_eof",
        ],
        true,
        Some(request.as_bytes()),
    )
    .map_err(|_| ExecutorError::StepFailed)?;
    parse_response(&text)
}

/// The status code, headers, and body of one HTTP/1.x answer.
pub(super) fn parse_response(text: &str) -> Result<(u16, String, String), ExecutorError> {
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or(ExecutorError::StepFailed)?;
    let (headers, body) = text
        .split_once("\r\n\r\n")
        .map(|(headers, body)| (headers.to_owned(), body.to_owned()))
        .unwrap_or_default();
    Ok((status, headers, body))
}

/// Every site must answer with its own identity: adopted sites through
/// `g0-identity.php` (UID), provisioned sites through `rustiron-site.txt`
/// (account name, written during provisioning).
pub fn probe_all(
    address: &str,
    tls_address: Option<&str>,
    adopted: &[AdoptedSite],
    sites: &[ServedSite],
) -> Result<(), ExecutorError> {
    for site in adopted {
        let (status, body) = get(address, site.hostname.as_str(), "/g0-identity.php")?;
        let value: serde_json::Value =
            serde_json::from_str(body.trim()).map_err(|_| ExecutorError::StepFailed)?;
        if status != 200 || value["uid"] != site.uid {
            return Err(ExecutorError::StepFailed);
        }
    }
    for site in sites {
        for name in std::iter::once(&site.hostname).chain(site.alias_hostname.as_ref()) {
            probe_identity_or_https(address, tls_address, &site.account, name)?;
        }
    }
    Ok(())
}

/// The path of every provisioned site's identity marker.
pub(super) const MARKER_PATH: &str = "/rustiron-site.txt";

/// Whether an HTTP answer sends the client to the same marker over HTTPS
/// with the same name: a 301, 302, 307, or 308 whose `Location` is exactly
/// `https://<name>/rustiron-site.txt`.
pub(super) fn redirects_to_https(status: u16, headers: &str, name: &str) -> bool {
    let wanted = format!("https://{name}{MARKER_PATH}");
    matches!(status, 301 | 302 | 307 | 308)
        && headers.lines().any(|line| {
            line.split_once(':').is_some_and(|(key, value)| {
                key.trim().eq_ignore_ascii_case("location") && value.trim() == wanted
            })
        })
}

/// W511-F3 (P08): the site's identity through the HTTP listener, or, for a
/// site whose own rules send HTTP to HTTPS, through the TLS listener after
/// exactly that redirect. An ejected vhost has no Rustiron context for the
/// marker, so the site's `.htaccess` applies to it. The TLS listener maps
/// only certified names, and its answer must still be the site's marker.
pub(crate) fn probe_identity_or_https(
    address: &str,
    tls_address: Option<&str>,
    account: &str,
    name: &Hostname,
) -> Result<(), ExecutorError> {
    let (status, headers, body) = get_response(address, name.as_str(), MARKER_PATH)?;
    if status == 200 && body.trim() == account {
        return Ok(());
    }
    let tls = tls_address
        .filter(|_| redirects_to_https(status, &headers, name.as_str()))
        .ok_or(ExecutorError::StepFailed)?;
    let (status, _, body) = get_response_tls(tls, name.as_str(), MARKER_PATH)?;
    if status == 200 && body.trim() == account {
        Ok(())
    } else {
        Err(ExecutorError::StepFailed)
    }
}

pub(crate) fn probe_identity(
    address: &str,
    account: &str,
    name: &Hostname,
) -> Result<(), ExecutorError> {
    let (status, body) = get(address, name.as_str(), MARKER_PATH)?;
    if status != 200 || body.trim() != account {
        return Err(ExecutorError::StepFailed);
    }
    Ok(())
}

/// D-097: requires the site's identity marker over TLS directly (200 with
/// exact account text).
pub(crate) fn probe_identity_tls(
    tls_address: &str,
    account: &str,
    name: &Hostname,
) -> Result<(), ExecutorError> {
    let (status, _, body) = get_response_tls(tls_address, name.as_str(), MARKER_PATH)?;
    if status != 200 || body.trim() != account {
        return Err(ExecutorError::StepFailed);
    }
    Ok(())
}
