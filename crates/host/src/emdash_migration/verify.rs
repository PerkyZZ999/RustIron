//! Verify publication, media, redirects, and an optional read-only SQLite copy.

use std::{io, path::Path, time::Duration};

use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use rusqlite::{Connection, OpenFlags};
use serde::{Serialize, de::DeserializeOwned};

use crate::{command::query_piped, update::hash_bytes};

use super::{
    CONTENT, Content, Item, MANIFEST, MAX_DOCUMENT_BYTES, MEDIA_INDEX, Manifest, MediaIndex,
    REDIRECTS, Redirects, SCHEMA, Verify, http_url, load,
};

#[derive(Serialize)]
pub(super) struct Report {
    pub(super) ok: bool,
    checked: Checked,
    failures: Vec<String>,
}

#[derive(Default, Serialize)]
struct Checked {
    published: usize,
    drafts: usize,
    media: usize,
    redirects: usize,
    sqlite_rows: usize,
}

pub(super) fn compare(options: &Verify) -> io::Result<Report> {
    let manifest: Manifest = parse(&load(&options.bundle.join(MANIFEST))?, MANIFEST)?;
    if manifest.schema != SCHEMA {
        return Err(io::Error::other("bundle schema mismatch"));
    }
    let content: Content = member(&options.bundle, CONTENT, &manifest.content_sha256)?;
    let media: MediaIndex = member(&options.bundle, MEDIA_INDEX, &manifest.media_index_sha256)?;
    let redirects: Redirects = member(&options.bundle, REDIRECTS, &manifest.redirects_sha256)?;
    let target = Target::new(&options.base_url, options.host.as_deref())?;
    let mut report = Report {
        ok: false,
        checked: Checked::default(),
        failures: Vec::new(),
    };
    check_content(
        &target,
        &content.items,
        &manifest.source_origin,
        &mut report,
    )?;
    check_media(&target, &media, &mut report)?;
    check_redirects(&target, &redirects, &manifest.target_origin, &mut report)?;
    if let Some(path) = &options.sqlite {
        check_sqlite(path, &content.items, &mut report)?;
    }
    report.ok = report.failures.is_empty();
    Ok(report)
}

fn parse<T: DeserializeOwned>(bytes: &[u8], name: &str) -> io::Result<T> {
    serde_json::from_slice(bytes).map_err(|_| io::Error::other(format!("invalid {name}")))
}

fn member<T: DeserializeOwned>(root: &Path, name: &str, digest: &str) -> io::Result<T> {
    let bytes = load(&root.join(name))?;
    if hash_bytes(&bytes) != digest {
        return Err(io::Error::other(format!(
            "{name} differs from its migration manifest digest"
        )));
    }
    parse(&bytes, name)
}

fn check_content(
    target: &Target<'_>,
    items: &[Item],
    source: &str,
    report: &mut Report,
) -> io::Result<()> {
    for item in items {
        let path = &item.target_path;
        let response = target.get(path)?;
        let text = String::from_utf8_lossy(&response.body);
        let code = response.code;
        if item.status == "publish" {
            if code != 200 || !text.contains(&item.title) {
                report.failures.push(format!(
                    "published {path} expected 200 with title, got {code}"
                ));
            } else if text.contains(source) {
                report
                    .failures
                    .push(format!("unrewritten source origin found in {path}"));
            } else {
                report.checked.published += 1;
            }
        } else if (200..300).contains(&code) {
            report.failures.push(format!(
                "unpublished {path} ({}) leaked HTTP {code}",
                item.status
            ));
        } else if code >= 500 {
            report
                .failures
                .push(format!("unpublished {path} returned server error {code}"));
        } else {
            report.checked.drafts += 1;
        }
    }
    Ok(())
}

fn check_media(target: &Target<'_>, media: &MediaIndex, report: &mut Report) -> io::Result<()> {
    for file in &media.attachments {
        let response = target.get(&file.target_path)?;
        if response.code != 200 || hash_bytes(&response.body) != file.sha256 {
            report.failures.push(format!(
                "media {} mismatch (status={})",
                file.target_path, response.code
            ));
        } else {
            report.checked.media += 1;
        }
    }
    Ok(())
}

fn check_redirects(
    target: &Target<'_>,
    redirects: &Redirects,
    origin: &str,
    report: &mut Report,
) -> io::Result<()> {
    for redirect in &redirects.redirects {
        let response = target.get(&redirect.from)?;
        let location = response.location.as_deref().unwrap_or_default();
        if response.code != 301
            || redirect.status != 301
            || (location != redirect.to && location != format!("{origin}{}", redirect.to))
        {
            report.failures.push(format!(
                "redirect {} expected 301 -> {}, got {} -> {}",
                redirect.from, redirect.to, response.code, location
            ));
        } else {
            report.checked.redirects += 1;
        }
    }
    Ok(())
}

fn check_sqlite(path: &Path, items: &[Item], report: &mut Report) -> io::Result<()> {
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(io::Error::other)?;
    connection
        .pragma_update(None, "trusted_schema", false)
        .map_err(io::Error::other)?;
    let mut query = connection
        .prepare("SELECT slug, status FROM content ORDER BY slug")
        .map_err(io::Error::other)?;
    let mut rows = query
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(io::Error::other)?;
    let mut expected: Vec<_> = items
        .iter()
        .map(|item| (&item.slug, &item.status))
        .collect();
    expected.sort();
    for (slug, status) in expected {
        let row = rows.next().transpose().map_err(io::Error::other)?;
        if !row.is_some_and(|(found_slug, found_status)| {
            found_slug == *slug && found_status == *status
        }) {
            report
                .failures
                .push("SQLite content differs from the planned slug and status rows".into());
            return Ok(());
        }
    }
    if rows.next().transpose().map_err(io::Error::other)?.is_some() {
        report
            .failures
            .push("SQLite content contains additional rows".into());
    } else {
        report.checked.sqlite_rows = items.len();
    }
    Ok(())
}

struct Target<'a> {
    base: &'a str,
    host: Option<&'a str>,
}

struct Response {
    code: u16,
    location: Option<String>,
    body: Vec<u8>,
}

impl<'a> Target<'a> {
    fn new(base: &'a str, host: Option<&'a str>) -> io::Result<Self> {
        let parsed = http_url(base)?;
        if parsed.query().is_some() || base.contains('#') || base != base.trim() {
            return Err(io::Error::other(
                "verification base URL must have no query or fragment",
            ));
        }
        if let Some(host) = host {
            if !host
                .bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || b".-:[]".contains(&ch))
            {
                return Err(io::Error::other("invalid verification Host header"));
            }
            http_url(&format!("http://{host}"))?;
        }
        Ok(Self {
            base: base.trim_end_matches('/'),
            host,
        })
    }

    fn get(&self, path: &str) -> io::Result<Response> {
        if !path.starts_with('/')
            || path.starts_with("//")
            || path.contains(['?', '#', '\\'])
            || path.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(io::Error::other(
                "migration contains an invalid target or redirect path",
            ));
        }
        const ENCODE: &AsciiSet = &CONTROLS
            .add(b' ')
            .add(b'"')
            .add(b'<')
            .add(b'>')
            .add(b'`')
            .add(b'{')
            .add(b'}');
        let url = format!("{}{}", self.base, utf8_percent_encode(path, ENCODE));
        http_url(&url)?;
        let mut args = vec![
            "--disable",
            "--silent",
            "--show-error",
            "--noproxy",
            "*",
            "--http1.1",
            "--proto",
            "=http,https",
            "--globoff",
            "--max-time",
            "5",
            "--include",
        ];
        let host = self.host.map(|host| format!("Host: {host}"));
        if let Some(host) = &host {
            args.extend(["--header", host]);
        }
        args.extend(["--url", &url]);
        let output = query_piped(
            "/usr/bin/curl",
            &args,
            Duration::from_secs(6),
            MAX_DOCUMENT_BYTES,
        )
        .map_err(|error| {
            io::Error::other(format!("verification request for {path:?} failed: {error}"))
        })?;
        response(output)
    }
}

fn response(mut bytes: Vec<u8>) -> io::Result<Response> {
    let mut offset = 0;
    loop {
        let end = bytes[offset..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|end| offset + end)
            .ok_or_else(|| io::Error::other("HTTP response is missing headers"))?;
        let headers = std::str::from_utf8(&bytes[offset..end]).map_err(io::Error::other)?;
        let mut lines = headers.split("\r\n");
        let code = lines
            .next()
            .and_then(|line| {
                let (version, rest) = line.split_once(' ')?;
                version
                    .starts_with("HTTP/")
                    .then(|| rest.split_ascii_whitespace().next()?.parse::<u16>().ok())?
            })
            .filter(|code| (100..600).contains(code))
            .ok_or_else(|| io::Error::other("invalid HTTP status"))?;
        offset = end + 4;
        if code < 200 {
            continue;
        }
        let mut locations = lines.filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case("Location").then_some(value.trim())
        });
        let location = locations.next().map(str::to_owned);
        if locations.next().is_some() {
            return Err(io::Error::other(
                "HTTP response contains multiple Location headers",
            ));
        }
        return Ok(Response {
            code,
            location,
            body: bytes.split_off(offset),
        });
    }
}
