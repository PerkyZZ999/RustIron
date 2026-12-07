//! Parse the WXR, match local media, and publish the reviewed plan.

use std::{collections::BTreeMap, io};

use roxmltree::{Document, Node, ParsingOptions};

use crate::{
    app_pack::{publish_directory, write_member},
    update::hash_bytes,
};

use super::{
    Attachment, Author, CONTENT, Content, Counts, Item, MANIFEST, MEDIA_INDEX, Manifest,
    MediaIndex, Plan, REDIRECTS, Redirect, Redirects, SCHEMA, Term, http_url, load, media, render,
};

const WP: &str = "http://wordpress.org/export/1.2/";
const BODY: &str = "http://purl.org/rss/1.0/modules/content/";
const EXCERPT: &str = "http://wordpress.org/export/1.2/excerpt/";
const DC: &str = "http://purl.org/dc/elements/1.1/";
const UPLOADS: &str = "/wp-content/uploads/";
const MAX_XML_NODES: u32 = 1_500_000;

pub(super) fn prepare(options: &Plan) -> io::Result<Manifest> {
    let source = origin(&options.source_origin)?;
    let target = origin(&options.target_origin)?;
    let wxr = load(&options.wxr)?;
    let document = parse(&wxr)?;
    let channel = child(document.root_element(), None, "channel")
        .ok_or_else(|| io::Error::other("WXR missing <channel>"))?;
    let captured = media::inventory(&options.media_dir)?;
    let (mut content, attachments, routes) = collect(channel, &captured)?;
    let rewritten = rewrite(&mut content.items, &routes, &source, &target);
    let redirects = Redirects {
        redirects: routes
            .into_iter()
            .map(|(from, to)| Redirect {
                from,
                to,
                status: 301,
            })
            .collect(),
    };
    let counts = summarize(
        &content,
        attachments.len(),
        rewritten,
        redirects.redirects.len(),
    );
    let content = render(&content)?;
    let media = render(&MediaIndex { attachments })?;
    let redirects = render(&redirects)?;
    let manifest = Manifest {
        schema: SCHEMA.into(),
        source_origin: source,
        target_origin: target,
        capture_operation_id: options.capture_op.clone(),
        wxr_sha256: hash_bytes(&wxr),
        content_sha256: hash_bytes(content.as_bytes()),
        media_index_sha256: hash_bytes(media.as_bytes()),
        redirects_sha256: hash_bytes(redirects.as_bytes()),
        counts,
    };
    publish_directory(
        &options.out,
        ".rustiron-emdash-migration",
        &[CONTENT, MEDIA_INDEX, REDIRECTS, MANIFEST],
        |directory| {
            for (name, bytes) in [
                (CONTENT, content),
                (MEDIA_INDEX, media),
                (REDIRECTS, redirects),
                (MANIFEST, render(&manifest)?),
            ] {
                write_member(directory, name, bytes.as_bytes())?;
            }
            Ok(())
        },
    )?;
    Ok(manifest)
}

fn origin(value: &str) -> io::Result<String> {
    let value = value.trim();
    let (scheme, authority) = value
        .split_once("://")
        .and_then(|(scheme, rest)| Some((scheme, rest.split(['/', '?', '#']).next()?)))
        .ok_or_else(|| io::Error::other("missing origin authority"))?;
    let normalized = format!("{}://{authority}", scheme.to_ascii_lowercase());
    http_url(&normalized)?;
    Ok(normalized)
}

fn parse(bytes: &[u8]) -> io::Result<Document<'_>> {
    let text = std::str::from_utf8(bytes).map_err(|_| io::Error::other("WXR must be UTF-8"))?;
    let settings = ParsingOptions {
        allow_dtd: false,
        nodes_limit: MAX_XML_NODES,
        ..ParsingOptions::default()
    };
    Document::parse_with_options(text, settings).map_err(|_| io::Error::other("invalid WXR XML"))
}

fn child<'a, 'input>(
    parent: Node<'a, 'input>,
    namespace: Option<&str>,
    name: &str,
) -> Option<Node<'a, 'input>> {
    parent.children().find(|node| tag(*node, namespace, name))
}

fn tag(node: Node<'_, '_>, namespace: Option<&str>, name: &str) -> bool {
    node.is_element() && node.tag_name().namespace() == namespace && node.tag_name().name() == name
}

fn text<'a>(parent: Node<'a, '_>, namespace: Option<&str>, name: &str) -> &'a str {
    child(parent, namespace, name)
        .and_then(|node| node.text())
        .unwrap_or_default()
}

fn trimmed<'a>(parent: Node<'a, '_>, namespace: Option<&str>, name: &str) -> &'a str {
    text(parent, namespace, name).trim()
}

type Routes = BTreeMap<String, String>;

fn collect(
    channel: Node<'_, '_>,
    captured: &BTreeMap<String, media::FileDigest>,
) -> io::Result<(Content, Vec<Attachment>, Routes)> {
    let mut authors: Vec<_> = channel
        .children()
        .filter(|node| tag(*node, Some(WP), "author"))
        .filter_map(|node| {
            let login = trimmed(node, Some(WP), "author_login");
            (!login.is_empty()).then(|| Author {
                login: login.into(),
                display_name: fallback(trimmed(node, Some(WP), "author_display_name"), login)
                    .into(),
            })
        })
        .collect();
    authors.sort_by(|left, right| left.login.cmp(&right.login));
    let mut items = Vec::new();
    let mut attachments = Vec::new();
    let mut missing = 0;
    for node in channel.children().filter(|node| tag(*node, None, "item")) {
        match trimmed(node, Some(WP), "post_type") {
            "attachment" => match attachment(node, captured) {
                Some(entry) => attachments.push(entry),
                None => missing += 1,
            },
            kind @ ("post" | "page") => items.push(item(node, kind)),
            _ => (),
        }
    }
    if missing != 0 {
        return Err(io::Error::other(format!(
            "{missing} WXR attachment(s) missing from captured media"
        )));
    }
    attachments.sort_by(|left, right| left.rel_path.cmp(&right.rel_path));
    let routes = routes(&items);
    Ok((Content { authors, items }, attachments, routes))
}

fn fallback<'a>(value: &'a str, other: &'a str) -> &'a str {
    if value.is_empty() { other } else { value }
}

fn attachment(
    node: Node<'_, '_>,
    captured: &BTreeMap<String, media::FileDigest>,
) -> Option<Attachment> {
    let source = fallback(
        trimmed(node, Some(WP), "attachment_url"),
        trimmed(node, None, "link"),
    );
    let relative = link_path(source)
        .split_once(UPLOADS)?
        .1
        .trim_start_matches('/');
    let file = captured.get(relative)?;
    Some(Attachment {
        title: trimmed(node, None, "title").into(),
        source_url: source.into(),
        rel_path: relative.into(),
        target_path: format!("/media/{relative}"),
        sha256: file.sha256.clone(),
        bytes: file.bytes,
    })
}

fn item(node: Node<'_, '_>, kind: &str) -> Item {
    let title = trimmed(node, None, "title");
    let slug = trimmed(node, Some(WP), "post_name");
    let fallback_slug = title.to_lowercase().replace(' ', "-");
    let target_slug = fallback(fallback(slug, &fallback_slug).trim_matches('/'), "untitled");
    let (categories, tags) = taxonomy(node);
    Item {
        kind: kind.into(),
        status: fallback(trimmed(node, Some(WP), "status"), "draft").into(),
        title: title.into(),
        slug: slug.into(),
        author: trimmed(node, Some(DC), "creator").into(),
        published_at: trimmed(node, Some(WP), "post_date_gmt").into(),
        source_path: fallback(link_path(trimmed(node, None, "link")), "/").into(),
        target_path: if kind == "page" {
            format!("/{target_slug}")
        } else {
            format!("/posts/{target_slug}")
        },
        categories,
        tags,
        body: text(node, Some(BODY), "encoded").into(),
        excerpt: text(node, Some(EXCERPT), "encoded").into(),
    }
}

fn link_path(link: &str) -> &str {
    let authority = link
        .split_once("://")
        .map(|(_, rest)| rest)
        .or_else(|| link.strip_prefix("//"));
    let path = authority.map_or(link, |rest| {
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        &rest[end..]
    });
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let leaf = path.rsplit('/').next().unwrap_or_default();
    leaf.find(';')
        .map_or(path, |offset| &path[..path.len() - leaf.len() + offset])
}

fn taxonomy(node: Node<'_, '_>) -> (Vec<Term>, Vec<Term>) {
    let mut categories = Vec::new();
    let mut tags = Vec::new();
    for child in node
        .children()
        .filter(|child| tag(*child, None, "category"))
    {
        let slug = child.attribute("nicename").unwrap_or_default().trim();
        if slug.is_empty() {
            continue;
        }
        let list = match child.attribute("domain") {
            Some("category") => &mut categories,
            Some("post_tag") => &mut tags,
            _ => continue,
        };
        list.push(Term {
            slug: slug.into(),
            name: fallback(child.text().unwrap_or_default().trim(), slug).into(),
        });
    }
    categories.sort_by(|left, right| left.slug.cmp(&right.slug));
    tags.sort_by(|left, right| left.slug.cmp(&right.slug));
    (categories, tags)
}

fn routes(items: &[Item]) -> Routes {
    let mut routes = BTreeMap::new();
    for item in items
        .iter()
        .filter(|item| item.status == "publish" && item.source_path != item.target_path)
    {
        routes.insert(item.source_path.clone(), item.target_path.clone());
        let trimmed = item.source_path.trim_end_matches('/');
        if !trimmed.is_empty() && trimmed != item.source_path && trimmed != item.target_path {
            routes.insert(trimmed.into(), item.target_path.clone());
        }
    }
    routes
}

fn rewrite(items: &mut [Item], routes: &Routes, source: &str, target: &str) -> usize {
    let mut pairs: Vec<_> = routes.iter().collect();
    pairs.sort_by_key(|(from, _)| std::cmp::Reverse(from.chars().count()));
    let mut patterns = vec![(format!("{source}{UPLOADS}"), format!("{target}/media/"))];
    patterns.extend(
        pairs
            .into_iter()
            .map(|(from, to)| (format!("{source}{from}"), format!("{target}{to}"))),
    );
    let mut count = 0;
    for item in items {
        for field in [&mut item.body, &mut item.excerpt] {
            if !field.contains(source) {
                continue;
            }
            for (from, to) in &patterns {
                let found = field.matches(from).count();
                if found > 0 {
                    count += found;
                    *field = field.replace(from, to);
                }
            }
        }
    }
    count
}

fn summarize(content: &Content, attachments: usize, rewritten: usize, redirects: usize) -> Counts {
    let items = &content.items;
    let posts = items.iter().filter(|item| item.kind == "post").count();
    let published = items.iter().filter(|item| item.status == "publish").count();
    Counts {
        posts,
        pages: items.len() - posts,
        published,
        drafts: items.len() - published,
        authors: content.authors.len(),
        attachments,
        rewritten_links: rewritten,
        redirects,
    }
}
