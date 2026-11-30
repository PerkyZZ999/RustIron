use super::*;
use rustiron_contracts::approval::{ComponentSlug, ComponentVersion, UpdateKind};

const LINE_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn component(kind: UpdateKind, slug: &str, from: &str, to: &str) -> UpdateComponent {
    UpdateComponent {
        kind,
        slug: ComponentSlug::try_from(slug.to_owned()).unwrap(),
        from_version: ComponentVersion::try_from(from.to_owned()).unwrap(),
        to_version: ComponentVersion::try_from(to.to_owned()).unwrap(),
    }
}

fn components() -> Vec<UpdateComponent> {
    vec![
        component(UpdateKind::Plugin, "hello-dolly", "1.7.1", "1.7.2"),
        component(UpdateKind::Theme, "twentytwentyfour", "1.2", "1.3"),
    ]
}

fn manifest(lines: &[&str]) -> Vec<u8> {
    let mut text = format!("{MANIFEST_SCHEMA}\n");
    for line in lines {
        text.push_str(line);
        text.push('\n');
    }
    text.into_bytes()
}

fn digest(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest::from_bytes(Sha256::digest(bytes).into())
}

fn good() -> Vec<u8> {
    manifest(&[
        &format!("plugin hello-dolly 1.7.2 {LINE_HEX} {LINE_HEX}"),
        &format!("theme twentytwentyfour 1.3 {LINE_HEX} {LINE_HEX}"),
    ])
}

#[test]
fn only_the_signed_manifest_naming_the_plan_components_in_order_matches() {
    let bytes = good();
    assert!(manifest_matches(&bytes, &digest(&bytes), &components()));
    // Another digest, another order, a missing or extra line, another
    // version or slug, a bad hex field, or trailing bytes.
    assert!(!manifest_matches(&bytes, &digest(b"x"), &components()));
    let mut reversed = components();
    reversed.reverse();
    assert!(!manifest_matches(&bytes, &digest(&bytes), &reversed));
    for altered in [
        manifest(&[&format!("plugin hello-dolly 1.7.2 {LINE_HEX} {LINE_HEX}")]),
        manifest(&[
            &format!("plugin hello-dolly 1.7.2 {LINE_HEX} {LINE_HEX}"),
            &format!("theme twentytwentyfour 1.3 {LINE_HEX} {LINE_HEX}"),
            &format!("theme other 1.0 {LINE_HEX} {LINE_HEX}"),
        ]),
        manifest(&[
            &format!("plugin hello-dolly 1.7.1 {LINE_HEX} {LINE_HEX}"),
            &format!("theme twentytwentyfour 1.3 {LINE_HEX} {LINE_HEX}"),
        ]),
        manifest(&[
            &format!("plugin hello_dolly 1.7.2 {LINE_HEX} {LINE_HEX}"),
            &format!("theme twentytwentyfour 1.3 {LINE_HEX} {LINE_HEX}"),
        ]),
        manifest(&[
            &format!(
                "plugin hello-dolly 1.7.2 {} {LINE_HEX}",
                LINE_HEX.to_uppercase()
            ),
            &format!("theme twentytwentyfour 1.3 {LINE_HEX} {LINE_HEX}"),
        ]),
        manifest(&[
            &format!("plugin hello-dolly 1.7.2 {LINE_HEX}"),
            &format!("theme twentytwentyfour 1.3 {LINE_HEX} {LINE_HEX}"),
        ]),
        manifest(&[
            &format!("plugin hello-dolly 1.7.2  {LINE_HEX} {LINE_HEX}"),
            &format!("theme twentytwentyfour 1.3 {LINE_HEX} {LINE_HEX}"),
        ]),
        [good(), b"\n".to_vec()].concat(),
        good()[..good().len() - 1].to_vec(),
        good().replace_schema(),
    ] {
        assert!(
            !manifest_matches(&altered, &digest(&altered), &components()),
            "{}",
            String::from_utf8_lossy(&altered)
        );
    }
}

trait ReplaceSchema {
    fn replace_schema(self) -> Vec<u8>;
}
impl ReplaceSchema for Vec<u8> {
    fn replace_schema(self) -> Vec<u8> {
        String::from_utf8(self)
            .unwrap()
            .replacen(MANIFEST_SCHEMA, "rustiron-wordpress-update/2", 1)
            .into_bytes()
    }
}

/// One ustar member with fixed metadata, as the recipe tool writes.
fn member(name: &str, data: &[u8], kind: u8) -> Vec<u8> {
    let mut header = [0_u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    header[100..107].copy_from_slice(b"0000644");
    header[108..115].copy_from_slice(b"0000000");
    header[116..123].copy_from_slice(b"0000000");
    header[124..135].copy_from_slice(format!("{:011o}", data.len()).as_bytes());
    header[136..147].copy_from_slice(b"00000000000");
    header[156] = kind;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    header[148..156].copy_from_slice(b"        ");
    let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    let mut out = header.to_vec();
    out.extend_from_slice(data);
    out.resize(out.len() + (512 - data.len() % 512) % 512, 0);
    out
}

fn archive(members: &[Vec<u8>]) -> Vec<u8> {
    let mut out = members.concat();
    out.extend_from_slice(&[0_u8; 1024]);
    out
}

#[test]
fn the_manifest_is_the_first_regular_member_only() {
    let bytes = good();
    let recipe = archive(&[
        member("manifest", &bytes, b'0'),
        member("plugin-hello-dolly.files", b"x", b'0'),
    ]);
    assert_eq!(first_manifest(recipe.as_slice()).unwrap(), bytes);
    for refused in [
        archive(&[member("plugin-hello-dolly.files", b"x", b'0')]),
        archive(&[member("manifest", &bytes, b'2')]),
        archive(&[member("manifest", &vec![b'a'; 4097], b'0')]),
        archive(&[member("./manifest2", &bytes, b'0')]),
        archive(&[]),
        b"not a tar archive".to_vec(),
    ] {
        assert_eq!(
            first_manifest(refused.as_slice()).err(),
            Some(ExecutorError::PreconditionChanged)
        );
    }
}

fn hexdigest(bytes: &[u8]) -> String {
    Sha256Digest::from_bytes(Sha256::digest(bytes).into())
        .as_str()
        .to_owned()
}

/// A recipe as the tool writes it, for `components` with `files` each.
fn recipe(files: &[&[(&str, &[u8])]]) -> (Vec<u8>, Sha256Digest) {
    let parts = components();
    let mut lines = Vec::new();
    let mut members = Vec::new();
    for (component, files) in parts.iter().zip(files) {
        let mut sorted: Vec<_> = files.to_vec();
        sorted.sort_by(|a, b| a.0.cmp(b.0));
        let listing: String = sorted
            .iter()
            .map(|(path, data)| format!("{}  {path}\n", hexdigest(data)))
            .collect();
        lines.push(format!(
            "{} {} {} {LINE_HEX} {}",
            component.kind.as_str(),
            component.slug.as_str(),
            component.to_version.as_str(),
            hexdigest(listing.as_bytes())
        ));
        let kind = component.kind.as_str();
        let slug = component.slug.as_str();
        members.push(member(
            &format!("{kind}-{slug}.files"),
            listing.as_bytes(),
            b'0',
        ));
        for (path, data) in sorted {
            members.push(member(&format!("{kind}/{slug}/{path}"), data, b'0'));
        }
    }
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let manifest = manifest(&refs);
    let digest = digest(&manifest);
    let mut all = vec![member("manifest", &manifest, b'0')];
    all.extend(members);
    (archive(&all), digest)
}

const PLUGIN: &[(&str, &[u8])] = &[("hello.php", b"<?php // 1.7.2\n"), ("readme.txt", b"r\n")];
const THEME: &[(&str, &[u8])] = &[
    ("style.css", b"/* Version: 1.3 */\n"),
    ("parts/a.html", b"<a/>\n"),
];

#[test]
fn every_recipe_member_is_checked_against_the_signed_manifest() {
    let (bytes, signed) = recipe(&[PLUGIN, THEME]);
    let files = recipe_files(&bytes, &signed, &components()).unwrap();
    assert_eq!(
        files[0],
        vec![
            ("hello.php".to_owned(), hexdigest(b"<?php // 1.7.2\n")),
            ("readme.txt".to_owned(), hexdigest(b"r\n")),
        ]
    );
    assert_eq!(files[1][0].0, "parts/a.html");
    // Another digest, a changed file, or an extra member is refused.
    assert!(recipe_files(&bytes, &digest(b"x"), &components()).is_err());
    let changed = String::from_utf8_lossy(&bytes).replace("// 1.7.2", "// 1.7.9");
    assert!(recipe_files(changed.as_bytes(), &signed, &components()).is_err());
    let mut extra = bytes[..bytes.len() - 1024].to_vec();
    extra.extend(member("plugin/hello-dolly/extra.php", b"x", b'0'));
    extra.extend_from_slice(&[0_u8; 1024]);
    assert!(recipe_files(&extra, &signed, &components()).is_err());
    let truncated = &bytes[..bytes.len() - 1536];
    assert!(recipe_files(truncated, &signed, &components()).is_err());
}

#[test]
fn a_file_list_is_sorted_unique_and_safe() {
    let line = |path: &str| format!("{LINE_HEX}  {path}\n");
    assert!(parse_list(format!("{}{}", line("a.php"), line("b/c.php")).as_bytes()).is_some());
    // W518-F1: names from real releases.
    assert!(
        parse_list(
            format!(
                "{}{}",
                line("_inc/img/logo@2x.png"),
                line("fonts/Inter-VariableFont_slnt,wght.woff2")
            )
            .as_bytes()
        )
        .is_some()
    );
    for bad in [
        format!("{}{}", line("b.php"), line("a.php")),
        format!("{}{}", line("a.php"), line("a.php")),
        line("../a.php"),
        line("/a.php"),
        line("a b.php"),
        line("a//b.php"),
        format!("{LINE_HEX} a.php\n"),
        line("a.php").trim_end().to_owned(),
        String::new(),
    ] {
        assert!(parse_list(bad.as_bytes()).is_none(), "{bad:?}");
    }
}

#[test]
fn update_folders_are_hidden_and_derived_from_the_journal() {
    let operation = Id::try_from("op_update1".to_owned()).unwrap();
    assert_eq!(
        new_name(&operation, "hello-dolly"),
        ".rustiron-new-op_update1-hello-dolly"
    );
    assert_eq!(
        old_name(&operation, "hello-dolly"),
        ".rustiron-old-op_update1-hello-dolly"
    );
    assert_eq!(
        failed_name(&operation, "x"),
        ".rustiron-failed-op_update1-x"
    );
    let layout = SiteLayout::derive(&SiteId::try_from("blog1".to_owned()).unwrap());
    assert_eq!(
        parent_folder(&layout, UpdateKind::Theme),
        Path::new("/srv/sites/rs_blog1/html/wp-content/themes")
    );
    assert_eq!(
        components_input(&components(), true),
        "plugin hello-dolly\ntheme twentytwentyfour\n"
    );
    // W527 (D-086): core lives in the site root, and only the script
    // step asks for the upgrade.
    assert_eq!(
        parent_folder(&layout, UpdateKind::Core),
        Path::new("/srv/sites/rs_blog1/html")
    );
    let core = [UpdateComponent {
        kind: UpdateKind::Core,
        slug: "wordpress".to_owned().try_into().unwrap(),
        from_version: "7.0.9".to_owned().try_into().unwrap(),
        to_version: "7.1.5".to_owned().try_into().unwrap(),
    }];
    assert_eq!(components_input(&core, false), "core wordpress\n");
    assert_eq!(components_input(&core, true), "core wordpress upgrade\n");
}

#[test]
fn the_unpack_need_counts_the_copy_each_member_and_its_folders() {
    // W528-F3: plugin/hello-dolly/{a.php,inc/b.php} (5000 bytes) and
    // theme/twentytwentyfour/style.css; the manifest and the lists are
    // not unpacked.
    let big = vec![b'x'; 5000];
    let (bytes, _) = recipe(&[
        &[("a.php", b"<?php"), ("inc/b.php", &big)],
        &[("style.css", b"/* */")],
    ]);
    let (kib, inodes) = unpack_need(&bytes).unwrap();
    // Folders: plugin, plugin/hello-dolly, plugin/hello-dolly/inc,
    // theme, theme/twentytwentyfour.
    assert_eq!(inodes, 1 + 3 + 5);
    assert_eq!(kib, block_kib(bytes.len() as u64) + 4 + 8 + 4 + 5 * 4);
    let row = |used_kib, hard_kib, used_inodes, hard_inodes| crate::quota::QuotaRow {
        block_used_kib: used_kib,
        block_soft_kib: 0,
        block_hard_kib: hard_kib,
        inode_used: used_inodes,
        inode_soft: 0,
        inode_hard: hard_inodes,
    };
    assert!(quota_fits(
        &row(100, 100 + kib, 10, 10 + inodes),
        kib,
        inodes
    ));
    assert!(!quota_fits(
        &row(101, 100 + kib, 10, 10 + inodes),
        kib,
        inodes
    ));
    assert!(!quota_fits(
        &row(100, 100 + kib, 11, 10 + inodes),
        kib,
        inodes
    ));
    // A hard limit of 0 is no limit.
    assert!(quota_fits(
        &row(u64::MAX - 1, 0, u64::MAX - 1, 0),
        kib,
        inodes
    ));
}

#[test]
fn a_core_rollback_moves_only_the_entries_that_left_the_new_folder() {
    // W527: `wp-admin` was swapped, `wp-new.php` is new in the release
    // and was moved in, `index.php` is still in the new folder (never
    // swapped), and `gone.php` is absent from the root.
    let top = ["gone.php", "index.php", "wp-admin", "wp-new.php"].map(String::from);
    let still_new = |name: &str| name == "index.php";
    let present = |name: &str| name != "gone.php";
    assert_eq!(
        new_root_entries(&top, still_new, present),
        ["wp-admin", "wp-new.php"]
    );
}

#[test]
fn the_version_report_must_be_the_sites_and_state_each_version_in_order() {
    let report = |user: &str, plugin: Option<&str>| {
        serde_json::json!({"user": user, "components": [
            {"kind": "plugin", "slug": "hello-dolly", "version": plugin},
            {"kind": "theme", "slug": "twentytwentyfour", "version": "1.2"},
        ]})
    };
    fn from(component: &UpdateComponent) -> &ComponentVersion {
        &component.from_version
    }
    assert!(versions_match(
        &report("rs_blog1", Some("1.7.1")),
        "rs_blog1",
        &components(),
        from
    ));
    assert!(!versions_match(
        &report("rs_blog1", Some("1.7.2")),
        "rs_blog1",
        &components(),
        from
    ));
    assert!(!versions_match(
        &report("rs_blog1", None),
        "rs_blog1",
        &components(),
        from
    ));
    assert!(!versions_match(
        &report("rs_blog2", Some("1.7.1")),
        "rs_blog1",
        &components(),
        from
    ));
    assert!(!versions_match(
        &serde_json::json!({"user": "rs_blog1"}),
        "rs_blog1",
        &components(),
        from
    ));
}
