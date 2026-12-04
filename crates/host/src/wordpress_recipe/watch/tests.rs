use std::{
    collections::HashMap,
    io::{Cursor, Read as _},
};

use md5::Md5;
use serde_json::json;
use sha1::Sha1;
use sha2::Digest as _;
use zip::{ZipWriter, write::SimpleFileOptions};

use super::*;

fn inventory() -> Value {
    json!({
        "user": "rs_blog1",
        "core": {"version": "7.1.3", "db_version": 61833, "db_current": true},
        "plugins": [
            {"folder": "akismet", "file": "akismet/akismet.php", "version": "5.7.1", "active": true},
            {"folder": "custom-premium", "file": "custom-premium/x.php", "version": "2.0", "active": true},
            {"folder": null, "file": "hello.php", "version": "1.7.2", "active": false},
            {"folder": "current-one", "file": "current-one/c.php", "version": "3.1", "active": true},
        ],
        "themes": [{"folder": "twentytwentyfour", "version": "1.5", "active": true}],
    })
}

fn fake_get(url: &str, _limit: usize) -> io::Result<Vec<u8>> {
    let answer = if url.contains("/core/version-check/") {
        json!({"offers": [{"version": "7.2.1"}, {"version": "7.2.1"}, {"version": "7.1.5"}, {"version": "7.0.9"}]})
    } else if url.contains("plugin_information") && url.contains("akismet") {
        json!({"version": "5.7.2"})
    } else if url.contains("plugin_information") && url.contains("current-one") {
        json!({"version": "3.1"})
    } else if url.contains("plugin_information") {
        json!({"error": "Plugin not found."})
    } else if url.contains("theme_information") && url.contains("twentytwentyfour") {
        json!({"version": "1.6"})
    } else {
        return Err(io::Error::other("unexpected"));
    };
    Ok(serde_json::to_vec(&answer).unwrap())
}

#[test]
fn statuses_name_each_newer_release_and_skip_what_wordpress_org_lacks() {
    let found = statuses(&inventory(), &mut fake_get).unwrap();
    let lines: Vec<String> = found.iter().map(Status::json).collect();
    assert_eq!(
        lines,
        [
            r#"{"from": "7.1.3", "kind": "core", "newer_branch": "7.2.1", "slug": "wordpress", "state": "update", "to": "7.1.5"}"#,
            r#"{"from": "5.7.1", "kind": "plugin", "slug": "akismet", "state": "update", "to": "5.7.2"}"#,
            r#"{"from": "2.0", "kind": "plugin", "slug": "custom-premium", "state": "unknown"}"#,
            r#"{"from": "3.1", "kind": "plugin", "slug": "current-one", "state": "current"}"#,
            r#"{"from": "1.5", "kind": "theme", "slug": "twentytwentyfour", "state": "update", "to": "1.6"}"#,
        ]
    );
}

#[test]
fn the_extension_query_names_the_slug() {
    let mut urls = Vec::new();
    let mut get = |url: &str, _: usize| {
        urls.push(url.to_owned());
        Err(io::Error::other("offline"))
    };
    let plugin = extension_status("plugin", "akismet", "5.7.1", &mut get);
    let theme = extension_status("theme", "Bad Slug", "1", &mut get);
    assert_eq!((plugin.state, theme.state), ("unknown", "unknown"));
    assert_eq!(
        urls,
        [
            "https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request%5Bslug%5D=akismet"
        ]
    );
}

#[test]
fn a_non_numeric_latest_version_is_unknown_and_shown() {
    let mut get = |_: &str, _: usize| Ok(br#"{"version": "2.0-beta"}"#.to_vec());
    let status = extension_status("plugin", "x", "1.0", &mut get);
    assert_eq!(
        status.json(),
        r#"{"from": "1.0", "kind": "plugin", "latest": "2.0-beta", "slug": "x", "state": "unknown"}"#
    );
}

#[test]
fn a_broken_core_answer_or_inventory_refuses() {
    let mut list = |_: &str, _: usize| Ok(b"[1]".to_vec());
    assert!(core_status("7.1.3", &mut list).is_err());
    let mut offline = |_: &str, _: usize| Err(io::Error::other("offline"));
    assert_eq!(
        core_status("7.1.3", &mut offline).unwrap_err().to_string(),
        "fetch failed"
    );
    for bad in [
        json!([]),
        json!({"core": {"version": 7}}),
        json!({"core": {}}),
    ] {
        assert!(statuses(&bad, &mut fake_get).is_err());
    }
}

#[test]
fn versions_compare_as_numbers() {
    assert_eq!(newer("1.9", "1.10"), Some(true));
    assert_eq!(newer("7.1", "7.1.1"), Some(true));
    assert_eq!(newer("7.1.0", "7.1"), Some(false));
    assert_eq!(newer("1.0-beta", "1.0"), None);
    assert_eq!(
        newer("1.99999999999999999999", "1.100000000000000000000"),
        Some(true)
    );
    // Python's max keeps the first of equal keys and ranks a shorter prefix lower.
    assert_eq!(highest(["7.01", "7.1"].into_iter()), Some("7.01"));
    assert_eq!(highest(["7.1.0", "7.1", "x"].into_iter()), Some("7.1.0"));
}

#[test]
fn json_lines_escape_like_python() {
    let mut status = Status::new("plugin", "x", "é\"\u{1F600}\n");
    status.state = "unknown";
    assert_eq!(
        status.json(),
        r#"{"from": "\u00e9\"\ud83d\ude00\n", "kind": "plugin", "slug": "x", "state": "unknown"}"#
    );
}

#[test]
fn only_https_is_fetched() {
    assert!(transport::wordpress("http://api.wordpress.org/", 10).is_err());
}

fn make_zip(folder: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default();
    archive
        .add_directory(format!("{folder}/"), options)
        .unwrap();
    for (name, data) in files {
        archive
            .start_file(format!("{folder}/{name}"), options)
            .unwrap();
        archive.write_all(data).unwrap();
    }
    archive.finish().unwrap().into_inner()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn prepare_builds_separate_core_and_extension_recipes() {
    let core_files: [(&str, &[u8]); 2] = [
        ("index.php", b"<?php\n"),
        (
            "wp-includes/version.php",
            b"<?php\n$wp_version = '7.1.5';\n",
        ),
    ];
    let mut core_zip_files = core_files.to_vec();
    core_zip_files.push(("wp-content/index.php", b"<?php\n"));
    let core_zip = make_zip("wordpress", &core_zip_files);
    let plugin_files: [(&str, &[u8]); 1] = [("akismet.php", b"<?php /* Version: 5.7.2 */\n")];
    let plugin_zip = make_zip("akismet", &plugin_files);
    let theme_zip = make_zip(
        "twentytwentyfour",
        &[("style.css", b"/*\nVersion: 1.6\n*/\n")],
    );
    let mut core_sums: serde_json::Map<String, Value> = core_zip_files
        .iter()
        .map(|(path, data)| ((*path).to_owned(), json!(hex(&Md5::digest(data)))))
        .collect();
    core_sums.sort_keys();
    let answers: HashMap<&str, Vec<u8>> = HashMap::from([
        (
            "https://wordpress.org/wordpress-7.1.5.zip",
            core_zip.clone(),
        ),
        (
            "https://wordpress.org/wordpress-7.1.5.zip.sha1",
            hex(&Sha1::digest(&core_zip)).into_bytes(),
        ),
        (
            "https://api.wordpress.org/core/checksums/1.0/?version=7.1.5&locale=en_US",
            serde_json::to_vec(&json!({"checksums": core_sums})).unwrap(),
        ),
        (
            "https://downloads.wordpress.org/plugin/akismet.5.7.2.zip",
            plugin_zip,
        ),
        (
            "https://downloads.wordpress.org/plugin-checksums/akismet/5.7.2.json",
            serde_json::to_vec(&json!({
                "plugin": "akismet",
                "version": "5.7.2",
                "files": {"akismet.php": {"sha256": hash_bytes(plugin_files[0].1)}},
            }))
            .unwrap(),
        ),
        (
            "https://downloads.wordpress.org/theme/twentytwentyfour.1.6.zip",
            theme_zip,
        ),
    ]);
    let mut get = |url: &str, _: usize| {
        answers
            .get(url)
            .cloned()
            .ok_or_else(|| io::Error::other(format!("unexpected {url}")))
    };
    let update = |kind, slug: &str, from: &str, to: &str| {
        let mut status = Status::new(kind, slug, from);
        status.state = "update";
        status.to = Some(to.to_owned());
        status
    };
    let updates = [
        update("theme", "twentytwentyfour", "1.5", "1.6"),
        update("core", "wordpress", "7.1.3", "7.1.5"),
        update("plugin", "akismet", "5.7.1", "5.7.2"),
    ];
    let updates: Vec<&Status> = updates.iter().collect();
    let directory =
        std::env::temp_dir().join(crate::workspace::unique_name("update-watch-").unwrap());
    fs::create_dir(&directory).unwrap();
    let out = directory.join("out");
    let built = prepare(&updates, &out, &mut get).unwrap();
    assert_eq!(built, [out.join("core"), out.join("extensions")]);
    let read = |path: &str| fs::read_to_string(out.join(path)).unwrap();
    assert_eq!(read("core/components.txt"), "core wordpress 7.1.3 7.1.5\n");
    assert_eq!(
        read("extensions/components.txt"),
        "plugin akismet 5.7.1 5.7.2\ntheme twentytwentyfour 1.5 1.6\n"
    );
    let recipe = fs::read(out.join("extensions/recipe.tar")).unwrap();
    let mut archive = tar::Archive::new(recipe.as_slice());
    let mut manifest = Vec::new();
    archive
        .entries()
        .unwrap()
        .map(Result::unwrap)
        .find(|entry| entry.path().unwrap().as_os_str() == "manifest")
        .unwrap()
        .read_to_end(&mut manifest)
        .unwrap();
    assert_eq!(
        read("extensions/recipe_digest"),
        format!("{}\n", hash_bytes(&manifest))
    );
    // Only the recipes and the two files stay; the downloads go.
    let mut names: Vec<String> = fs::read_dir(out.join("core"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["components.txt", "recipe.tar", "recipe_digest"]);
    // The output folder must be new.
    assert_eq!(
        prepare(&updates, &out, &mut get).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    fs::remove_dir_all(directory).unwrap();
}
