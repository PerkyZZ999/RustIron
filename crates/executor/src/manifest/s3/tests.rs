use super::*;

const NS: &str = r#" xmlns="http://s3.amazonaws.com/doc/2006-03-01/""#;
const DECL: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";

fn doc(body: &str) -> Element {
    parse(body.as_bytes()).unwrap_or_else(|| panic!("{body}"))
}

fn versioning(status: &str) -> String {
    format!(
        "{DECL}<VersioningConfiguration{NS}><Status>{status}</Status></VersioningConfiguration>"
    )
}

fn lock(mode: &str, period: &str) -> String {
    format!(
        "{DECL}<ObjectLockConfiguration{NS}><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>{mode}</Mode>{period}</DefaultRetention></Rule></ObjectLockConfiguration>"
    )
}

#[test]
fn the_argv_carries_no_secret_and_reads_the_config_first() {
    let args = curl_arguments("/proc/self/fd/7", "/proc/self/fd/5", "lab-east-2").unwrap();
    assert_eq!(&args[..3], ["-q", "-K", "/proc/self/fd/7"]);
    for pair in [
        ["--cacert", "/proc/self/fd/5"],
        ["--aws-sigv4", "aws:amz:lab-east-2:s3"],
        ["--proto", "=https"],
        ["--max-redirs", "0"],
        ["--max-time", "15"],
    ] {
        assert!(args.windows(2).any(|w| w == pair), "{pair:?}");
    }
    let config = curl_config(
        "SYNTHETIC_W334",
        "synthetic+secret/=",
        &["https://198.51.100.23/b?versioning".to_owned()],
    )
    .unwrap();
    assert_eq!(
        config,
        "user = \"SYNTHETIC_W334:synthetic+secret/=\"\nurl = \"https://198.51.100.23/b?versioning\"\n"
    );
    for arg in &args {
        assert!(!arg.contains("SYNTHETIC_W334") && !arg.contains("synthetic+secret"));
        assert!(!arg.starts_with("http"), "no URL in argv: {arg}");
    }
    assert!(
        !args
            .iter()
            .any(|arg| arg == "-u" || arg == "--user" || arg == "-H")
    );
    for region in ["", "US-EAST-1", "a b", "x\"y", "r:1"] {
        assert_eq!(curl_arguments("c", "a", region), None, "{region}");
    }
}

#[test]
fn the_config_refuses_values_that_escape_quoting() {
    let url = ["https://198.51.100.23/b?versioning".to_owned()];
    assert_eq!(curl_config("A\"", "S", &url), None);
    assert_eq!(curl_config("A", "S\\", &url), None);
    assert_eq!(curl_config("A", "S\nurl = x", &url), None);
    assert_eq!(curl_config("A:B", "S", &url), None);
    assert_eq!(curl_config("", "S", &url), None);
    assert_eq!(curl_config("A", "S", &[]), None);
    for bad in [
        "http://198.51.100.23/b",
        "https://198.51.100.23/b\"",
        "https://198.51.100.23/b c",
        "https://198.51.100.23/b\n",
        "file:///etc/passwd",
    ] {
        assert_eq!(curl_config("A", "S", &[bad.to_owned()]), None, "{bad}");
    }
}

#[test]
fn urls_are_path_style_on_the_enrolled_endpoint() {
    let bucket = Bucket {
        endpoint: "198.51.100.23:443".parse().unwrap(),
        name: "rustiron-store",
    };
    assert_eq!(
        bucket.versioning(),
        "https://198.51.100.23/rustiron-store?versioning"
    );
    assert_eq!(
        bucket.object_lock(),
        "https://198.51.100.23/rustiron-store?object-lock"
    );
    assert_eq!(
        bucket.object("sites/rs_a/snapshots/ab"),
        "https://198.51.100.23/rustiron-store/sites/rs_a/snapshots/ab"
    );
    assert_eq!(
        bucket.list("sites/rs_a/index/", Some("sites/rs_a/index/00")),
        "https://198.51.100.23/rustiron-store?list-type=2&max-keys=1000&prefix=sites%2Frs_a%2Findex%2F&start-after=sites%2Frs_a%2Findex%2F00"
    );
    let other = Bucket {
        endpoint: "198.51.100.23:8443".parse().unwrap(),
        name: "b",
    };
    assert_eq!(
        other.versioning(),
        "https://198.51.100.23:8443/b?versioning"
    );
    assert!(url_ok(&bucket.list("sites/rs_a/index/", None)));
}

#[test]
fn versioning_passes_only_enabled() {
    assert!(versioning_enabled(&doc(&versioning("Enabled"))));
    assert!(versioning_enabled(&doc(
        "<VersioningConfiguration><Status>Enabled</Status><MfaDelete>Disabled</MfaDelete></VersioningConfiguration>"
    )));
    assert!(!versioning_enabled(&doc(&versioning("Suspended"))));
    assert!(!versioning_enabled(&doc(&versioning(" Enabled"))));
    assert!(!versioning_enabled(&doc(&format!(
        "<VersioningConfiguration{NS}/>"
    ))));
    assert!(!versioning_enabled(&doc(&format!(
        "<VersioningConfiguration{NS}><Status>Enabled</Status><ExcludeFolders>true</ExcludeFolders></VersioningConfiguration>"
    ))));
    assert!(!versioning_enabled(&doc(&format!(
        "<VersioningConfiguration{NS}><Status>Enabled</Status><Status>Enabled</Status></VersioningConfiguration>"
    ))));
    assert!(!versioning_enabled(&doc(
        "<Error><Code>AccessDenied</Code></Error>"
    )));
}

#[test]
fn only_a_long_enough_compliance_default_passes() {
    let ok = lock("COMPLIANCE", "<Days>30</Days>");
    assert_eq!(default_retention_days(&doc(&ok)), Some(30));
    assert_eq!(
        default_retention_days(&doc(&lock("COMPLIANCE", "<Years>1</Years>"))),
        Some(365)
    );
    for bad in [
        lock("GOVERNANCE", "<Days>30</Days>"),
        lock("COMPLIANCE", "<Days>30</Days><Years>1</Years>"),
        lock("COMPLIANCE", ""),
        lock("COMPLIANCE", "<Days>0</Days>"),
        lock("COMPLIANCE", "<Days>-3</Days>"),
        lock("COMPLIANCE", "<Days>1234567</Days>"),
        lock("COMPLIANCE", "<Days>30</Days><Extra/>"),
        ok.replace("<ObjectLockEnabled>Enabled", "<ObjectLockEnabled>Disabled"),
        // W226: root cleared the default rule.
        format!(
            "<ObjectLockConfiguration{NS}><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>"
        ),
    ] {
        assert_eq!(default_retention_days(&doc(&bad)), None, "{bad}");
    }
    let versioned = doc(&versioning("Enabled"));
    assert!(bucket_passes(&versioned, &doc(&ok), 30));
    assert!(
        !bucket_passes(&versioned, &doc(&ok), 31),
        "short of the enrolled retention"
    );
    assert!(bucket_passes(
        &versioned,
        &doc(&lock("COMPLIANCE", "<Days>90</Days>")),
        31
    ));
    assert!(
        !bucket_passes(&versioned, &doc(&lock("COMPLIANCE", "<Days>6</Days>")), 1),
        "never under the floor"
    );
    assert!(!bucket_passes(
        &doc(&versioning("Suspended")),
        &doc(&ok),
        30
    ));
}

#[test]
fn the_reader_refuses_unknown_and_garbled_shapes() {
    for bad in [
        "",
        "<",
        "Enabled",
        "<A>",
        "<A></B>",
        "<A>x</A><A>y</A>",
        "<A>x<B>y</B></A>",
        "<A><!-- c --></A>",
        "<A><![CDATA[x]]></A>",
        "<!DOCTYPE A [<!ENTITY e \"x\">]><A>&e;</A>",
        "<A>&e;</A>",
        "<A>&#65;</A>",
        "<A>a > b</A>",
        "<A b=\"c\"/>",
        "<A xmlns=\"urn:other\"/>",
        "<A><B xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"/></A>",
        "<A>\u{1}</A>",
        "\u{feff}<A/>",
        "<?xml version=\"1.0\"?><?pi x?><A/>",
    ] {
        assert_eq!(parse(bad.as_bytes()), None, "{bad:?}");
    }
    assert_eq!(parse(b"<A>\xff</A>"), None);
    let deep = "<A>".repeat(MAX_DEPTH + 2) + &"</A>".repeat(MAX_DEPTH + 2);
    assert_eq!(parse(deep.as_bytes()), None);
    let wide = format!("<A>{}</A>", "<B/>".repeat(MAX_ELEMENTS));
    assert_eq!(parse(wide.as_bytes()), None);
    assert_eq!(doc("<A>a &amp; b</A>").text, "a & b");
    assert_eq!(doc("<A>\n <B/>\n</A >").children.len(), 1);
}

/// W342: Go's `encoding/xml`, which MinIO uses for its responses,
/// writes `"` and `'` in text as `&#34;` and `&#39;`. Every MinIO
/// listing entry has a quoted `ETag`, so a reader that refuses these two
/// references refuses every non-empty MinIO listing page.
#[test]
fn the_reader_reads_the_two_go_quote_references() {
    assert_eq!(doc("<A>&#34;x&#39;</A>").text, "\"x'");
    for bad in [
        "<A>&#65;</A>",
        "<A>&#x22;</A>",
        "<A>&#034;</A>",
        "<A>&#34</A>",
        "<A>&#9;</A>",
    ] {
        assert_eq!(parse(bad.as_bytes()), None, "{bad:?}");
    }
    let prefix = "sites/rs_a/index/";
    let key = format!("{prefix}{}", "a".repeat(64));
    let minio =
        listing(&[(&key, "2026-11-12T15:00:00.000Z")], false, None).replace("&quot;", "&#34;");
    assert!(minio.contains("<ETag>&#34;x&#34;</ETag>"));
    assert!(list_page(&doc(&minio), "b", prefix, None).is_some());
}

/// W345: a `ListObjectsV2` page byte for byte as the W344 MinIO lab
/// store returned it to the lock worker's request.
#[test]
fn a_captured_minio_listing_page_parses() {
    let body = concat!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
        "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
        "<Name>rustiron-lab-tls</Name><Prefix>sites/rs_w344a/index/</Prefix>",
        "<KeyCount>1</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>false</IsTruncated>",
        "<Contents><Key>sites/rs_w344a/index/",
        "24e83336839225431db3958a81cac9468a0da28d4869a5fa2bcbde8d07a22cf4</Key>",
        "<LastModified>2026-11-12T19:47:47.407Z</LastModified>",
        "<ETag>&#34;4721e08151531c55a5ef8da5376d748e&#34;</ETag><Size>507</Size>",
        "<StorageClass>STANDARD</StorageClass></Contents></ListBucketResult>",
    );
    let page = list_page(
        &doc(body),
        "rustiron-lab-tls",
        "sites/rs_w344a/index/",
        None,
    )
    .unwrap();
    assert_eq!(
        page.entries,
        [(
            "24e83336839225431db3958a81cac9468a0da28d4869a5fa2bcbde8d07a22cf4".to_owned(),
            1_794_512_867
        )]
    );
    assert!(!page.truncated);
}

#[test]
fn a_batch_needs_every_document_and_a_200_marker_each() {
    let one = versioning("Enabled");
    let two = lock("COMPLIANCE", "<Days>30</Days>");
    let output = format!("{one}\n200\n{two}\n200\n");
    let documents = batch(output.as_bytes(), 2).unwrap();
    assert!(versioning_enabled(&documents[0]));
    assert_eq!(default_retention_days(&documents[1]), Some(30));
    for bad in [
        format!("{one}\n200\n"),
        format!("{one}\n200\n{two}\n403\n"),
        format!("{one}\n200\n\n403\n"),
        format!("{one}\n200\n{two}\n200\nextra"),
        format!("{one}200\n{two}\n200\n{two}\n200\n"),
        format!("{one}\n301\n{two}\n200\n"),
    ] {
        assert_eq!(batch(bad.as_bytes(), 2), None, "{bad:?}");
    }
    let oversized = vec![b' '; MAX_CURL_OUTPUT + 1];
    assert_eq!(batch(&oversized, 0), None);
}

#[test]
fn timestamps_follow_rfc_3339() {
    assert_eq!(timestamp("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(timestamp("2026-11-12T15:00:00.000Z"), Some(1_794_495_600));
    assert_eq!(
        timestamp("2026-11-12T10:00:00.123456789-05:00"),
        Some(1_794_495_600)
    );
    assert_eq!(timestamp("2024-02-29T00:00:00+00:00"), Some(1_709_164_800));
    for bad in [
        "2026-11-12 15:00:00Z",
        "2026-11-12T15:00:00",
        "2026-13-12T15:00:00Z",
        "2026-02-29T15:00:00Z",
        "2026-11-12T24:00:00Z",
        "2026-11-12T15:00:00.Z",
        "2026-11-12T15:00:00.1234567890Z",
        "2026-11-12T15:00:00+0500",
        "1969-12-31T23:59:59Z",
        "+026-11-12T15:00:00Z",
        "2026-11-12T15:00:00Zjunk",
    ] {
        assert_eq!(timestamp(bad), None, "{bad}");
    }
}

#[test]
fn retention_must_be_compliance_and_cover_the_enrolled_days() {
    let started = timestamp("2026-11-12T15:00:00Z").unwrap();
    let retention = |mode: &str, until: &str| {
        doc(&format!(
            "<Retention{NS}><Mode>{mode}</Mode><RetainUntilDate>{until}</RetainUntilDate></Retention>"
        ))
    };
    let until = compliance_until(&retention("COMPLIANCE", "2026-12-12T15:01:00.000Z")).unwrap();
    assert!(retention_covers(until, started, 30));
    assert!(!retention_covers(until, started, 31));
    // Within the SigV4 clock bound.
    let early = compliance_until(&retention("COMPLIANCE", "2026-12-12T14:46:00Z")).unwrap();
    assert!(retention_covers(early, started, 30));
    let short = compliance_until(&retention("COMPLIANCE", "2026-12-12T14:44:59Z")).unwrap();
    assert!(!retention_covers(short, started, 30));
    assert_eq!(
        compliance_until(&retention("GOVERNANCE", "2027-12-12T00:00:00Z")),
        None
    );
    assert_eq!(compliance_until(&retention("COMPLIANCE", "never")), None);
    assert_eq!(
        compliance_until(&doc(&format!(
            "<Retention{NS}><Mode>COMPLIANCE</Mode></Retention>"
        ))),
        None,
        "missing date"
    );
    assert_eq!(
        compliance_until(&doc(&format!(
            "<Retention{NS}><RetainUntilDate>2027-01-01T00:00:00Z</RetainUntilDate></Retention>"
        ))),
        None,
        "missing mode"
    );
    assert_eq!(
        compliance_until(&doc(
            "<Error><Code>NoSuchObjectLockConfiguration</Code></Error>"
        )),
        None
    );
}

fn listing(entries: &[(&str, &str)], truncated: bool, after: Option<&str>) -> String {
    let contents: String = entries
            .iter()
            .map(|(key, modified)| {
                format!(
                    "<Contents><Key>{key}</Key><LastModified>{modified}</LastModified><ETag>&quot;x&quot;</ETag><Size>10</Size><Owner><ID>o</ID><DisplayName>o</DisplayName></Owner><StorageClass>STANDARD</StorageClass></Contents>"
                )
            })
            .collect();
    let after = after
        .map(|a| format!("<StartAfter>{a}</StartAfter>"))
        .unwrap_or_default();
    format!(
        "{DECL}<ListBucketResult{NS}><Name>b</Name><Prefix>sites/rs_a/index/</Prefix>{after}<KeyCount>{}</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>{truncated}</IsTruncated>{contents}</ListBucketResult>",
        entries.len()
    )
}

#[test]
fn listing_pages_hold_only_index_ids_in_order() {
    let prefix = "sites/rs_a/index/";
    let a = format!("{prefix}{}", "a".repeat(64));
    let b = format!("{prefix}{}", "b".repeat(64));
    let page = list_page(
        &doc(&listing(
            &[(&a, "2026-11-12T15:00:00Z"), (&b, "2026-11-12T16:00:00.5Z")],
            false,
            None,
        )),
        "b",
        prefix,
        None,
    )
    .unwrap();
    assert_eq!(
        page,
        Page {
            entries: vec![
                ("a".repeat(64), 1_794_495_600),
                ("b".repeat(64), 1_794_499_200)
            ],
            truncated: false
        }
    );
    let next = list_page(
        &doc(&listing(&[(&b, "2026-11-12T16:00:00Z")], true, Some(&a))),
        "b",
        prefix,
        Some(&a),
    );
    assert!(next.is_some_and(|page| page.truncated));
    let other = format!("sites/rs_b/index/{}", "c".repeat(64));
    let short = format!("{prefix}{}", "c".repeat(63));
    for (body, after) in [
        (
            listing(
                &[(&b, "2026-11-12T15:00:00Z"), (&a, "2026-11-12T15:00:00Z")],
                false,
                None,
            ),
            None,
        ),
        (
            listing(&[(&a, "2026-11-12T15:00:00Z")], false, None),
            Some(a.as_str()),
        ),
        (
            listing(&[(&other, "2026-11-12T15:00:00Z")], false, None),
            None,
        ),
        (
            listing(&[(&short, "2026-11-12T15:00:00Z")], false, None),
            None,
        ),
        (listing(&[(&a, "yesterday")], false, None), None),
        (listing(&[], true, None), None),
        (
            listing(&[(&a, "2026-11-12T15:00:00Z")], false, None)
                .replace("<KeyCount>1", "<KeyCount>2"),
            None,
        ),
        (
            listing(&[], false, None).replace("<Name>b", "<Name>c"),
            None,
        ),
        (
            listing(&[], false, None).replace("<MaxKeys>1000", "<MaxKeys>5"),
            None,
        ),
        (
            listing(&[], false, None).replace(
                "</ListBucketResult>",
                "<CommonPrefixes><Prefix>p</Prefix></CommonPrefixes></ListBucketResult>",
            ),
            None,
        ),
        (
            listing(&[(&a, "2026-11-12T15:00:00Z")], false, None)
                .replace("<Size>", "<UserMetadata/><Size>"),
            None,
        ),
        (
            listing(&[], false, None).replace("<IsTruncated>false", "<IsTruncated>no"),
            None,
        ),
    ] {
        assert_eq!(list_page(&doc(&body), "b", prefix, after), None, "{body}");
    }
}

#[test]
fn a_recent_index_already_present_before_capture_is_not_a_write() {
    let old = "1".repeat(64);
    let new = "2".repeat(64);
    let before = BTreeSet::from([old.clone()]);
    let after = BTreeSet::from([old, new.clone()]);
    assert_eq!(written_index_ids(&before, &after, true), Some(vec![new]));
    assert_eq!(written_index_ids(&before, &before, false), Some(vec![]));
    assert_eq!(written_index_ids(&before, &before, true), None);
    assert_eq!(written_index_ids(&before, &after, false), None);
    assert_eq!(written_index_ids(&after, &before, true), None);
}

#[test]
fn the_capture_wrote_its_snapshot_new_indexes_and_their_packs() {
    let snapshot = "d".repeat(64);
    let listing = format!(
        r#"[{{"id":"{snapshot}","short_id":"dddddddd","time":"2026-11-12T10:00:00.5-05:00","tree":"{0}","paths":["/srv"],"tags":["rustiron-op-op_a"],"summary":{{"backup_start":"2026-11-12T15:00:01Z","backup_end":"2026-11-12T15:01:00Z"}}}}]"#,
        "e".repeat(64)
    );
    let (id, started) = tagged_snapshot(listing.as_bytes()).unwrap();
    assert_eq!((id.as_str(), started), (snapshot.as_str(), 1_794_495_600));
    let earlier = listing.replace("15:00:01Z", "14:59:00Z");
    assert_eq!(
        tagged_snapshot(earlier.as_bytes()).map(|(_, start)| start),
        Some(1_794_495_540),
        "the earlier of time and backup_start"
    );
    assert_eq!(tagged_snapshot(b"[]"), None);
    assert_eq!(
        tagged_snapshot(format!("[{0},{0}]", &listing[1..listing.len() - 1]).as_bytes()),
        None
    );
    for bad in [
        listing.replace("\"time\"", "\"when\""),
        listing.replace("\"backup_start\"", "\"start\""),
        listing.replace("\"summary\"", "\"other\""),
        listing.replace(&snapshot, &"D".repeat(64)),
    ] {
        assert_eq!(tagged_snapshot(bad.as_bytes()), None, "{bad}");
    }

    let before = BTreeSet::from(["1".repeat(64)]);
    let after = BTreeSet::from(["1".repeat(64), "2".repeat(64), "3".repeat(64)]);
    let indexes = written_index_ids(&before, &after, true).unwrap();
    assert_eq!(indexes, ["2".repeat(64), "3".repeat(64)]);

    let mut packs = BTreeSet::new();
    let index = format!(
        r#"{{"supersedes":null,"packs":[{{"id":"{0}","blobs":[{{"id":"{1}","type":"data","offset":0,"length":10,"uncompressed_length":20}}]}},{{"id":"{2}","blobs":[]}}]}}"#,
        "a".repeat(64),
        "f".repeat(64),
        "b".repeat(64)
    );
    assert!(index_packs(index.as_bytes(), &mut packs).is_some());
    assert!(
        index_packs(
            format!(r#"{{"packs":[{{"id":"{}","blobs":[]}}]}}"#, "a".repeat(64)).as_bytes(),
            &mut packs
        )
        .is_some()
    );
    assert_eq!(packs.len(), 2, "a pack listed twice is read once");
    for bad in [
        r#"{"packs":[{"id":"short","blobs":[]}]}"#.to_owned(),
        r#"{"packs":[{"id":"x"}]}"#.to_owned(),
        r#"{"packs":[],"extra":1}"#.to_owned(),
        r"[]".to_owned(),
    ] {
        assert_eq!(
            index_packs(bad.as_bytes(), &mut BTreeSet::new()),
            None,
            "{bad}"
        );
    }

    let objects = written_objects("sites/rs_a", &snapshot, &indexes, &packs).unwrap();
    let kinds: Vec<&str> = objects.iter().map(|object| object.kind).collect();
    assert_eq!(kinds, ["snapshot", "index", "index", "pack", "pack"]);
    assert_eq!(objects[3].id, "a".repeat(64));
    let keys: Vec<String> = objects.into_iter().map(|object| object.key).collect();
    assert_eq!(
        keys,
        [
            format!("sites/rs_a/snapshots/{snapshot}"),
            format!("sites/rs_a/index/{}", "2".repeat(64)),
            format!("sites/rs_a/index/{}", "3".repeat(64)),
            format!("sites/rs_a/data/aa/{}", "a".repeat(64)),
            format!("sites/rs_a/data/bb/{}", "b".repeat(64)),
        ]
    );
    let many: BTreeSet<String> = (0..MAX_OBJECTS).map(|n| format!("{n:064x}")).collect();
    assert_eq!(written_objects("sites/rs_a", &snapshot, &[], &many), None);
}

/// W391: the HEAD batch writes no body to stdout. Each transfer's output
/// goes to `/dev/null`, and one write-out line carries the status and
/// the three headers.
#[test]
fn the_head_batch_reads_three_headers_and_keeps_secrets_out_of_argv() {
    let args = curl_head_arguments("/proc/self/fd/7", "/proc/self/fd/5", "lab-east-2").unwrap();
    assert_eq!(&args[..3], ["-q", "-K", "/proc/self/fd/7"]);
    assert!(args.iter().any(|arg| arg == "--head"));
    assert!(args.windows(2).any(|w| w
            == [
                "--write-out",
                "%{response_code} %header{x-amz-version-id} %header{x-amz-object-lock-mode} %header{x-amz-object-lock-retain-until-date}\\n"
            ]));
    assert!(args.windows(2).any(|w| w == ["--proto", "=https"]));
    let urls = [
        "https://198.51.100.23/b/sites/rs_a/snapshots/ab".to_owned(),
        "https://198.51.100.23/b/sites/rs_a/index/cd".to_owned(),
    ];
    assert_eq!(
        curl_head_config("SYNTHETIC_W391", "synthetic+secret/=", &urls).unwrap(),
        "user = \"SYNTHETIC_W391:synthetic+secret/=\"\nurl = \"https://198.51.100.23/b/sites/rs_a/snapshots/ab\"\noutput = \"/dev/null\"\nurl = \"https://198.51.100.23/b/sites/rs_a/index/cd\"\noutput = \"/dev/null\"\n"
    );
    for arg in &args {
        assert!(!arg.contains("SYNTHETIC_W391") && !arg.starts_with("http"));
    }
    assert_eq!(curl_head_config("A\"", "S", &urls), None);
    assert_eq!(curl_head_config("A", "S", &[]), None);
    assert_eq!(curl_head_arguments("c", "a", "A B"), None);
}

/// W403 F1: curl checks `--max-filesize` against the Content-Length of a
/// HEAD answer and exits 63 for an object over the limit, so a capture
/// with a 16 MiB restic pack could never pass the lock read-back. The
/// HEAD batch reads no body; only the GET batch keeps the size limit.
#[test]
fn the_head_batch_has_no_body_size_limit_and_the_get_batch_keeps_it() {
    let head = curl_head_arguments("/proc/self/fd/7", "/proc/self/fd/5", "us-east-1").unwrap();
    assert!(!head.iter().any(|arg| arg == "--max-filesize"));
    let get = curl_arguments("/proc/self/fd/7", "/proc/self/fd/5", "us-east-1").unwrap();
    assert!(get.windows(2).any(|w| w == ["--max-filesize", "1048576"]));
}

/// W391: one complete line per object, in order, each HTTP 200 with a
/// version ID, COMPLIANCE and an RFC 3339 retain-until time.
#[test]
fn head_reads_need_one_complete_line_per_object() {
    let good = b"200 76b01aea-db7c-4b38-b41d-3c031085d108 COMPLIANCE 2026-12-13T17:42:56.054Z\n200 v2 COMPLIANCE 2026-12-13T17:42:57Z\n";
    let reads = head_batch(good, 2).unwrap();
    assert_eq!(reads[0].version, "76b01aea-db7c-4b38-b41d-3c031085d108");
    assert_eq!(reads[0].until, 1_797_183_776);
    assert_eq!(reads[1].version, "v2");
    assert_eq!(head_batch(good, 1), None, "count must match");
    assert_eq!(head_batch(good, 3), None, "count must match");
    for bad in [
        &b"404   \n"[..],
        b"200  COMPLIANCE 2026-12-13T17:42:56Z\n",
        b"200 null COMPLIANCE 2026-12-13T17:42:56Z\n",
        b"200 v1 GOVERNANCE 2026-12-13T17:42:56Z\n",
        b"200 v1 COMPLIANCE never\n",
        b"200 v1 COMPLIANCE 2026-12-13T17:42:56Z",
        b"200 v1 COMPLIANCE 2026-12-13T17:42:56Z extra\n",
        b"200 v+1 COMPLIANCE 2026-12-13T17:42:56Z\n",
        b"200  v1 COMPLIANCE 2026-12-13T17:42:56Z\n",
    ] {
        assert_eq!(head_batch(bad, 1), None, "{}", String::from_utf8_lossy(bad));
    }
    assert!(version_ok(&"v".repeat(128)));
    assert!(!version_ok(&"v".repeat(129)));
    assert!(!version_ok(""));
}

#[test]
fn the_pinned_retention_url_names_the_version() {
    let bucket = Bucket {
        endpoint: "198.51.100.23:9443".parse().unwrap(),
        name: "b",
    };
    let url = bucket.retention_version(
        "sites/rs_a/snapshots/ab",
        "76b01aea-db7c-4b38-b41d-3c031085d108",
    );
    assert_eq!(
        url,
        "https://198.51.100.23:9443/b/sites/rs_a/snapshots/ab?retention&versionId=76b01aea-db7c-4b38-b41d-3c031085d108"
    );
    assert!(url_ok(&url));
}

/// W391: the closed lines the `lock` worker prints for the runner.
#[test]
fn lock_lines_are_closed() {
    assert_eq!(bucket_line(30), "bucket Enabled COMPLIANCE 30\n");
    assert_eq!(
        object_line("pack", &"a".repeat(64), "v2", 1_797_183_776),
        format!("object pack {} v2 COMPLIANCE 1797183776\n", "a".repeat(64))
    );
}
