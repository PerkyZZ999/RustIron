//! W852 (item 79): the unit tests of `host`.

/// W239: a real chronyd 4.x `tracking` reply captured on the lab VM
/// (seq 3150400132); `chronyc tracking` printed 0.000206884 s slow.
const TRACKING: &str = "06020000002100050000000000000000bbc74a840000000000000000179f10c2179f10c20000000000000000000000000001000000030000000000006aeb4c2d3a98c6c6ead8ef36ed74de89f2a91eed0b59188ef71ca552fcf37912f8823bc4f280c08c1a810e5a";

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn chrony_tracking_reply_gives_the_chronyc_offset() {
    let reply = unhex(TRACKING);
    assert_eq!(parse_tracking_reply(&reply, 3_150_400_132), Some(-207));
    // Wrong sequence, failure status, wrong reply code, truncated: unknown.
    assert_eq!(parse_tracking_reply(&reply, 1), None);
    let mut bad = reply.clone();
    bad[9] = 1; // status (bytes 8..10)
    assert_eq!(parse_tracking_reply(&bad, 3_150_400_132), None);
    let mut bad = reply.clone();
    bad[7] = 4; // reply code (bytes 6..8)
    assert_eq!(parse_tracking_reply(&bad, 3_150_400_132), None);
    assert_eq!(parse_tracking_reply(&reply[..71], 3_150_400_132), None);
}

#[test]
fn chrony_float_decodes_sign_and_exponent() {
    assert_eq!(chrony_float(0), 0.0);
    // coefficient 1, exponent 25 -> 1.0; coefficient -1 -> -1.0
    assert_eq!(chrony_float(25 << 25 | 1), 1.0);
    assert_eq!(chrony_float(25 << 25 | ((1 << 25) - 1)), -1.0);
    // exponent -1 (two's complement in 7 bits) -> 2^-26
    assert_eq!(chrony_float(0x7f << 25 | 1), 2f64.powi(-26));
}

#[test]
fn tracking_request_is_padded_to_the_reply_length() {
    let request = tracking_request(7);
    assert_eq!(request.len(), 108);
    assert_eq!(&request[..6], &[6, 1, 0, 0, 0, 33]);
    assert_eq!(&request[8..12], &7u32.to_be_bytes());
    assert!(request[20..].iter().all(|b| *b == 0));
}
use super::*;

#[test]
fn counters_parse_and_bad_input_is_unknown() {
    let meminfo = "MemTotal:        3800000 kB\nMemAvailable:    1900000 kB\n";
    assert_eq!(meminfo_bytes(meminfo, "MemTotal:"), Some(3_891_200_000));
    assert_eq!(meminfo_bytes(meminfo, "SwapTotal:"), None);
    assert_eq!(meminfo_bytes("MemTotal: lots kB", "MemTotal:"), None);
    assert_eq!(
        loadavg("0.52 0.40 0.31 1/250 999"),
        Some([0.52, 0.40, 0.31])
    );
    assert_eq!(loadavg("0.52"), None);
    assert_eq!(
        os_field("NAME=\"AlmaLinux\"\nVERSION_ID=\"10.0\"\n", "VERSION_ID").as_deref(),
        Some("10.0")
    );
    assert_eq!(os_field("NAME_EXTRA=x\n", "NAME"), None);
    assert_eq!(used_percent(Some(8), Some(6)), Some(25));
    assert_eq!(used_percent(Some(8), Some(8)), Some(0));
    assert_eq!(used_percent(Some(0), Some(0)), None);
    assert_eq!(parse_ntp_synchronized("yes\n"), Some(true));
    assert_eq!(parse_ntp_synchronized("no"), Some(false));
    assert_eq!(parse_ntp_synchronized("YES"), None);
    assert_eq!(parse_ntp_synchronized(""), None);
    assert_eq!(parse_http_status(b"HTTP/1.0 200 OK\r\n"), Some(200));
    assert_eq!(parse_http_status(b"HTTP/1.1 404 Not Found"), Some(404));
    assert_eq!(parse_http_status(b"HTTP/1.0 99"), None);
    assert_eq!(parse_http_status(b"not http"), None);
    let (units, truncated) = parse_failed_units(
        "rustiron-observe-local.service loaded failed failed observation\nnot a unit\n",
    );
    assert_eq!(units, vec!["rustiron-observe-local.service".to_owned()]);
    assert!(!truncated);
    assert_eq!(parse_failed_units("").0, Vec::<String>::new());
    let many = (0..33)
        .map(|index| format!("unit-{index}.service loaded failed failed x\n"))
        .collect::<String>();
    let (capped, over) = parse_failed_units(&many);
    assert_eq!(capped.len(), 32);
    assert!(over);
    assert_eq!(
        parse_ols_hosts(
            "virtualHost site_a {\n}\nlistener G0 {\n map site_a site-a.example.test\n map rs_blog13 blog13.example.test extra\n map bad ..\n"
        ),
        vec!["site-a.example.test".to_owned()]
    );
    assert_eq!(systemd_unix("@1793228407"), Some(1_793_228_407));
    assert_eq!(systemd_unix("1793228407000000"), Some(1_793_228_407));
    assert_eq!(systemd_unix("n/a"), None);
    assert_eq!(systemd_unix("0"), None);
    assert_eq!(systemd_unix(""), None);
    assert_eq!(
        parse_busctl_usec("t 1793161503887071\n"),
        Some(1_793_161_503)
    );
    assert_eq!(parse_busctl_usec("t 0"), None);
    assert_eq!(parse_busctl_usec("s no"), None);
    let policy = parse_sshd_effective(
        "port 22\npermitrootlogin without-password\npasswordauthentication no\npubkeyauthentication yes\nkbdinteractiveauthentication no\n",
    );
    assert_eq!(policy["readable"], true);
    assert_eq!(policy["permit_root_login"], "without-password");
    assert_eq!(policy["password_authentication"], "no");
    assert_eq!(policy["pubkey_authentication"], "yes");
    assert_eq!(policy["kbd_interactive_authentication"], "no");
    assert_eq!(parse_sshd_effective("port 22\n")["readable"], false);
    assert!(
        parse_sshd_effective("passwordauthentication bad/value")["password_authentication"]
            .is_null()
    );
    let table = "sl local_address rem_address st\n  0: 0100007F:01BB 00000000:0000 0A 0\n  1: 0100007F:1F9A 00000000:0000 0A 0\n  2: 0100007F:01BB 00000000:0000 01 0\n";
    assert_eq!(count_listeners(table, 443), 1);
    assert_eq!(count_listeners(table, 8090), 1);
    assert_eq!(count_listeners(table, 80), 0);
    // W569 (W558-F1): the W558 MariaDB on 0.0.0.0 and [::] is exposed;
    // 127.0.0.1, ::1, and ::ffff:127.0.0.1 are loopback.
    let v4 = "sl local_address rem_address st\n  0: 00000000:0CEA 00000000:0000 0A 0\n  1: 0100007F:0CEA 00000000:0000 0A 0\n  2: 1600A8C0:0CEA 0100A8C0:D2F0 01 0\n";
    let v6 = "sl local_address rem_address st\n  0: 00000000000000000000000000000000:0CEA 00000000000000000000000000000000:0000 0A 0\n  1: 00000000000000000000000001000000:0CEA 00000000000000000000000000000000:0000 0A 0\n  2: 0000000000000000FFFF00000100007F:0CEA 00000000000000000000000000000000:0000 0A 0\n";
    assert_eq!(count_exposed_listeners(v4, 3306), 1);
    assert_eq!(count_exposed_listeners(v6, 3306), 1);
    assert_eq!(count_exposed_listeners(v4, 443), 0);
    assert!(loopback_hex("0100007F") && loopback_hex("0200007F"));
    assert!(!loopback_hex("00000000") && !loopback_hex("1600A8C0"));
    let firewall = parse_firewall("running\n", "public", "cockpit dhcpv6-client ssh");
    assert_eq!(firewall["readable"], true);
    assert_eq!(firewall["state"], "running");
    assert_eq!(firewall["default_zone"], "public");
    assert_eq!(
        firewall["services"],
        json!(["cockpit", "dhcpv6-client", "ssh"])
    );
    assert_eq!(parse_firewall("nope", "public", "ssh")["readable"], false);
    assert_eq!(
        parse_firewall("running", "bad/zone", "ssh")["readable"],
        false
    );
    assert_eq!(database_ping(true, true)["ping"], "responding");
    assert_eq!(database_ping(true, false)["ping"], "not_responding");
    assert_eq!(database_ping(false, false)["ping"], "unknown");
    assert_eq!(
        version_after("LiteSpeed/1.9.3 Open\n", "LiteSpeed/").as_deref(),
        Some("1.9.3")
    );
    assert_eq!(
        version_after(
            "mariadb  Ver 15.1 Distrib 10.11.18-MariaDB, for Linux\n",
            "Distrib "
        )
        .as_deref(),
        Some("10.11.18")
    );
    assert_eq!(
        version_after("PHP 8.4.27 (litespeed)\n", "PHP ").as_deref(),
        Some("8.4.27")
    );
    assert_eq!(
        version_after("v2.10.2 h1:abc123\n", "v").as_deref(),
        Some("2.10.2")
    );
    assert_eq!(
        version_after("postgres (PostgreSQL) 18.7\n", "postgres (PostgreSQL) ").as_deref(),
        Some("18.7")
    );
    assert_eq!(version_after("PHP ..1\n", "PHP "), None);
    assert_eq!(
        parse_selinux_context("system_u:system_r:unconfined_service_t:s0\0").as_deref(),
        Some("system_u:system_r:unconfined_service_t:s0")
    );
    assert_eq!(
        parse_selinux_context("system_u:system_r:rustiron_php_t:s0:c201").as_deref(),
        Some("system_u:system_r:rustiron_php_t:s0:c201")
    );
    assert_eq!(parse_selinux_context("not a context"), None);
    assert_eq!(parse_selinux_context("user:role:type"), None);
    assert_eq!(parse_selinux_context(""), None);
    assert_eq!(context_for_main_pid(None), None);
    assert_eq!(context_for_main_pid(Some("0")), None);
    assert_eq!(context_for_main_pid(Some("nope")), None);
    assert_eq!(context_for_main_pid(Some("4294967294")), None);
    assert_eq!(
        database_ping(true, true)["socket"],
        "/var/lib/mysql/mysql.sock"
    );
    assert_eq!(inode_counts(100, 40), (Some(100), Some(40)));
    assert_eq!(inode_counts(0, 0), (None, None));
    assert_eq!(inode_counts(10, 11), (None, None));
    let root = disk("/");
    assert!(root.get("inode_total").is_some());
    assert!(root.get("inode_available").is_some());
    if let (Some(total), Some(available)) = (
        root["inode_total"].as_u64(),
        root["inode_available"].as_u64(),
    ) {
        assert!(available <= total);
        assert!(total > 0);
    } else {
        assert!(root["inode_total"].is_null());
        assert!(root["inode_available"].is_null());
    }
    let missing = disk("/no/such/rustiron-disk");
    assert!(missing["inode_total"].is_null());
    assert!(missing["inode_available"].is_null());
    assert!(missing["total_bytes"].is_null());
    let status = json!({
        "schema": STATUS_SCHEMA,
        "observed_at": 100,
        "cpu": { "count": 4, "load": [0.2, 1.0, 0.5] },
        "memory": { "total_bytes": 8, "available_bytes": 6 },
        "disk": { "path": "/", "total_bytes": 40, "available_bytes": 30 },
    });
    assert_eq!(sample(&status)["cpu"], 25);
    assert_eq!(sample(&status)["mem"], 25);
    assert_eq!(sample(&status)["disk"], 25);
}

/// W487-F1: a listener that answers, one that accepts and hangs (a
/// broken PHP pool), and no listener give three different facts.
#[test]
fn the_php_probe_tells_an_answer_a_hang_and_no_listener_apart() {
    use std::net::TcpListener;
    let answering = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = answering.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = answering.accept().unwrap();
        let mut request = [0_u8; 512];
        let _ = stream.read(&mut request);
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nrs_blog1\n")
            .unwrap();
    });
    assert_eq!(
        probe_php(address, "blog1.example.test"),
        Some(Some((200, "rs_blog1\n".to_owned())))
    );
    server.join().unwrap();
    let hanging = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = hanging.local_addr().unwrap();
    let holder = std::thread::spawn(move || {
        let (stream, _) = hanging.accept().unwrap();
        std::thread::sleep(Duration::from_secs(4));
        drop(stream);
    });
    assert_eq!(probe_php(address, "blog1.example.test"), Some(None));
    holder.join().unwrap();
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    assert_eq!(probe_php(closed, "blog1.example.test"), None);
}

/// W578 (W577-F3): served sites are probed first and deleted ones never,
/// whatever their place in the journal; the bound stays 32.
#[test]
fn served_sites_are_probed_first_and_deleted_ones_never() {
    let mut sites: Vec<Value> = (0..30)
        .map(|n| json!({"site_id": format!("gone{n}"), "state": "deleted"}))
        .collect();
    sites.extend((0..10).map(|n| json!({"site_id": format!("q{n}"), "state": "quarantined"})));
    sites.push(json!({"site_id": "ejected1", "state": "succeeded", "ejected": true}));
    sites.push(json!({"site_id": "blog1", "state": "succeeded", "ejected": false}));
    sites.push(json!({"site_id": "adopted1", "state": "adopted"}));
    let order = probe_order(&sites);
    let names: Vec<&str> = order
        .iter()
        .map(|&index| sites[index]["site_id"].as_str().unwrap())
        .collect();
    assert_eq!(&names[..2], ["blog1", "adopted1"]);
    assert_eq!(names.len(), 13);
    assert!(names.iter().all(|name| !name.starts_with("gone")));
    assert!(names.contains(&"ejected1") && names.contains(&"q9"));
    let many: Vec<Value> = (0..40)
        .map(|n| json!({"site_id": format!("s{n}"), "state": "succeeded"}))
        .collect();
    assert_eq!(probe_order(&many), (0..32).collect::<Vec<_>>());
}

/// W575 (D-095): per proxy port, the listeners a connection to
/// 127.0.0.1 reaches (loopback or wildcard) and those beyond loopback;
/// other ports, non-listening sockets, and other sites are ignored.
#[test]
fn proxy_ports_are_read_from_the_listener_tables() {
    let tcp = "  sl  local_address rem_address   st\n\
   0: 0100007F:0C1C 00000000:0000 0A 0\n\
   1: 00000000:0C1D 00000000:0000 0A 0\n\
   2: 0100007F:0C1D 0100007F:9C40 01 0\n\
   3: 0A00020F:0C1E 00000000:0000 0A 0\n";
    let tcp6 = "  sl  local_address\n\
   0: 00000000000000000000000001000000:0C1C 00000000000000000000000000000000:0000 0A 0\n\
   1: 00000000000000000000000000000000:0C1D 00000000000000000000000000000000:0000 0A 0\n";
    let tables = [tcp.to_owned(), tcp6.to_owned()];
    // 3100 on 127.0.0.1 and ::1; 3101 on 0.0.0.0 and :: (an established
    // connection does not count); 3102 only on 10.0.2.15; 3103 nowhere.
    assert_eq!(proxy_listeners(&tables, 3100), (2, 0));
    assert_eq!(proxy_listeners(&tables, 3101), (2, 2));
    assert_eq!(proxy_listeners(&tables, 3102), (0, 1));
    assert_eq!(proxy_listeners(&tables, 3103), (0, 0));
    // W577-F2: 40 other provisions before the proxy site.
    let mut sites: Vec<Value> = (0..40)
        .map(|n| json!({"site_id": format!("old{n}"), "proxy_ports": []}))
        .collect();
    sites.push(json!({"site_id": "ytproxy", "proxy_ports": [3100, 3101, 3103]}));
    sites.push(json!({"site_id": "blog1", "proxy_ports": []}));
    let mut observation = json!({ "sites": sites });
    annotate_proxy_ports(&mut observation, Some(&tables));
    let observation = json!({"sites": [
        observation["sites"][40].clone(),
        observation["sites"][41].clone(),
    ]});
    assert_eq!(
        observation["sites"][0]["proxy"],
        json!([
            {"port": 3100, "listening": 2, "beyond_loopback": 0},
            {"port": 3101, "listening": 2, "beyond_loopback": 2},
            {"port": 3103, "listening": 0, "beyond_loopback": 0},
        ])
    );
    assert!(observation["sites"][1].get("proxy").is_none());
    let mut unread = json!({"sites": [{"site_id": "ytproxy", "proxy_ports": [3100]}]});
    annotate_proxy_ports(&mut unread, None);
    assert!(unread["sites"][0].get("proxy").is_none());
}

/// D-073 (W487): only an exact account body is a match; the body is
/// never copied into the fact.
#[test]
fn php_health_matches_only_the_exact_account() {
    assert_eq!(
        php_health(200, "rs_blog1\n", "rs_blog1"),
        json!({"status": 200, "account_matches": true})
    );
    for (status, body) in [
        (200, "rs_blog2\n"),
        (200, "rs_blog1 extra"),
        (500, "rs_blog1\n"),
        (200, ""),
    ] {
        assert_eq!(
            php_health(status, body, "rs_blog1")["account_matches"],
            false,
            "{status} {body:?}"
        );
    }
    assert!(
        !php_health(200, "secret-looking body", "rs_blog1")
            .to_string()
            .contains("secret")
    );
}

/// W485 (W484-F2): the W484 state after the power cut; kernels and GPG
/// keys are installed more than once by design.
#[test]
fn duplicate_packages_are_named_and_installonly_ones_skipped() {
    let w484 = "lsphp84.x86_64\nlsphp84.x86_64\nlsphp84-gd.x86_64\nlsphp84-pdo.x86_64\n\
                lsphp84-pdo.x86_64\nkernel.x86_64\nkernel.x86_64\nkernel-core.x86_64\n\
                kernel-core.x86_64\ngpg-pubkey.(none)\ngpg-pubkey.(none)\nglibc.x86_64\n\
                glibc.i686\n";
    assert_eq!(
        parse_duplicate_packages(w484),
        (
            vec!["lsphp84-pdo.x86_64".to_owned(), "lsphp84.x86_64".to_owned()],
            false
        )
    );
    assert_eq!(parse_duplicate_packages(""), (Vec::new(), false));
    let many: String = (0..40)
        .map(|n| format!("p{n}.x86_64\np{n}.x86_64\n"))
        .collect();
    let (names, truncated) = parse_duplicate_packages(&many);
    assert_eq!((names.len(), truncated), (32, true));
    assert_eq!(
        parse_duplicate_packages("a b.x86_64\na b.x86_64\n"),
        (Vec::new(), false)
    );
}

/// W720: a folder-name part that no other test in this process uses. The
/// clock alone can repeat across parallel tests.
fn unique_suffix() -> String {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.as_nanos());
    let next = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("{nanos}-{next}")
}

#[test]
fn samples_cap_and_merge_keep_the_observation_schema() {
    let root = std::env::temp_dir().join(format!(
        "rustiron-status-{}-{}",
        std::process::id(),
        unique_suffix()
    ));
    fs::create_dir_all(&root).expect("temp dir");
    let path = root.join("samples.json");
    let mut status = json!({
        "schema": STATUS_SCHEMA,
        "observed_at": 1,
        "cpu": { "count": 4, "load": [0.0, 0.4, 0.0] },
        "memory": { "total_bytes": 100, "available_bytes": 50 },
        "disk": { "path": "/", "total_bytes": 100, "available_bytes": 80 },
    });
    // Pre-seed MAX_SAMPLES - 2 entries once, then exercise real record_samples
    // fsyncs across the exact MAX_SAMPLES (2880) boundary and FIFO eviction.
    let seeded: Vec<Value> = (1..=MAX_SAMPLES - 2)
        .map(|tick| {
            status["observed_at"] = json!(tick);
            sample(&status)
        })
        .collect();
    write_json(
        &path,
        &json!({ "schema": SAMPLE_SCHEMA, "samples": seeded }),
    )
    .expect("seed");
    for tick in (MAX_SAMPLES - 1)..=MAX_SAMPLES + 3 {
        status["observed_at"] = json!(tick);
        record_samples(&path, &status).expect("record");
    }
    let stored = read_json(&path, MAX_STATUS_BYTES).expect("read");
    assert_eq!(
        stored["samples"].as_array().map(Vec::len),
        Some(MAX_SAMPLES)
    );
    assert_eq!(stored["samples"][0]["t"], 4);
    let observation = json!({
        "schema": OBSERVATION_SCHEMA,
        "host": { "host_id": "lab" },
        "sites": [],
    });
    let merged = merge_observation(observation, status, Some(&stored)).expect("merge");
    assert_eq!(merged["schema"], OBSERVATION_SCHEMA);
    assert_eq!(merged["machine"]["schema"], STATUS_SCHEMA);
    assert_eq!(
        merged["machine"]["samples"].as_array().map(Vec::len),
        Some(MAX_SAMPLES)
    );
    fs::remove_dir_all(&root).expect("cleanup");
}

#[test]
fn an_empty_samples_file_starts_a_new_history() {
    let root = std::env::temp_dir().join(format!(
        "rustiron-empty-samples-{}-{}",
        std::process::id(),
        unique_suffix()
    ));
    fs::create_dir_all(&root).expect("temp dir");
    let path = root.join("samples.json");
    fs::write(&path, "").expect("empty file");
    let status = json!({
        "schema": STATUS_SCHEMA,
        "observed_at": 9,
        "cpu": { "count": 4, "load": [0.0, 0.4, 0.0] },
        "memory": { "total_bytes": 100, "available_bytes": 50 },
        "disk": { "path": "/", "total_bytes": 100, "available_bytes": 80 },
    });
    let stored = record_samples(&path, &status).expect("empty file is a new history");
    assert_eq!(stored["schema"], SAMPLE_SCHEMA);
    assert_eq!(stored["samples"].as_array().map(Vec::len), Some(1));
    assert_eq!(stored["samples"][0]["t"], 9);
    fs::write(&path, "{\"schema\":\"other\"}\n").expect("wrong schema");
    assert_eq!(
        record_samples(&path, &status).expect_err("wrong schema"),
        ErrorCode::UnsupportedVersion
    );
    fs::remove_dir_all(&root).expect("cleanup");
}

#[test]
fn a_symlink_status_file_is_refused() {
    let root = std::env::temp_dir().join(format!(
        "rustiron-status-link-{}-{}",
        std::process::id(),
        unique_suffix()
    ));
    fs::create_dir_all(&root).expect("temp dir");
    let target = root.join("real.json");
    let link = root.join("status.json");
    fs::write(&target, "{}\n").expect("target");
    std::os::unix::fs::symlink(&target, &link).expect("symlink");
    let err = write_json(&link, &json!({"schema": STATUS_SCHEMA})).expect_err("symlink");
    assert_eq!(err, ErrorCode::InvalidRequest);
    fs::remove_dir_all(&root).expect("cleanup");
}

#[test]
fn parses_lsphp_module_listing_and_refuses_bad_lines() {
    let sample = "\n[PHP Modules]\nCore\ncurl\nPDO\nSimpleXML\nZend OPcache\n\n[Zend Modules]\nZend OPcache\n";
    assert_eq!(
        parse_php_modules(sample),
        Some(vec![
            "core".to_owned(),
            "curl".to_owned(),
            "pdo".to_owned(),
            "simplexml".to_owned(),
            "zend_opcache".to_owned(),
        ])
    );
    assert_eq!(parse_php_modules(""), None);
    assert_eq!(parse_php_modules("[PHP Modules]\n"), None);
    assert_eq!(parse_php_modules("[PHP Modules]\ncurl\nbad;cmd\n"), None);
}

#[test]
fn extracts_only_valid_rustiron_site_accounts_from_passwd() {
    let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                  rs_blog1:x:3001:3001::/srv/sites/rs_blog1:/sbin/nologin\n\
                  rs_cp02:x:3002:3002::/srv/sites/rs_cp02:/sbin/nologin\n\
                  rs_blog1:x:3001:3001::/srv/sites/rs_blog1:/sbin/nologin\n\
                  rs_BAD:x:3003:3003::/tmp:/sbin/nologin\n\
                  rs_:x:3004:3004::/tmp:/sbin/nologin\n";
    assert_eq!(
        site_accounts_from_passwd(passwd),
        vec!["rs_blog1".to_owned(), "rs_cp02".to_owned()]
    );
}

#[test]
fn app_unit_indices_filter_before_capping_past_forty_non_app_sites() {
    let mut sites: Vec<Value> = (0..40)
        .map(|n| json!({"site_id": format!("wp{n}"), "state": "succeeded"}))
        .collect();
    sites.push(json!({"site_id": "nodeapp", "state": "succeeded", "app_runtime": "node_22_v1"}));
    sites.push(json!({"site_id": "delapp", "state": "deleted", "app_runtime": "bun_1_v1"}));
    sites.push(json!({"site_id": "bunapi", "state": "succeeded", "app_runtime": "bun_1_v1"}));
    assert_eq!(app_unit_indices(&sites), vec![40, 42]);
}
