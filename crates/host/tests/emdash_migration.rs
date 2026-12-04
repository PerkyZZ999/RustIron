//! Verify both native migration commands and the preserved bundle format.

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::{Command, Output},
    thread,
    time::Duration,
};

use rustix::rand::{GetRandomFlags, getrandom};
use serde_json::Value;

const WXR: &str = r#"<rss xmlns:wp="http://wordpress.org/export/1.2/"
 xmlns:content="http://purl.org/rss/1.0/modules/content/"><channel>
 <item><title>Café 🌴</title><link>https://old.example/legacy/</link><wp:post_type>post</wp:post_type>
 <wp:status>publish</wp:status><wp:post_name>cafe</wp:post_name>
 <content:encoded><![CDATA[<img src="https://old.example/wp-content/uploads/hero.png">]]></content:encoded></item>
 <item><title>Draft</title><wp:post_type>page</wp:post_type><wp:post_name>draft</wp:post_name></item>
 <item><title>Hero</title><wp:post_type>attachment</wp:post_type>
 <wp:attachment_url>https://old.example/wp-content/uploads/hero.png</wp:attachment_url></item>
 </channel></rss>"#;

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let mut nonce = [0; 8];
        assert_eq!(
            getrandom(&mut nonce, GetRandomFlags::empty()).unwrap(),
            nonce.len()
        );
        let root =
            std::env::temp_dir().join(format!("rustiron-wxr-{:016x}", u64::from_ne_bytes(nonce)));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        fs::create_dir(root.join("uploads")).unwrap();
        fs::write(root.join("export.xml"), WXR).unwrap();
        Self(root)
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_rustiron-host"))
            .current_dir(&self.0)
            .arg("wordpress-to-emdash")
            .args(args)
            .output()
            .unwrap()
    }

    fn plan(&self) -> Output {
        self.run(&[
            "plan",
            "--wxr",
            "export.xml",
            "--media-dir",
            "uploads",
            "--source-origin",
            "https://old.example",
            "--target-origin",
            "https://new.example",
            "--out",
            "bundle",
            "--capture-op",
            "op_fixture",
        ])
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn plans_and_checks_a_published_post_draft_media_and_redirects() {
    let fixture = Fixture::new();
    fs::write(fixture.0.join("uploads/hero.png"), b"hero fixture").unwrap();
    let plan = fixture.plan();
    assert!(plan.status.success(), "{plan:?}");
    let manifest: Value = serde_json::from_slice(&plan.stdout).unwrap();
    assert_eq!(manifest["counts"]["rewritten_links"], 1);
    assert_eq!(manifest["counts"]["published"], 1);
    assert_eq!(manifest["counts"]["drafts"], 1);
    assert_eq!(manifest["capture_operation_id"], "op_fixture");
    let content = fs::read_to_string(fixture.0.join("bundle/content.json")).unwrap();
    assert!(content.contains(r"Caf\u00e9 \ud83c\udf34"));
    assert!(content.contains("https://new.example/media/hero.png"));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        for _ in 0..5 {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let route = line.split_ascii_whitespace().nth(1).unwrap().to_owned();
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
            }
            let (status, headers, content) = match route.as_str() {
                "/posts/cafe" => ("200 OK", "", "<h1>Café 🌴</h1>"),
                "/media/hero.png" => ("200 OK", "", "hero fixture"),
                "/legacy" | "/legacy/" => (
                    "301 Moved",
                    "Location: https://new.example/posts/cafe\r\n",
                    "",
                ),
                "/draft" => ("404 Not Found", "", ""),
                _ => panic!("unexpected fixture route {route}"),
            };
            write!(stream, "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{content}", content.len()).unwrap();
        }
    });
    let report = fixture.run(&["verify", "--bundle", "bundle", "--base-url", &base]);
    assert!(report.status.success(), "{report:?}");
    server.join().unwrap();
    let report: Value = serde_json::from_slice(&report.stdout).unwrap();
    assert_eq!(report["checked"]["published"], 1);
    assert_eq!(report["checked"]["drafts"], 1);
    assert_eq!(report["checked"]["media"], 1);
    assert_eq!(report["checked"]["redirects"], 2);
}

#[test]
fn refuses_missing_media_and_tampered_bundle_content() {
    let fixture = Fixture::new();
    let refused = fixture.plan();
    assert_eq!(refused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("missing from captured media"));
    assert!(!fixture.0.join("bundle").exists());
    fs::write(fixture.0.join("uploads/hero.png"), b"hero fixture").unwrap();
    assert!(fixture.plan().status.success());
    fs::write(fixture.0.join("bundle/content.json"), b"{}").unwrap();
    let refused = fixture.run(&[
        "verify",
        "--bundle",
        "bundle",
        "--base-url",
        "http://127.0.0.1:1",
    ]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&refused.stderr)
            .contains("differs from its migration manifest digest")
    );
}
