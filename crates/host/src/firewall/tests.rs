//! Contract and recovery tests using scripted firewalld responses.

use super::{
    live::{Response, Tool},
    *,
};
use std::collections::VecDeque;

#[test]
fn renders_only_enrolled_services_and_ports() {
    let policy = Policy::parse(
        br#"{"firewall":{"ssh_port":2222,"dhcpv6_client":true},"dns":{},"caddy":{}}"#,
    )
    .unwrap();
    assert_eq!(policy.services(), ["http", "https", "dns", "dhcpv6-client"]);
    assert_eq!(policy.ports(), ["2222/tcp", "443/udp"]);
    assert!(policy.render().ends_with("  <port protocol=\"tcp\" port=\"2222\"/>\n  <port protocol=\"udp\" port=\"443\"/>\n</zone>\n"));
    for section in [
        r#"{"ssh_port":443,"dhcpv6_client":false}"#,
        r#"{"ssh_port":22,"dhcpv6_client":false,"ports":[8080]}"#,
        r#"{"ssh_port":"22","dhcpv6_client":false}"#,
    ] {
        assert!(Policy::parse(format!("{{\"firewall\":{section}}}").as_bytes()).is_err());
    }
}

struct Host(VecDeque<(Tool, &'static [&'static str], Response)>);

impl Runner for Host {
    fn run(&mut self, tool: Tool, args: &[&str]) -> io::Result<Response> {
        let (expected_tool, expected_args, result) =
            self.0.pop_front().expect("unexpected host command");
        assert_eq!((tool, args), (expected_tool, expected_args));
        Ok(result)
    }
}

fn result(
    tool: Tool,
    args: &'static [&'static str],
    code: i32,
    stdout: &str,
    stderr: &str,
) -> (Tool, &'static [&'static str], Response) {
    (
        tool,
        args,
        Response {
            code: Some(code),
            stdout: stdout.to_owned(),
            stderr: stderr.to_owned(),
        },
    )
}

fn command(
    args: &'static [&'static str],
    stdout: &str,
) -> (Tool, &'static [&'static str], Response) {
    result(Tool::Cmd, args, 0, stdout, "")
}

#[test]
fn a_loopback_listener_or_failed_binding_lookup_cannot_pass_preflight() {
    let listener = "LISTEN 0 128 127.0.0.1:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=2))\nLISTEN 0 128 *:22 *:* users:((\"not-sshd\",pid=2,fd=3))";
    let mut live = Live(Host(VecDeque::from([result(
        Tool::Ss,
        &["-Htlnp"],
        0,
        listener,
        "",
    )])));
    assert!(
        live.require_ssh(22)
            .unwrap_err()
            .to_string()
            .contains("non-loopback")
    );
    let mut live = Live(Host(VecDeque::from([
        command(&["--state"], "running"),
        command(&["--get-default-zone"], "public"),
        result(
            Tool::Ip,
            &["-j", "-4", "route", "show", "default"],
            0,
            r#"[{"dev":"enp1s0"}]"#,
            "",
        ),
        result(
            Tool::Ip,
            &["-j", "-6", "route", "show", "default"],
            0,
            "[]",
            "",
        ),
        result(
            Tool::Cmd,
            &["--permanent", "--get-zone-of-interface=enp1s0"],
            2,
            "",
            "access denied",
        ),
    ])));
    assert!(
        live.preflight(22)
            .unwrap_err()
            .to_string()
            .contains("access denied")
    );
    assert!(live.0.0.is_empty());
}

#[derive(Default)]
struct Files {
    xml: Option<String>,
    record: Option<Snapshot>,
}

impl Store for Files {
    fn zone(&self) -> io::Result<Option<String>> {
        Ok(self.xml.clone())
    }
    fn write_zone(&mut self, text: Option<&str>) -> io::Result<()> {
        assert!(
            self.record.is_some(),
            "write attempted without rollback state"
        );
        self.xml = text.map(str::to_owned);
        Ok(())
    }
    fn begin(&mut self, snapshot: &Snapshot) -> io::Result<()> {
        assert!(self.record.is_none());
        self.record = Some(snapshot.clone());
        Ok(())
    }
    fn finish(&mut self) -> io::Result<()> {
        assert!(self.record.take().is_some());
        Ok(())
    }
}

#[test]
fn rollback_pins_the_nonstandard_ssh_port_before_switching_to_public() {
    let mut files = Files::default();
    let mut live = Live(Host(VecDeque::from([
        command(&["--permanent", "--zone=public", "--list-ports"], ""),
        command(
            &["--permanent", "--zone=public", "--add-port=2222/tcp"],
            "success",
        ),
        command(&["--zone=public", "--list-ports"], ""),
        command(&["--zone=public", "--add-port=2222/tcp"], "success"),
        command(&["--set-default-zone=public"], "success"),
        command(&["--reload"], "success"),
        command(&["--get-default-zone"], "public"),
    ])));
    let snapshot = Snapshot::new(Zone::Public, None, 2222).unwrap();
    let failure = transact(&mut live, &mut files, &snapshot, |_, files| {
        files.write_zone(Some("candidate"))?;
        Err(io::Error::other("verification failed"))
    })
    .unwrap_err();
    assert!(failure.to_string().contains("restored previous public"));
    assert!(files.xml.is_none());
    assert!(files.record.is_none());
    assert!(live.0.0.is_empty());
}

#[test]
fn incomplete_rollback_preserves_the_original_zone_and_record_for_recovery() {
    let mut files = Files {
        xml: Some("previous".to_owned()),
        ..Files::default()
    };
    let mut live = Live(Host(VecDeque::from([
        result(Tool::Restorecon, &[ZONE_PATH], 0, "", ""),
        result(Tool::Cmd, &["--reload"], 1, "", "recoverable failure"),
    ])));
    let snapshot = Snapshot::new(Zone::Rustiron, files.zone().unwrap(), 22).unwrap();
    let failure = transact(&mut live, &mut files, &snapshot, |_, files| {
        files.write_zone(Some("candidate"))?;
        Err(io::Error::other("verification failed"))
    })
    .unwrap_err();
    assert!(failure.to_string().contains("rollback incomplete"));
    assert_eq!(files.zone().unwrap().as_deref(), Some("previous"));
    assert_eq!(files.record.unwrap().xml.as_deref(), Some("previous"));
    assert!(live.0.0.is_empty());
}
