use std::{
    ffi::OsStr,
    fs::{self, DirBuilder},
    io,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::Output,
};

use serde_json::{Value, json};

use super::super::{contains, expect_exit, require};
use super::{Binaries, daemon::with_coordinator, expect_error};

pub(super) fn check(
    binaries: &Binaries,
    directory: &Path,
    cases: &mut Vec<&'static str>,
) -> io::Result<()> {
    let fixture = Inventory {
        binaries,
        state: directory.join("state"),
        socket: directory.join("inventory.sock"),
        source: directory.join("observations.json"),
    };
    DirBuilder::new().mode(0o700).create(&fixture.state)?;
    expect_exit(
        &fixture.control(&["--init-state".as_ref()])?,
        0,
        "state initialization",
    )?;
    let mut report = json!({
        "schema_version": 1,
        "report": {"reported_at": 42, "source": "operator_report"},
        "complete": true,
        "sites": [
            {"site_id": "site-a", "name": "Fixture A", "configuration_generation": "gen-a"},
            {"site_id": "site-b", "name": "Fixture B", "configuration_generation": null},
        ],
    });
    fixture.write_report(&report)?;
    let competing_socket = directory.join("second.sock");
    fixture.with_running(|| {
        let missing = binaries.cli(&fixture.socket, &["site", "list", "--output", "json"])?;
        expect_exit(&missing, 7, "inventory without an observation")?;
        expect_exit(&fixture.import()?, 7, "import competing with live writer")?;
        let second = fixture.control(&["--socket".as_ref(), competing_socket.as_os_str()])?;
        expect_exit(&second, 7, "competing coordinator")?;
        require(!competing_socket.try_exists()?, || {
            "competing coordinator created a socket".into()
        })
    })?;
    cases.push("unobserved_store_unavailable_and_live_second_writer_refused");

    expect_exit(&fixture.import()?, 0, "offline observation import")?;
    let exported = fixture.export()?;
    require(exported == report, || {
        "offline export differs from the observation report".into()
    })?;
    cases.push("offline_observation_import_and_consistent_export");

    let cursor = fixture.with_running(|| fixture.first_page(&report))?;
    cases.push("cli_reports_provenance_and_staleness_without_adoption");
    fixture.with_running(|| fixture.next_page(&cursor))?;
    cases.push("cursor_continues_after_real_daemon_restart");

    expect_exit(&fixture.import()?, 0, "replace offline observation report")?;
    fixture.with_running(|| fixture.expect_expired(&cursor, "1", "cursor after replacement"))?;
    cases.push("replacement_expires_cursor_without_silent_restart");

    report["sites"][0]["ownership"] = json!("created");
    fixture.write_report(&report)?;
    expect_exit(&fixture.import()?, 2, "invalid ownership claim")?;
    require(fixture.export()? == exported, || {
        "refused import changed the retained observation".into()
    })?;
    cases.push("invalid_ownership_claim_preserves_last_report");

    fixture.check_corruption()?;
    cases.push("corrupt_store_refused_without_repair_or_canary_echo");
    Ok(())
}

struct Inventory<'a> {
    binaries: &'a Binaries,
    state: PathBuf,
    socket: PathBuf,
    source: PathBuf,
}

impl Inventory<'_> {
    fn control(&self, arguments: &[&OsStr]) -> io::Result<Output> {
        let mut command = vec![OsStr::new("--state-dir"), self.state.as_os_str()];
        command.extend_from_slice(arguments);
        self.binaries.control(&command)
    }

    fn write_report(&self, value: &Value) -> io::Result<()> {
        fs::write(&self.source, serde_json::to_vec(value)?)
    }

    fn import(&self) -> io::Result<Output> {
        self.control(&["--import-observations".as_ref(), self.source.as_os_str()])
    }

    fn export(&self) -> io::Result<Value> {
        let output = self.control(&["--export-observations".as_ref()])?;
        expect_exit(&output, 0, "offline observation export")?;
        Ok(serde_json::from_slice(&output.stdout)?)
    }

    fn with_running<T>(&self, check: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let value = with_coordinator(
            &self.binaries.control,
            &self.socket,
            Some(&self.state),
            check,
        )?;
        fs::remove_file(&self.socket)?;
        Ok(value)
    }

    fn first_page(&self, report: &Value) -> io::Result<String> {
        let page = self.json(
            &["site", "list", "--limit", "1", "--output", "json"],
            "first inventory page",
        )?;
        let first = &page["data"]["value"]["items"][0];
        require(
            first["site_id"] == "site-a"
                && first["ownership"] == "observed_only"
                && first["inventory"] == report["report"],
            || "first inventory page changed site, ownership, or provenance".into(),
        )?;
        let cursor = page["data"]["value"]["next_cursor"]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| io::Error::other("first inventory page has no cursor"))?;
        let inspected = self.json(
            &["site", "inspect", "site-a", "--output", "json"],
            "site inspection",
        )?;
        let generation = &inspected["data"]["value"]["configuration_generation"];
        require(
            generation["state"] == "stale"
                && generation["value"] == "gen-a"
                && generation["observed_at"] == 42,
            || "inspection misstates the generation or observation time".into(),
        )?;
        let human = self.binaries.cli(
            &self.socket,
            &["site", "inspect", "site-a", "--output", "human"],
        )?;
        expect_exit(&human, 0, "human site inspection")?;
        require(
            contains(&human.stdout, b"operator_report; unix_seconds=42"),
            || "human site inspection omitted report provenance".into(),
        )?;
        self.expect_expired(cursor, "2", "cursor at changed page limit")?;
        Ok(cursor.to_owned())
    }

    fn next_page(&self, cursor: &str) -> io::Result<()> {
        let page = self.json(
            &[
                "site", "list", "--cursor", cursor, "--limit", "1", "--output", "json",
            ],
            "continue inventory cursor after restart",
        )?;
        let page = &page["data"]["value"];
        require(
            page["items"][0]["site_id"] == "site-b"
                && page.get("next_cursor").is_some_and(Value::is_null),
            || "cursor did not continue to the last item after restart".into(),
        )
    }

    fn expect_expired(&self, cursor: &str, limit: &str, case: &str) -> io::Result<()> {
        let response = self.binaries.cli(
            &self.socket,
            &[
                "site", "list", "--cursor", cursor, "--limit", limit, "--output", "json",
            ],
        )?;
        expect_error(&response, 4, "CURSOR_EXPIRED", case)
    }

    fn json(&self, arguments: &[&str], case: &str) -> io::Result<Value> {
        let output = self.binaries.cli(&self.socket, arguments)?;
        expect_exit(&output, 0, case)?;
        Ok(serde_json::from_slice(&output.stdout)?)
    }

    fn check_corruption(&self) -> io::Result<()> {
        const CORRUPT: &[u8] = b"CANARY_NOT_A_SECRET_CORRUPT";
        let database = self.state.join("control.sqlite");
        fs::write(&database, CORRUPT)?;
        let failed = self.control(&["--socket".as_ref(), self.socket.as_os_str()])?;
        expect_exit(&failed, 7, "corrupt inventory store")?;
        require(
            !self.socket.try_exists()?
                && !contains(&failed.stdout, b"CANARY_NOT_A_SECRET")
                && !contains(&failed.stderr, b"CANARY_NOT_A_SECRET")
                && fs::read(database)? == CORRUPT,
            || {
                "corrupt inventory created a socket, exposed its canary, or changed stored bytes"
                    .into()
            },
        )
    }
}
