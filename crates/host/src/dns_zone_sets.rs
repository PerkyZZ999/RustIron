//! Show a zone's record sets and their digests for a signed `dns_change` (W567).
//!
//! Reads `pdnsutil zone list ZONE` output or a canonical zone file, as the
//! admin helper reads it back (`crates/executor/src/dns_import.rs`,
//! `canonical_listing`): tabs become single spaces, the `$ORIGIN` line goes,
//! and records are sorted bytewise and unique. For PowerDNS 5.0 listings, make
//! root-origin names absolute, quote bare TXT values, and keep each quoted
//! string in a wrapped TXT record. The executor checks the full grammar and the
//! record-set digests.

use std::{collections::BTreeSet, fs::File, io, path::PathBuf, process::ExitCode};

use clap::{Args, Subcommand};

use crate::{command::read_bounded, update::hash_bytes};

const MAX_BYTES: usize = 1024 * 1024;

#[derive(Args)]
pub(crate) struct DnsZoneSets {
    #[command(subcommand)]
    command: ZoneCommand,
}

#[derive(Subcommand)]
enum ZoneCommand {
    /// One line per set: owner, type, SHA-256, and `[MAIL]` for a mail set.
    Sets {
        zone: String,
        /// The listing; standard input when omitted.
        file: Option<PathBuf>,
    },
    /// The set's canonical lines and digest, or `absent`.
    Set {
        zone: String,
        owner: String,
        #[arg(value_name = "TYPE")]
        kind: String,
        /// The listing; standard input when omitted.
        file: Option<PathBuf>,
    },
    /// The canonical zone text.
    Canonical {
        /// The listing; standard input when omitted.
        file: Option<PathBuf>,
    },
}

impl DnsZoneSets {
    pub(crate) fn run(self) -> ExitCode {
        match self.execute() {
            Ok(output) => {
                print!("{output}");
                ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("REFUSED: {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn execute(&self) -> io::Result<String> {
        let file = match &self.command {
            ZoneCommand::Sets { file, .. }
            | ZoneCommand::Set { file, .. }
            | ZoneCommand::Canonical { file } => file.as_deref(),
        };
        let data = match file {
            Some(path) => read_bounded(File::open(path)?, MAX_BYTES),
            None => read_bounded(io::stdin().lock(), MAX_BYTES),
        };
        self.answer(&decode(data)?)
    }

    fn answer(&self, text: &str) -> io::Result<String> {
        if matches!(self.command, ZoneCommand::Canonical { .. }) {
            return canonical(text);
        }
        let sets = record_sets(text)?;
        let mut output = String::new();
        if let ZoneCommand::Set { owner, kind, .. } = &self.command {
            let kind = kind.to_uppercase();
            match sets
                .iter()
                .find(|(key, _)| key.0 == *owner && key.1 == kind)
            {
                Some((_, lines)) => {
                    output.push_str(lines);
                    output.push_str(&hash_bytes(lines.as_bytes()));
                    output.push('\n');
                }
                None => output.push_str("absent\n"),
            }
            return Ok(output);
        }
        let ZoneCommand::Sets { zone, .. } = &self.command else {
            unreachable!("canonical and set returned above");
        };
        for ((owner, kind), lines) in &sets {
            let mark = if is_mail(owner, kind, zone) {
                " [MAIL]"
            } else {
                ""
            };
            output.push_str(&format!(
                "{owner} {kind} {}{mark}\n",
                hash_bytes(lines.as_bytes())
            ));
        }
        Ok(output)
    }
}

fn decode(data: io::Result<Vec<u8>>) -> io::Result<String> {
    // read_bounded reports only the size limit as an `Other` error.
    let data = data.map_err(|error| {
        if error.kind() == io::ErrorKind::Other {
            io::Error::other("the zone is larger than 1 MiB")
        } else {
            error
        }
    })?;
    if !data.is_ascii() {
        return Err(io::Error::other("the zone is not ASCII"));
    }
    String::from_utf8(data).map_err(io::Error::other)
}

/// Python's `str.splitlines` for ASCII text.
fn split_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let bytes = text.as_bytes();
    let (mut start, mut index) = (0, 0);
    while index < bytes.len() {
        let width = match bytes[index] {
            b'\r' if bytes.get(index + 1) == Some(&b'\n') => 2,
            b'\n' | b'\r' | 0x0b | 0x0c | 0x1c | 0x1d | 0x1e => 1,
            _ => {
                index += 1;
                continue;
            }
        };
        lines.push(&text[start..index]);
        index += width;
        start = index;
    }
    if start < bytes.len() {
        lines.push(&text[start..]);
    }
    lines
}

fn absolute(name: &str) -> String {
    format!("{}.", name.strip_suffix('.').unwrap_or(name))
}

fn canonical_record(record: &str, root_origin: bool) -> io::Result<String> {
    let mut fields: Vec<String> = record.splitn(5, ' ').map(str::to_owned).collect();
    if fields.len() != 5 || fields[2] != "IN" {
        return Ok(record.to_owned());
    }
    let kind = fields[3].clone();
    let mut value = fields[4].clone();
    if root_origin {
        fields[0] = absolute(&fields[0]);
        if matches!(kind.as_str(), "NS" | "CNAME" | "MX" | "SRV") {
            value = absolute(&value);
        } else if kind == "SOA" {
            let mut names_and_timers: Vec<String> = value.split(' ').map(str::to_owned).collect();
            if names_and_timers.len() == 7 {
                for name in &mut names_and_timers[..2] {
                    *name = absolute(name);
                }
                value = names_and_timers.join(" ");
            }
        }
    }
    if kind == "TXT" && !value.starts_with('"') {
        if !(1..=255).contains(&value.len())
            || value.contains(['"', '\\'])
            || value.bytes().any(|byte| !(b' '..=b'~').contains(&byte))
        {
            return Err(io::Error::other(
                "unquoted TXT value is ambiguous or outside the supported grammar",
            ));
        }
        value = format!("\"{value}\"");
    }
    fields[4] = value;
    Ok(fields.join(" "))
}

fn canonical(text: &str) -> io::Result<String> {
    let listing = split_lines(text);
    let root_origin = listing.first() == Some(&"$ORIGIN .");
    let mut records: Vec<Vec<String>> = Vec::new();
    for line in &listing[usize::from(root_origin)..] {
        if line.is_empty() {
            continue;
        }
        if line.starts_with('$') {
            return Err(io::Error::other(
                "unsupported directive in PowerDNS listing",
            ));
        }
        if !line.starts_with([' ', '\t']) {
            records.push(vec![line.replace('\t', " ")]);
            continue;
        }
        let fragment = line.trim_matches([' ', '\t']).replace('\t', " ");
        let continues_txt = records.last().is_some_and(|record| {
            let fields: Vec<&str> = record[0].splitn(5, ' ').collect();
            fields.len() == 5
                && fields[2..4] == ["IN", "TXT"]
                && fields[4].starts_with('"')
                && fragment.len() >= 2
                && fragment.starts_with('"')
                && fragment.ends_with('"')
        });
        match records.last_mut() {
            Some(record) if continues_txt => record.push(fragment),
            _ => {
                return Err(io::Error::other("unexpected PowerDNS record continuation"));
            }
        }
    }
    let mut lines = BTreeSet::new();
    for record in &records {
        lines.insert(canonical_record(&record.join(" "), root_origin)?);
    }
    let mut output = String::new();
    for line in lines {
        output.push_str(&line);
        output.push('\n');
    }
    Ok(output)
}

type RecordSets = Vec<((String, String), String)>;

/// Canonical lines grouped by owner and type, in order of first appearance.
fn record_sets(text: &str) -> io::Result<RecordSets> {
    let mut sets: RecordSets = Vec::new();
    let mut positions: std::collections::HashMap<(String, String), usize> =
        std::collections::HashMap::new();
    for line in canonical(text)?.lines() {
        let fields: Vec<&str> = line.splitn(5, ' ').collect();
        if fields.len() != 5 || fields[2] != "IN" {
            let shown: String = line.chars().take(80).collect();
            return Err(io::Error::other(format!("not a record line: {shown}")));
        }
        let key = (fields[0].to_owned(), fields[3].to_owned());
        let index = match positions.get(&key) {
            Some(&index) => index,
            None => {
                let index = sets.len();
                positions.insert(key.clone(), index);
                sets.push((key, String::new()));
                index
            }
        };
        let lines = &mut sets[index].1;
        lines.push_str(line);
        lines.push('\n');
    }
    Ok(sets)
}

/// `RecordSet::is_mail` in `crates/contracts/src/approval/zone.rs`.
fn is_mail(owner: &str, kind: &str, zone: &str) -> bool {
    let apex = format!("{}.", zone.trim_end_matches('.'));
    kind == "MX"
        || (kind == "TXT" && owner == apex)
        || owner.contains("._domainkey.")
        || owner.starts_with("_dmarc.")
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZONE: &str = include_str!("../../contracts/tests/fixtures/dns-zone-listing.txt");
    const SPF: &str = "w566.test. 3600 IN TXT \"v=spf1 mx ~all\"\n";

    /// `pdnsutil zone list` output: an `$ORIGIN` line and tab-separated fields, unsorted.
    fn listing() -> String {
        let mut text = String::from("$ORIGIN .\n");
        for line in ZONE.lines().rev() {
            text.push_str(&line.splitn(5, ' ').collect::<Vec<_>>().join("\t"));
            text.push('\n');
        }
        text
    }

    fn answer(command: ZoneCommand, text: &str) -> io::Result<String> {
        DnsZoneSets { command }.answer(text)
    }

    fn canonical_of(text: &str) -> io::Result<String> {
        answer(ZoneCommand::Canonical { file: None }, text)
    }

    fn sets(zone: &str, text: &str) -> io::Result<String> {
        let zone = zone.into();
        answer(ZoneCommand::Sets { zone, file: None }, text)
    }

    fn set(owner: &str, kind: &str) -> String {
        let command = ZoneCommand::Set {
            zone: "w566.test".into(),
            owner: owner.into(),
            kind: kind.into(),
            file: None,
        };
        answer(command, &listing()).unwrap()
    }

    fn refusal(result: io::Result<String>) -> String {
        result.unwrap_err().to_string()
    }

    #[test]
    fn a_listing_becomes_the_canonical_file() {
        assert_eq!(canonical_of(&listing()).unwrap(), ZONE);
    }

    #[test]
    fn wrapped_txt_preserves_each_quoted_string() {
        let listing = "$ORIGIN .\nselector._domainkey.w566.test.\t3600\tIN\tTXT\t\"v=DKIM1; \"\n\t  \"p=example\"\n\t  \" trailing space \"\n";
        assert_eq!(
            canonical_of(listing).unwrap(),
            "selector._domainkey.w566.test. 3600 IN TXT \"v=DKIM1; \" \"p=example\" \" trailing space \"\n"
        );
    }

    #[test]
    fn continuation_after_an_address_is_refused() {
        let listing = "w566.test.\t3600\tIN\tA\t203.0.113.18\n\t  \"orphan\"\n";
        assert!(refusal(canonical_of(listing)).contains("continuation"));
        assert!(refusal(canonical_of("\t\"first\"\n")).contains("continuation"));
    }

    #[test]
    fn legacy_unquoted_txt_is_one_string() {
        let listing = "w566.test.\t3600\tIN\tTXT\tv=spf1 mx  ~all\n";
        assert_eq!(
            canonical_of(listing).unwrap(),
            "w566.test. 3600 IN TXT \"v=spf1 mx  ~all\"\n"
        );
    }

    #[test]
    fn ambiguous_unquoted_txt_is_refused() {
        let listing = "w566.test.\t3600\tIN\tTXT\tmixed \"quotation\"\n";
        assert!(refusal(canonical_of(listing)).contains("unquoted TXT"));
    }

    #[test]
    fn root_origin_listing_supplies_absolute_names() {
        let listing = "$ORIGIN .\nw566.test\t3600\tIN\tSOA\tns1.w566.test hostmaster.w566.test 11 10800 3600 604800 3600\nwww.w566.test\t300\tIN\tCNAME\tw566.test\n";
        assert_eq!(
            canonical_of(listing).unwrap(),
            "w566.test. 3600 IN SOA ns1.w566.test. hostmaster.w566.test. 11 10800 3600 604800 3600\nwww.w566.test. 300 IN CNAME w566.test.\n"
        );
    }

    #[test]
    fn other_directives_are_refused() {
        assert!(refusal(canonical_of("$TTL 300\n")).contains("directive"));
        assert!(refusal(canonical_of("a. 1 IN A 1\n$ORIGIN .\n")).contains("directive"));
    }

    #[test]
    fn each_set_has_its_digest_and_mail_mark() {
        let output = sets("w566.test", &listing()).unwrap();
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 13);
        let spf = hash_bytes(SPF.as_bytes());
        assert!(lines.contains(&format!("w566.test. TXT {spf} [MAIL]").as_str()));
        let marked = |prefix: &str| {
            lines
                .iter()
                .any(|line| line.starts_with(prefix) && line.ends_with("[MAIL]"))
        };
        assert!(marked("w566.test. MX "));
        assert!(marked("_dmarc.w566.test. TXT "));
        assert!(marked("selector1._domainkey.w566.test. CNAME "));
        assert!(
            lines
                .iter()
                .any(|line| line.starts_with("www.w566.test. CNAME ") && !line.ends_with("[MAIL]"))
        );
    }

    #[test]
    fn sets_keep_first_appearance_order_across_ttls() {
        let text = "a. 300 IN TXT \"x\"\na. 3600 IN A 192.0.2.1\na. 3600 IN TXT \"y\"\n";
        let output = sets("a", text).unwrap();
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("a. TXT ") && lines[1].starts_with("a. A "));
    }

    #[test]
    fn one_set_prints_its_lines_or_absent() {
        let output = set("w566.test.", "txt");
        assert_eq!(output, format!("{SPF}{}\n", hash_bytes(SPF.as_bytes())));
        // The W566 plan expected this digest for the same set (op_w566_c3).
        assert!(output.lines().last().unwrap().starts_with("9917fdd47e63"));
        assert_eq!(set("new.w566.test.", "A"), "absent\n");
    }

    #[test]
    fn a_line_that_is_not_a_record_is_refused() {
        let error = refusal(sets("w566.test", "w566.test. 3600 CH TXT x\n"));
        assert!(error.starts_with("not a record line"));
    }

    #[test]
    fn input_must_be_ascii_and_bounded() {
        let read = |bytes: &[u8]| decode(read_bounded(bytes, MAX_BYTES));
        assert_eq!(refusal(read("é\n".as_bytes())), "the zone is not ASCII");
        let large = vec![b'a'; MAX_BYTES + 1];
        assert_eq!(refusal(read(&large)), "the zone is larger than 1 MiB");
        assert_eq!(read(&large[1..]).unwrap().len(), MAX_BYTES);
    }

    #[test]
    fn python_line_breaks_split_lines() {
        assert_eq!(
            split_lines("a\r\nb\rc\x0bd\x1ce\n\nf"),
            ["a", "b", "c", "d", "e", "", "f"]
        );
        assert!(split_lines("").is_empty());
    }
}
