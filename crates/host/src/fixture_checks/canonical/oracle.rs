//! A JSON oracle for the restricted, unsigned fixture profile.
//!
//! This reads and writes fixture payloads independently of the product decoder
//! and serializer. The outer fixture catalogs use normal Serde decoding.

mod parse;

use std::{fmt::Write as _, io};

use serde_json::Value;

use super::super::require;

pub(super) use parse::parse;

pub(super) fn compact(value: &Value, allow_null: bool) -> io::Result<String> {
    let mut out = String::new();
    write_value(value, &mut out, allow_null)?;
    Ok(out)
}

fn write_value(value: &Value, out: &mut String, allow_null: bool) -> io::Result<()> {
    match value {
        Value::Object(map) => {
            let mut members: Vec<_> = map.iter().collect();
            members.sort_unstable_by_key(|(key, _)| *key);
            out.push('{');
            for (index, (key, value)) in members.into_iter().enumerate() {
                require(key.bytes().all(|byte| matches!(byte, b' '..=b'~')), || {
                    "expected printable ASCII member names for the compact fixture".into()
                })?;
                separator(out, index);
                write_string(key, out);
                out.push(':');
                write_value(value, out, allow_null)?;
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                separator(out, index);
                write_value(item, out, allow_null)?;
            }
            out.push(']');
        }
        Value::String(text) => write_string(text, out),
        Value::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
        Value::Number(number) => {
            let unsigned = number
                .as_u64()
                .ok_or_else(|| io::Error::other("compact fixture requires an unsigned integer"))?;
            write!(out, "{unsigned}").expect("writing to a String");
        }
        Value::Null if allow_null => out.push_str("null"),
        Value::Null => return Err(io::Error::other("unexpected null in the compact fixture")),
    }
    Ok(())
}

fn separator(out: &mut String, index: usize) {
    if index != 0 {
        out.push(',');
    }
}

fn write_string(text: &str, out: &mut String) {
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{00}'..='\u{1f}' => {
                write!(out, "\\u{:04x}", u32::from(character)).expect("writing to a String");
            }
            _ => out.push(character),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_ambiguous_objects_and_out_of_profile_tokens() {
        for (document, rule) in [
            (r#"{"a":[{"x":1,"\u0078":2}]}"#, "duplicate"),
            (r#"{"a":01}"#, "leading zero"),
            (r#"{"a":-0}"#, "invalid value"),
            (r#"{"a":1.0}"#, "non-integer"),
            (r#"{"a":1e0}"#, "non-integer"),
            (r#"{"a":9007199254740992}"#, "unsigned limit"),
            (r#"{"a":"\udc00"}"#, "invalid Unicode escape"),
            (r#"{"a":"\ud800"}"#, "missing low surrogate"),
            (r#"{"a":1,}"#, "expected object key"),
            ("{} {}", "trailing"),
        ] {
            assert!(
                parse(document).unwrap_err().to_string().contains(rule),
                "{document}"
            );
        }
    }

    #[test]
    fn compact_output_sorts_recursive_ascii_keys_and_preserves_string_scalars() {
        let fixture = parse(r#"{"z":null, "a": [{"q":"\ud83d\ude00\u000f\n","e":"é"}]}"#).unwrap();
        assert_eq!(
            compact(&fixture, true).unwrap(),
            r#"{"a":[{"e":"é","q":"😀\u000f\n"}],"z":null}"#
        );
        assert!(
            compact(&fixture, false)
                .unwrap_err()
                .to_string()
                .contains("unexpected null")
        );
        let unicode = parse(r#"{"é":1}"#).unwrap();
        assert!(
            compact(&unicode, true)
                .unwrap_err()
                .to_string()
                .contains("printable ASCII")
        );
    }

    #[test]
    fn fixture_nesting_counts_the_root_object() {
        let bounded = format!("{{\"items\":{}0{}}}", "[".repeat(31), "]".repeat(31));
        assert!(parse(&bounded).is_ok());
        let excess = format!("{{\"items\":{}0{}}}", "[".repeat(32), "]".repeat(32));
        assert!(
            parse(&excess)
                .unwrap_err()
                .to_string()
                .contains("nesting limit")
        );
    }
}
