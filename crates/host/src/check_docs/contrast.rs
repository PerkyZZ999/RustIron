use std::{collections::HashMap, io, path::Path, sync::LazyLock};

use regex::Regex;

use super::{path_error, read_text};

static COLOR_BLOCK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^colors:\n((?:  .*\n)+)").expect("a valid fixed pattern"));
static SOLID_COLOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^  ([a-z0-9-]+): "(#[0-9A-Fa-f]{6})"$"#).expect("a valid fixed pattern")
});

pub(super) fn check(path: &Path, errors: &mut Vec<String>) -> io::Result<usize> {
    if !path.try_exists().map_err(|error| path_error(path, error))? {
        return Ok(0);
    }
    let text = read_text(path)?;
    let Some(block) = COLOR_BLOCK.captures(&text) else {
        errors.push("DESIGN.md: missing flat color roles for contrast checks".into());
        return Ok(0);
    };
    let colors = SOLID_COLOR
        .captures_iter(&block[1])
        .map(|capture| {
            let (_, [name, hex]) = capture.extract();
            (name, luminance(hex))
        })
        .collect::<HashMap<_, _>>();

    let mut pairs = 0;
    let mut compare = |foreground: &str, background: &str, minimum: f64| {
        pairs += 1;
        let (Some(&ink), Some(&surface)) = (colors.get(foreground), colors.get(background)) else {
            errors.push(format!(
                "DESIGN.md: missing solid role {foreground} or {background}"
            ));
            return;
        };
        let ratio = (ink.max(surface) + 0.05) / (ink.min(surface) + 0.05);
        if ratio < minimum {
            errors.push(format!(
                "DESIGN.md: {foreground} on {background}: {ratio:.2}:1 < {minimum:.1}:1"
            ));
        }
    };

    for theme in ["light", "dark"] {
        for surface in ["canvas", "surface", "subtle"] {
            let background = format!("{theme}-{surface}");
            for role in ["text", "muted"] {
                compare(&format!("{theme}-{role}"), &background, 4.5);
            }
            for role in ["focus", "border-strong"] {
                compare(&format!("{theme}-{role}"), &background, 3.0);
            }
        }
        for action in ["action", "action-hover"] {
            compare(
                &format!("{theme}-on-action"),
                &format!("{theme}-{action}"),
                4.5,
            );
        }
        compare(
            &format!("{theme}-warning"),
            &format!("{theme}-warning-surface"),
            4.5,
        );
        let surface = format!("{theme}-surface");
        for role in ["success", "warning", "error"] {
            compare(&format!("{theme}-{role}"), &surface, 4.5);
        }
        for role in ["cpu", "memory", "disk"] {
            compare(&format!("{theme}-{role}"), &surface, 3.0);
        }
    }
    compare("light-focus", "light-selection", 4.5);
    compare("dark-text", "dark-selection", 4.5);
    Ok(pairs)
}

fn luminance(color: &str) -> f64 {
    [1, 3, 5]
        .into_iter()
        .zip([0.2126, 0.7152, 0.0722])
        .map(|(index, weight)| {
            let value = f64::from(
                u8::from_str_radix(&color[index..index + 2], 16).expect("matched a hex color"),
            ) / 255.0;
            let linear = if value <= 0.04045 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            };
            linear * weight
        })
        .sum()
}
