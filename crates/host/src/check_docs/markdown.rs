use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    io,
    path::{Path, PathBuf},
    sync::LazyLock,
};

use percent_encoding::percent_decode_str;
use regex::Regex;

use super::{path_error, read_text};

static LINKS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\]\(([^)]+)\)").expect("a valid fixed pattern"));
static SCHEME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z][A-Za-z0-9+.-]*:").expect("a valid fixed pattern"));
static LINE_SUFFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r":\d+(?:-\d+)?(\n?)$").expect("a valid fixed pattern"));
static HEADINGS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^#{1,6}\s+(.+?)\s*#*\s*$").expect("a valid fixed pattern"));
static INLINE_LINK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[([^\]]+)\]\([^)]+\)").expect("a valid fixed pattern"));
static EMPHASIS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\*\*|__|~~").expect("a valid fixed pattern"));
static SLUG_CHARS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^\p{L}\p{N} _-]").expect("a valid fixed pattern"));
static LINE_BREAK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[\n\x0b\x0c\x1c-\x1e\u{85}\u{2028}\u{2029}]").expect("a valid fixed pattern")
});

pub(super) struct Markdown<'a> {
    root: &'a Path,
    errors: &'a mut Vec<String>,
    anchors: HashMap<PathBuf, HashSet<String>>,
}

impl<'a> Markdown<'a> {
    pub(super) fn new(root: &'a Path, errors: &'a mut Vec<String>) -> Self {
        Self {
            root,
            errors,
            anchors: HashMap::new(),
        }
    }

    pub(super) fn document(&mut self, path: &Path) -> io::Result<usize> {
        let content = read_text(path)?;
        let display = path.strip_prefix(self.root).unwrap_or(path).display();
        if content.matches("```").count() % 2 != 0 {
            self.errors
                .push(format!("{display}: unbalanced code fences"));
        }
        for (index, line) in LINE_BREAK.split(&content).enumerate() {
            let trailing = &line[line.trim_end_matches([' ', '\t']).len()..];
            if !trailing.is_empty() && trailing != "  " {
                self.errors.push(format!(
                    "{display}:{}: accidental trailing whitespace",
                    index + 1
                ));
            }
        }

        let mut self_anchors: Option<HashSet<String>> = None;
        let mut count = 0;
        for capture in LINKS.captures_iter(&content) {
            let target = capture[1].trim().trim_matches(['<', '>']);
            if SCHEME.is_match(target) {
                continue;
            }
            let (raw_path, raw_fragment) = target.split_once('#').unwrap_or((target, ""));
            let fragment = percent_decode_str(raw_fragment)
                .decode_utf8_lossy()
                .trim()
                .to_lowercase();

            let problem = if target.starts_with('#') {
                if fragment.is_empty() {
                    continue;
                }
                count += 1;
                let anchors = self_anchors.get_or_insert_with(|| collect_anchors(&content));
                (!anchors.contains(&fragment)).then(|| format!("missing anchor #{raw_fragment}"))
            } else {
                let decoded = percent_decode_str(raw_path).decode_utf8_lossy();
                let relative = LINE_SUFFIX.replace(&decoded, "$1");
                if relative.is_empty() {
                    continue;
                }
                count += 1;
                let candidate = path.parent().unwrap_or(self.root).join(relative.as_ref());
                self.check_target(&candidate, target, &fragment)?
            };
            if let Some(problem) = problem {
                let start = capture.get(0).expect("the link matched").start();
                let line = content[..start].matches('\n').count() + 1;
                self.errors.push(format!("{display}:{line}: {problem}"));
            }
        }
        Ok(count)
    }

    fn check_target(
        &mut self,
        candidate: &Path,
        target: &str,
        fragment: &str,
    ) -> io::Result<Option<String>> {
        let metadata = match candidate.metadata() {
            Ok(metadata) => metadata,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(Some(format!("missing {target}")));
            }
            Err(error) => return Err(path_error(candidate, error)),
        };
        if !fragment.is_empty()
            && metadata.is_file()
            && candidate
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("md"))
            && !self.has_anchor(candidate, fragment)?
        {
            return Ok(Some(format!("missing anchor {target}")));
        }
        Ok(None)
    }

    fn has_anchor(&mut self, path: &Path, fragment: &str) -> io::Result<bool> {
        let resolved = path
            .canonicalize()
            .map_err(|error| path_error(path, error))?;
        let anchors = match self.anchors.entry(resolved) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let anchors = collect_anchors(&read_text(entry.key())?);
                entry.insert(anchors)
            }
        };
        Ok(anchors.contains(fragment))
    }
}

fn collect_anchors(content: &str) -> HashSet<String> {
    let mut counts = HashMap::new();
    let mut anchors = HashSet::new();
    let mut in_fence = false;
    for line in LINE_BREAK.split(content) {
        let stripped = line.trim_start();
        if stripped.starts_with("```") || stripped.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if let Some(heading) = HEADINGS.captures(line) {
            let slug = slugify(&heading[1]);
            if !slug.is_empty() {
                let seen = counts.entry(slug.clone()).or_insert(0);
                anchors.insert(if *seen == 0 {
                    slug
                } else {
                    format!("{slug}-{seen}")
                });
                *seen += 1;
            }
        }
    }
    anchors
}

fn slugify(heading: &str) -> String {
    let label = INLINE_LINK.replace_all(heading, "$1").replace('`', "");
    let text = EMPHASIS
        .replace_all(&label, "")
        .replace('*', "")
        .trim()
        .to_lowercase();
    SLUG_CHARS.replace_all(&text, "").replace(' ', "-")
}
