//! `AuthMe` YAML message and help catalog, locale fallback, placeholders and colors (slice 1B).

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use soulshale_plugin::Text;
use yaml_rust2::{Yaml, YamlLoader};

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/embedded_messages.rs"));
}

/// Language codes whose `AuthMe` message file is not the language prefix of the client locale.
fn locale_override(locale: &str) -> Option<&'static str> {
    Some(match locale {
        "pt_br" => "br",
        "zh_cn" => "zhcn",
        "zh_tw" => "zhtw",
        "zh_hk" => "zhhk",
        _ => return None,
    })
}

/// Maps a Minecraft client locale (e.g. `fr_fr`, `pt_BR`) to an `AuthMe` language code.
///
/// Blank input returns `None` so callers fall back to the server language.
pub fn locale_code(client_locale: &str) -> Option<String> {
    let locale = client_locale.trim().to_ascii_lowercase();
    if locale.is_empty() {
        return None;
    }
    if let Some(mapped) = locale_override(&locale) {
        return Some(mapped.to_owned());
    }
    let prefix = locale.split('_').next().unwrap_or(locale.as_str());
    (!prefix.is_empty()).then(|| prefix.to_owned())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FileKind {
    Messages,
    Help,
}

impl FileKind {
    fn file_name(self, language: &str) -> String {
        match self {
            Self::Messages => format!("messages_{language}.yml"),
            Self::Help => format!("help_{language}.yml"),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Messages => "message",
            Self::Help => "help",
        }
    }
}

/// Flattened leaf strings of one YAML file (dotted key path -> text).
#[derive(Debug, Default)]
struct MessageFile {
    entries: HashMap<String, String>,
}

impl MessageFile {
    fn parse(text: &str) -> Result<Self, String> {
        let docs = YamlLoader::load_from_str(text).map_err(|e| format!("invalid YAML: {e}"))?;
        let Some(root) = docs.first() else {
            return Ok(Self::default());
        };
        let mut entries = HashMap::new();
        flatten(root, String::new(), &mut entries);
        Ok(Self { entries })
    }

    fn get(&self, path: &str) -> Option<&str> {
        self.entries.get(path).map(String::as_str)
    }
}

fn flatten(value: &Yaml, prefix: String, out: &mut HashMap<String, String>) {
    if let Yaml::Hash(hash) = value
        && !hash.is_empty()
    {
        for (key, child) in hash {
            let Some(name) = yaml_scalar(key) else {
                continue;
            };
            let path = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}.{name}")
            };
            flatten(child, path, out);
        }
        return;
    }
    if !prefix.is_empty()
        && let Some(text) = yaml_scalar(value)
    {
        out.insert(prefix, text);
    }
}

fn yaml_scalar(value: &Yaml) -> Option<String> {
    match value {
        Yaml::String(s) => Some(s.clone()),
        Yaml::Integer(i) => Some(i.to_string()),
        Yaml::Boolean(b) => Some(b.to_string()),
        Yaml::Real(r) => Some(r.clone()),
        _ => None,
    }
}

fn embedded_content(file_name: &str) -> Option<&'static str> {
    embedded::EMBEDDED_MESSAGES
        .iter()
        .find(|(name, _)| *name == file_name)
        .map(|(_, content)| *content)
}

fn safe_language(language: &str) -> bool {
    !language.is_empty()
        && language
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[derive(Debug)]
struct CatalogInner {
    data_dir: Option<PathBuf>,
    language: String,
    per_player_locale: bool,
    files: Mutex<HashMap<String, Option<Arc<MessageFile>>>>,
    missing_logged: Mutex<HashSet<String>>,
}

/// Message and help catalog. Cloning shares the parsed files and caches.
#[derive(Clone, Debug)]
pub struct Catalog {
    inner: Arc<CatalogInner>,
}

impl Default for Catalog {
    fn default() -> Self {
        Self::new(None, "en", true)
    }
}

impl Catalog {
    /// Builds a catalog for `data_dir`. Requested message files missing from
    /// `data_dir/messages` are written lazily from the embedded assets.
    pub fn new(
        data_dir: Option<&Path>,
        language: impl Into<String>,
        per_player_locale: bool,
    ) -> Self {
        Self {
            inner: Arc::new(CatalogInner {
                data_dir: data_dir.map(Path::to_path_buf),
                language: language.into(),
                per_player_locale,
                files: Mutex::new(HashMap::new()),
                missing_logged: Mutex::new(HashSet::new()),
            }),
        }
    }

    pub fn from_settings(data_dir: &Path, settings: &crate::settings::MessageSettings) -> Self {
        Self::new(
            Some(data_dir),
            settings.language.clone(),
            settings.per_player_locale,
        )
    }

    pub fn language(&self) -> &str {
        &self.inner.language
    }

    pub fn per_player_locale(&self) -> bool {
        self.inner.per_player_locale
    }

    /// Returns the raw message template for `path`, applying the fallback chain.
    ///
    /// Fallback order: requested player locale, server language, embedded English.
    /// A missing key is logged once and rendered as `Error retrieving message '<path>'`.
    pub fn message(&self, path: &str, locale: Option<&str>) -> String {
        if let Some(found) = self.lookup(FileKind::Messages, path, locale) {
            return found;
        }
        self.log_missing(FileKind::Messages, path);
        format!("Error retrieving message '{path}'")
    }

    /// Looks up a help text; `None` if the key exists in no file.
    pub fn help(&self, path: &str, locale: Option<&str>) -> Option<String> {
        self.lookup(FileKind::Help, path, locale)
    }

    /// Whether a help text exists for `path`.
    pub fn has_help(&self, path: &str, locale: Option<&str>) -> bool {
        self.help(path, locale).is_some()
    }

    /// Looks up a help text, logging and rendering an error string when missing.
    pub fn help_or_error(&self, path: &str, locale: Option<&str>) -> String {
        if let Some(found) = self.help(path, locale) {
            return found;
        }
        self.log_missing(FileKind::Help, path);
        format!("Error retrieving message '{path}'")
    }

    /// Renders a message as colored chat lines with single-pass `%tag` placeholders.
    pub fn render(
        &self,
        path: &str,
        locale: Option<&str>,
        placeholders: &[(&str, &str)],
    ) -> Vec<Text> {
        let template = self.message(path, locale);
        render_lines(&template, placeholders)
    }

    /// Renders a message as plain text (legacy color codes stripped, placeholders applied).
    pub fn plain_message(
        &self,
        path: &str,
        locale: Option<&str>,
        placeholders: &[(&str, &str)],
    ) -> String {
        let template = self.message(path, locale);
        render_plain(&template, placeholders)
    }

    fn lookup(&self, kind: FileKind, path: &str, locale: Option<&str>) -> Option<String> {
        let server = self.inner.language.as_str();
        if let Some(requested) = self.requested_language(locale)
            && requested != server
            && let Some(found) = self.lookup_language(kind, &requested, path)
        {
            return Some(found);
        }
        if let Some(found) = self.lookup_language(kind, server, path) {
            return Some(found);
        }
        self.lookup_embedded_english(kind, path)
    }

    fn requested_language(&self, locale: Option<&str>) -> Option<String> {
        if !self.inner.per_player_locale {
            return None;
        }
        locale.and_then(locale_code)
    }

    fn lookup_language(&self, kind: FileKind, language: &str, path: &str) -> Option<String> {
        if !safe_language(language) {
            return None;
        }
        let file_name = kind.file_name(language);
        let file = self.file(&file_name)?;
        file.get(path).map(str::to_owned)
    }

    fn lookup_embedded_english(&self, kind: FileKind, path: &str) -> Option<String> {
        let file_name = kind.file_name("en");
        let file = self.embedded_file(&file_name)?;
        file.get(path).map(str::to_owned)
    }

    fn file(&self, file_name: &str) -> Option<Arc<MessageFile>> {
        if let Some(cached) = self
            .inner
            .files
            .lock()
            .ok()
            .and_then(|cache| cache.get(file_name).cloned())
        {
            return cached;
        }
        let loaded = self.load_file(file_name);
        if let Ok(mut cache) = self.inner.files.lock() {
            cache.insert(file_name.to_owned(), loaded.clone());
        }
        loaded
    }

    fn embedded_file(&self, file_name: &str) -> Option<Arc<MessageFile>> {
        let key = format!("@{file_name}");
        if let Some(cached) = self
            .inner
            .files
            .lock()
            .ok()
            .and_then(|cache| cache.get(&key).cloned())
        {
            return cached;
        }
        let loaded = embedded_content(file_name)
            .and_then(|content| MessageFile::parse(content).ok().map(Arc::new));
        if let Ok(mut cache) = self.inner.files.lock() {
            cache.insert(key, loaded.clone());
        }
        loaded
    }

    fn load_file(&self, file_name: &str) -> Option<Arc<MessageFile>> {
        let mut data_path = None;
        if let Some(dir) = &self.inner.data_dir {
            let path = dir.join("messages").join(file_name);
            if path.is_file() {
                data_path = Some(path.clone());
                match fs::read_to_string(&path) {
                    Ok(text) => match MessageFile::parse(&text) {
                        Ok(file) => return Some(Arc::new(file)),
                        Err(e) => log::warn!("{}: invalid YAML: {e}", path.display()),
                    },
                    Err(e) => log::warn!("{}: {e}", path.display()),
                }
            }
        }
        let content = embedded_content(file_name)?;
        if let Some(dir) = &self.inner.data_dir {
            let path = dir.join("messages").join(file_name);
            if data_path.is_none()
                && !path.exists()
                && let Err(e) = write_embedded(&path, content)
            {
                log::warn!(
                    "{}: cannot export embedded message file: {e}",
                    path.display()
                );
            }
        }
        match MessageFile::parse(content) {
            Ok(file) => Some(Arc::new(file)),
            Err(e) => {
                log::warn!("embedded {file_name}: invalid YAML: {e}");
                None
            }
        }
    }

    fn log_missing(&self, kind: FileKind, path: &str) {
        let key = format!("{}:{path}", kind.label());
        let first = self
            .inner
            .missing_logged
            .lock()
            .is_ok_and(|mut logged| logged.insert(key));
        if first {
            log::warn!(
                "Missing {} key '{path}' (language '{}')",
                kind.label(),
                self.inner.language
            );
        }
    }
}

fn write_embedded(path: &Path, content: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)
}

/// Renders an `AuthMe` template: single-pass `%tag`/`%tag%` replacement, `%nl%` line
/// splits and `&`/`&#rrggbb` colors.
pub fn render_lines(template: &str, placeholders: &[(&str, &str)]) -> Vec<Text> {
    let replaced = replace_percent_tags(template, placeholders);
    render_plain_lines(&replaced)
}

/// Renders `welcome.txt`: single-pass `{TAG}` replacement, color translation and
/// one `Text` per line.
pub fn render_welcome(template: &str, tags: &[(&str, &str)]) -> Vec<Text> {
    let replaced = replace_braced_tags(template, tags);
    render_plain_lines(&replaced)
}

/// Strips legacy color codes: digit and hex colors, formatting codes, and reset.
pub fn strip_legacy_colors(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '&' {
            out.push(c);
            continue;
        }
        let Some(&next) = chars.peek() else {
            out.push('&');
            continue;
        };
        if next == '#' {
            let mut probe = chars.clone();
            probe.next();
            let hex: String = probe.by_ref().take(6).collect();
            if hex.len() == 6 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                chars.next();
                for _ in 0..6 {
                    chars.next();
                }
                continue;
            }
            out.push('&');
            continue;
        }
        let lower = next.to_ascii_lowercase();
        if matches!(lower, '0'..='9' | 'a'..='f' | 'k'..='o' | 'r') {
            chars.next();
            continue;
        }
        out.push('&');
    }
    out
}

/// Renders a template as plain text without color codes.
pub fn render_plain(template: &str, placeholders: &[(&str, &str)]) -> String {
    strip_legacy_colors(&replace_percent_tags(template, placeholders))
}

/// Extracts the visible words from a [`Text`], suitable for console output.
pub fn text_plain(text: &Text) -> String {
    if !text.is_json() {
        return text.as_str().to_owned();
    }
    let mut out = String::new();
    let mut rest = text.as_str();
    while let Some(index) = rest.find("\"text\"") {
        let after_key = &rest[index + 6..];
        let after_key = after_key.trim_start();
        let Some(after_colon) = after_key.strip_prefix(':') else {
            rest = after_key;
            continue;
        };
        let after_colon = after_colon.trim_start();
        let Some(quoted) = after_colon.strip_prefix('"') else {
            rest = after_colon;
            continue;
        };
        let (decoded, consumed) = decode_json_string(quoted);
        out.push_str(&decoded);
        rest = &quoted[consumed..];
    }
    out
}

fn decode_json_string(input: &str) -> (String, usize) {
    let mut out = String::new();
    let mut chars = input.char_indices().peekable();
    while let Some((index, c)) = chars.next() {
        match c {
            '"' => return (out, index + 1),
            '\\' => match chars.next().map(|(_, escaped)| escaped) {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('b') => out.push('\u{0008}'),
                Some('f') => out.push('\u{000c}'),
                Some('u') => {
                    let hex: String = chars.by_ref().take(4).map(|(_, h)| h).collect();
                    if let Some(ch) = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                        out.push(ch);
                    }
                }
                Some(other) => out.push(other),
                None => break,
            },
            other => out.push(other),
        }
    }
    (out, input.len())
}

fn render_plain_lines(text: &str) -> Vec<Text> {
    if text.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<&str> = text
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .collect();
    while lines.last() == Some(&"") {
        lines.pop();
    }
    lines
        .into_iter()
        .map(|line| Text::mini(&legacy_colors_to_markup(line)))
        .collect()
}

fn normalize_candidates<'a>(placeholders: &'a [(&'a str, &'a str)]) -> Vec<(String, &'a str)> {
    let mut candidates: Vec<(String, &str)> = Vec::with_capacity(placeholders.len() * 2);
    for (name, value) in placeholders {
        let bare = name.trim_matches('%');
        if bare.is_empty() {
            continue;
        }
        let long = format!("%{bare}%");
        let short = format!("%{bare}");
        if !candidates.iter().any(|(tag, _)| *tag == short) {
            candidates.push((short, *value));
        }
        if !candidates.iter().any(|(tag, _)| tag == &long) {
            candidates.push((long, *value));
        }
    }
    candidates.sort_by_key(|candidate| Reverse(candidate.0.len()));
    candidates
}

fn replace_percent_tags(template: &str, placeholders: &[(&str, &str)]) -> String {
    let candidates = normalize_candidates(placeholders);
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(pos) = rest.find('%') {
        out.push_str(&rest[..pos]);
        rest = &rest[pos..];
        if let Some(after) = rest.strip_prefix("%nl%") {
            out.push('\n');
            rest = after;
            continue;
        }
        if let Some((tag, value)) = candidates.iter().find(|(tag, _)| rest.starts_with(tag)) {
            out.push_str(value);
            rest = &rest[tag.len()..];
            continue;
        }
        out.push('%');
        rest = &rest[1..];
    }
    out.push_str(rest);
    out
}

fn replace_braced_tags(template: &str, tags: &[(&str, &str)]) -> String {
    let mut candidates: Vec<(String, &str)> = Vec::with_capacity(tags.len());
    for (name, value) in tags {
        let name = name.trim_matches(['{', '}']);
        if name.is_empty() {
            continue;
        }
        candidates.push((format!("{{{name}}}"), *value));
    }
    candidates.sort_by_key(|candidate| Reverse(candidate.0.len()));
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(pos) = rest.find('{') {
        out.push_str(&rest[..pos]);
        rest = &rest[pos..];
        if let Some((tag, value)) = candidates.iter().find(|(tag, _)| rest.starts_with(tag)) {
            out.push_str(value);
            rest = &rest[tag.len()..];
            continue;
        }
        out.push('{');
        rest = &rest[1..];
    }
    out.push_str(rest);
    out
}

/// Converts legacy `&` color codes (and `&#rrggbb`) into `soulshale_plugin::Text` mini markup.
pub fn legacy_colors_to_markup(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.push_str("\\\\"),
            '<' => out.push_str("\\<"),
            '&' => {
                let Some(&next) = chars.peek() else {
                    out.push('&');
                    continue;
                };
                if next == '#' {
                    let mut probe = chars.clone();
                    probe.next();
                    let hex: String = probe.by_ref().take(6).collect();
                    if hex.len() == 6 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        chars.next();
                        for _ in 0..6 {
                            chars.next();
                        }
                        let _ = write!(out, "<reset><#{hex}>");
                        continue;
                    }
                    out.push('&');
                    continue;
                }
                let lower = next.to_ascii_lowercase();
                let tag = match lower {
                    '0' => Some("<reset><black>"),
                    '1' => Some("<reset><dark_blue>"),
                    '2' => Some("<reset><dark_green>"),
                    '3' => Some("<reset><dark_aqua>"),
                    '4' => Some("<reset><dark_red>"),
                    '5' => Some("<reset><dark_purple>"),
                    '6' => Some("<reset><gold>"),
                    '7' => Some("<reset><gray>"),
                    '8' => Some("<reset><dark_gray>"),
                    '9' => Some("<reset><blue>"),
                    'a' => Some("<reset><green>"),
                    'b' => Some("<reset><aqua>"),
                    'c' => Some("<reset><red>"),
                    'd' => Some("<reset><light_purple>"),
                    'e' => Some("<reset><yellow>"),
                    'f' => Some("<reset><white>"),
                    'k' => Some("<obf>"),
                    'l' => Some("<bold>"),
                    'm' => Some("<st>"),
                    'n' => Some("<u>"),
                    'o' => Some("<i>"),
                    'r' => Some("<reset>"),
                    _ => None,
                };
                if let Some(tag) = tag {
                    chars.next();
                    out.push_str(tag);
                } else {
                    out.push('&');
                }
            }
            _ => out.push(c),
        }
    }
    out
}
