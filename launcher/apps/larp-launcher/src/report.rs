mod save;
use super::*;
use larp_settings::lmb_config::{LmbConfig, TomlValue};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use regex::Regex;
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    io::{Cursor, Seek, SeekFrom},
    sync::OnceLock,
};
const LOG: u64 = 2 << 20;
const ZIP: usize = 16 << 20;
const MAX_TRANSITIONS: usize = 64;
const MAX_CACHE_SCAN_DEPTH: usize = 3;
const MAX_CACHE_SCAN_ENTRIES: usize = 4096;

pub fn decode(code: u32) -> &'static str {
    match code {
        0x887a0006 => "Graphics device hung. Try a clean session without frame generation or mods.",
        0xc0000005 => "Access violation. Try the last working settings.",
        1 => "Generic exit 1. Verify signed files and check Windows Security for matching events.",
        0 => "Clean exit",
        _ => "Unclassified exit",
    }
}
fn code(s: &str) -> Option<u32> {
    if let Some(v) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(v, 16).ok()
    } else {
        s.parse::<i32>()
            .map(|n| n as u32)
            .ok()
            .or_else(|| s.parse().ok())
    }
}
fn valid_release(build: &str) -> bool {
    !build.is_empty()
        && build.len() <= 48
        && build
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
        && build.bytes().any(|b| b.is_ascii_digit())
}
pub fn issue_url(build: &str, crash: u32) -> Result<String> {
    ensure!(valid_release(build));
    let title = format!("Launch problem {build}");
    let body = format!("Build {build}\nExit 0x{crash:08X}\n{}", decode(crash));
    let s = format!(
        "https://github.com/larp-more-better/larp-more-better/issues/new?title={}&body={}",
        utf8_percent_encode(&title, NON_ALPHANUMERIC),
        utf8_percent_encode(&body, NON_ALPHANUMERIC)
    );
    ensure!(s.len() <= 1800);
    Ok(s)
}

struct SanitizeRegexes {
    ansi: Regex,
    display_dev: Regex,
    quoted_win_user: Regex,
    single_win_user: Regex,
    quoted_unix_user: Regex,
    single_unix_user: Regex,
    win_user: Regex,
    unix_user: Regex,
    bare_user_seg: Regex,
    url: Regex,
    quoted_unc: Regex,
    single_unc: Regex,
    unc: Regex,
    quoted_drive: Regex,
    single_drive: Regex,
    drive: Regex,
    email: Regex,
    bearer: Regex,
    token_kv: Regex,
    bearer_stray: Regex,
    token_stray: Regex,
    steam64: Regex,
    steam3: Regex,
    steam_userdata: Regex,
    refresh_at: Regex,
    multi_slash: Regex,
}

fn regexes() -> &'static SanitizeRegexes {
    static RE: OnceLock<SanitizeRegexes> = OnceLock::new();
    RE.get_or_init(|| SanitizeRegexes {
        ansi: Regex::new(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
            .unwrap(),
        display_dev: Regex::new(r"(?i)(?:\\+\.\\+|/+\./+)(DISPLAY\d+)").unwrap(),
        quoted_win_user: Regex::new(
            r#"(?i)"(?:\\+\?\\)?[a-z]:[\\/]+(?:users|home)[\\/]+[^"\r\n]+""#,
        )
        .unwrap(),
        single_win_user: Regex::new(
            r#"(?i)'(?:\\+\?\\)?[a-z]:[\\/]+(?:users|home)[\\/]+[^'\r\n]+'"#,
        )
        .unwrap(),
        quoted_unix_user: Regex::new(r#"(?i)"/(?:users|home)/[^"\r\n]+""#).unwrap(),
        single_unix_user: Regex::new(r#"(?i)'/(?:users|home)/[^'\r\n]+'"#).unwrap(),
        win_user: Regex::new(
            r#"(?i)(?:\\+\?\\)?[a-z]:[\\/]+(?:users|home)[\\/]+[^\s"'<>|;,\)\]]+"#,
        )
        .unwrap(),
        unix_user: Regex::new(r#"(?i)/(?:users|home)/[^\s"'<>|;,\)\]]+"#).unwrap(),
        bare_user_seg: Regex::new(r#"(?i)[\\/]+(?:users|home)[\\/]+[^\s"'<>|;,\)\]]*"#).unwrap(),
        url: Regex::new(r#"(?i)\b[a-z][a-z0-9+.-]{1,15}://[^\s"'<>|;,\)\]]+"#).unwrap(),
        quoted_unc: Regex::new(r#"(?i)"(?:\\\\\?\\[^"\r\n]+|\\\\[^"\\\r\n]+\\[^"\r\n]+)""#)
            .unwrap(),
        single_unc: Regex::new(r#"(?i)'(?:\\\\\?\\[^'\r\n]+|\\\\[^'\\\r\n]+\\[^'\r\n]+)'"#)
            .unwrap(),
        unc: Regex::new(
            r#"(?i)(?:\\\\\?\\[^\s"'<>|;,\)\]]+|\\\\[^\s\\/"'<>|;,\)\]]+[\\/][^\s"'<>|;,\)\]]+)"#,
        )
        .unwrap(),
        quoted_drive: Regex::new(r#"(?i)"[a-z]:[\\/][^"\r\n]*""#).unwrap(),
        single_drive: Regex::new(r#"(?i)'[a-z]:[\\/][^'\r\n]*'"#).unwrap(),
        drive: Regex::new(r#"(?i)\b[a-z]:[\\/][^\s"'<>|;,\)\]]*"#).unwrap(),
        email: Regex::new(r"(?i)\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b").unwrap(),
        bearer: Regex::new(r#"(?i)\bbearer\s+[^\s"'<>|;,\)\]]+"#).unwrap(),
        token_kv: Regex::new(
            r#"(?i)\b(?:access_?token|refresh_?token|auth_?token|id_?token|token|api[_-]?key|secret|password|passwd)\s*=\s*[^\s"'<>|;,\)\]]+"#,
        )
        .unwrap(),
        bearer_stray: Regex::new(r"(?i)\bbearer\s+").unwrap(),
        token_stray: Regex::new(r"(?i)\btoken=").unwrap(),
        steam64: Regex::new(r"\b7656119[0-9]{10}\b").unwrap(),
        steam3: Regex::new(r"(?i)\[u:1:[0-9]+(?::[0-9]+)?\]").unwrap(),
        steam_userdata: Regex::new(r"(?i)\buserdata[\\/][0-9]+\b").unwrap(),
        refresh_at: Regex::new(r"(?i)(\d+)\s*@\s*(\d+(?:\.\d+)?\s*(?:hz|fps))\b").unwrap(),
        multi_slash: Regex::new(r"(?:\\{2,}|/{2,})").unwrap(),
    })
}

fn bare_root_path(path: &str) -> bool {
    let rest = path
        .strip_prefix(|c: char| c.is_ascii_alphabetic())
        .and_then(|r| r.strip_prefix(':'))
        .unwrap_or(path);
    let mut parts = rest.split(['\\', '/']).filter(|s| !s.is_empty());
    match (parts.next(), parts.next()) {
        (None, _) => true,
        (Some(first), None) => {
            first.eq_ignore_ascii_case("users") || first.eq_ignore_ascii_case("home")
        }
        _ => false,
    }
}

fn replace_ci(hay: &str, needle: &str, with: &str) -> String {
    if needle.is_empty() {
        return hay.to_owned();
    }
    if !needle.is_ascii() {
        return hay.replace(needle, with);
    }
    let (h, n) = (hay.as_bytes(), needle.as_bytes());
    let mut out = String::with_capacity(hay.len());
    let (mut i, mut copied) = (0, 0);
    while i + n.len() <= h.len() {
        if h[i..i + n.len()].eq_ignore_ascii_case(n) {
            out.push_str(&hay[copied..i]);
            out.push_str(with);
            i += n.len();
            copied = i;
        } else {
            i += 1;
        }
    }
    out.push_str(&hay[copied..]);
    out
}

struct Scrubber {
    roots: Vec<(String, &'static str)>,
    canaries: Vec<String>,
    host: Option<String>,
    user: Option<String>,
}

impl Scrubber {
    fn for_report(root: &Path, cfg: Option<&LmbConfig>, canaries: &[&str]) -> Self {
        let mut s = Self {
            roots: Vec::new(),
            canaries: Vec::new(),
            host: std::env::var("COMPUTERNAME")
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| v.chars().count() >= 2),
            user: ["USERNAME", "USER"]
                .into_iter()
                .filter_map(|k| std::env::var(k).ok())
                .map(|v| v.trim().to_owned())
                .find(|v| include_canary("USERNAME", v)),
        };
        s.add_root(&root.to_string_lossy(), "<ROOT>");
        if let Ok(resolved) = resolved_root(root) {
            s.add_root(&resolved.to_string_lossy(), "<ROOT>");
        }
        for key in ["USERPROFILE", "HOME", "HOMEPATH"] {
            if let Ok(val) = std::env::var(key) {
                s.add_root(&val, "<HOME>");
            }
        }
        if let Some(cfg) = cfg {
            s.add_root(&cfg.meta.game_dir, "<GAME_DIR>");
            s.add_root(&cfg.meta.cache_dir, "<CACHE_DIR>");
            s.add_root(&cfg.meta.old_cache_dir, "<CACHE_DIR>");
            if let Some(ovr) = cfg.overrides.get("LARP_CACHE_DIR") {
                s.add_root(ovr, "<CACHE_DIR>");
            }
        }
        for &canary in canaries {
            let trimmed = canary.trim();
            if trimmed.is_empty() || bare_root_path(trimmed) {
                continue;
            }
            if trimmed.contains(['\\', '/']) {
                s.add_root(trimmed, "<PATH>");
            } else if !s
                .canaries
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(trimmed))
            {
                s.canaries.push(trimmed.to_owned());
            }
        }
        s.roots.sort_by_key(|(p, _)| std::cmp::Reverse(p.len()));
        s.canaries.sort_by_key(|c| std::cmp::Reverse(c.len()));
        s
    }

    fn add_root(&mut self, raw: &str, tag: &'static str) {
        let trimmed = raw.trim().trim_end_matches(['\\', '/']);
        let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
        for base in [trimmed, stripped] {
            if base.len() < 3 || bare_root_path(base) {
                continue;
            }
            for form in [
                base.to_owned(),
                base.replace('\\', "/"),
                base.replace('/', "\\"),
                base.replace(['/', '\\'], r"\\"),
            ] {
                if !self
                    .roots
                    .iter()
                    .any(|(existing, _)| existing.eq_ignore_ascii_case(&form))
                {
                    self.roots.push((form, tag));
                }
            }
        }
    }

    fn scrub_line(&self, line: &str) -> String {
        let re = regexes();
        let stripped = re.ansi.replace_all(line, "");
        let mut s = stripped.trim_end_matches('\r').to_owned();
        s = re.display_dev.replace_all(&s, "$1").into_owned();
        for (root, tag) in &self.roots {
            s = replace_ci(&s, root, tag);
        }
        s = re
            .quoted_win_user
            .replace_all(&s, "\"<USER_PATH>\"")
            .into_owned();
        s = re
            .single_win_user
            .replace_all(&s, "'<USER_PATH>'")
            .into_owned();
        s = re
            .quoted_unix_user
            .replace_all(&s, "\"<USER_PATH>\"")
            .into_owned();
        s = re
            .single_unix_user
            .replace_all(&s, "'<USER_PATH>'")
            .into_owned();
        s = re.win_user.replace_all(&s, "<USER_PATH>").into_owned();
        s = re.unix_user.replace_all(&s, "<USER_PATH>").into_owned();
        s = re.bare_user_seg.replace_all(&s, "<USER_PATH>").into_owned();
        s = re.url.replace_all(&s, "<URL>").into_owned();
        s = re.quoted_unc.replace_all(&s, "\"<PATH>\"").into_owned();
        s = re.single_unc.replace_all(&s, "'<PATH>'").into_owned();
        s = re.unc.replace_all(&s, "<PATH>").into_owned();
        s = re.quoted_drive.replace_all(&s, "\"<PATH>\"").into_owned();
        s = re.single_drive.replace_all(&s, "'<PATH>'").into_owned();
        s = re.drive.replace_all(&s, "<PATH>").into_owned();
        s = re.email.replace_all(&s, "<EMAIL>").into_owned();
        s = re.bearer.replace_all(&s, "<REDACTED_TOKEN>").into_owned();
        s = re.token_kv.replace_all(&s, "<REDACTED_TOKEN>").into_owned();
        s = re.steam64.replace_all(&s, "<STEAM_ID>").into_owned();
        s = re.steam3.replace_all(&s, "<STEAM_ID>").into_owned();
        s = re
            .steam_userdata
            .replace_all(&s, "userdata/<STEAM_ID>")
            .into_owned();
        if let Some(host) = &self.host {
            s = replace_ci(&s, host, "<HOST>");
        }
        if let Some(user) = &self.user {
            s = replace_ci(&s, user, "<USER>");
        }
        for canary in &self.canaries {
            s = replace_ci(&s, canary, "<REDACTED>");
        }
        s = re.refresh_at.replace_all(&s, "$1 $2").into_owned();
        s = re
            .bearer_stray
            .replace_all(&s, "<REDACTED_TOKEN> ")
            .into_owned();
        s = re
            .token_stray
            .replace_all(&s, "<REDACTED_TOKEN>")
            .into_owned();
        if s.contains('@') {
            s = s.replace('@', " at ");
        }
        if s.contains("\\\\") || s.contains("//") {
            s = re.multi_slash.replace_all(&s, "/").into_owned();
        }
        if s.contains(":/") || s.contains(":\\") {
            s = s.replace(":/", ": ").replace(":\\", ": ");
        }
        s
    }

    fn scrub_text(&self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        for line in text.lines() {
            out.push_str(&self.scrub_line(line));
            out.push('\n');
        }
        out
    }

    fn scrub_json_str(&self, s: &str) -> String {
        self.scrub_line(s).replace('\\', "/")
    }

    fn scrub_json_value(&self, v: &mut Value) {
        match v {
            Value::String(s) => *s = self.scrub_json_str(s),
            Value::Array(items) => {
                for item in items {
                    self.scrub_json_value(item);
                }
            }
            Value::Object(map) => {
                for val in map.values_mut() {
                    self.scrub_json_value(val);
                }
            }
            _ => {}
        }
    }
}

fn strip_ansi(s: &str) -> Cow<'_, str> {
    regexes().ansi.replace_all(s, "")
}

fn is_known_crash_code(n: u32) -> bool {
    matches!(
        n,
        0x887a0005
            | 0x887a0006
            | 0x887a0007
            | 0xc0000005
            | 0xc000001d
            | 0xc00000fd
            | 0xc0000409
    )
}

fn trim_token_punct(tok: &str) -> &str {
    tok.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ',' | ';' | ':' | '"' | '\''))
}

fn detect_crash_code(stripped_line: &str) -> Option<u32> {
    let mut found = None;
    let tokens: Vec<&str> = stripped_line.split_whitespace().collect();
    for (idx, raw) in tokens.iter().enumerate() {
        let tok = trim_token_punct(raw);
        if let Some((k, v)) = tok.split_once('=') {
            if k.eq_ignore_ascii_case("exit_code")
                || k.eq_ignore_ascii_case("exception_code")
                || k.eq_ignore_ascii_case("exception")
            {
                if let Some(n) = code(trim_token_punct(v)) {
                    found = Some(n);
                }
            }
            continue;
        }
        if tok.eq_ignore_ascii_case("exit")
            || tok.eq_ignore_ascii_case("exit_code")
            || tok.eq_ignore_ascii_case("exception")
            || tok.eq_ignore_ascii_case("exceptioncode")
        {
            if let Some(next) = tokens.get(idx + 1).and_then(|t| code(trim_token_punct(t))) {
                found = Some(next);
                continue;
            }
        }
        if let Some(n) = code(tok).filter(|&n| is_known_crash_code(n)) {
            found = Some(n);
        }
    }
    found
}

/// Line-preserving log sanitizer: strips ANSI escapes, redacts user/drive/install paths,
/// emails, tokens, hostnames, and Steam IDs while keeping bounded log content and scanning
/// anywhere on each line for crash/exit codes.
fn sanitize_with(raw: &[u8], scrubber: &Scrubber) -> (String, Option<u32>) {
    let text = String::from_utf8_lossy(raw);
    let mut out = String::with_capacity(text.len().min(LOG as usize));
    let mut crash = None;
    for line in text.lines() {
        let stripped = strip_ansi(line);
        if let Some(n) = detect_crash_code(&stripped) {
            crash = Some(n);
        }
        let clean = scrubber.scrub_line(&stripped);
        out.push_str(&clean);
        out.push('\n');
    }
    let limit = LOG as usize;
    if out.len() > limit {
        let mut cut = out.len() - limit;
        while cut < out.len() && !out.is_char_boundary(cut) {
            cut += 1;
        }
        if let Some(nl) = out[cut..].find('\n') {
            cut += nl + 1;
        }
        out.drain(..cut);
    }
    (out, crash)
}

fn sanitize_display_device(device: &str, scrubber: &Scrubber) -> String {
    let re = regexes();
    let normalized = re.display_dev.replace_all(device.trim(), "$1");
    scrubber.scrub_json_str(&normalized)
}

fn is_path_like_override(key: &str, val: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    let key_sensitive = [
        "_DIR",
        "_PATH",
        "_FILE",
        "_ROOT",
        "_HOME",
        "_LOG",
        "_EXE",
        "_DLL",
        "_URL",
        "_URI",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "API_KEY",
        "AUTH_KEY",
    ]
    .iter()
    .any(|suf| upper.ends_with(suf) || upper.contains(suf))
        || matches!(
            upper.as_str(),
            "USERPROFILE" | "HOME" | "HOMEPATH" | "USERNAME" | "COMPUTERNAME" | "APPDATA" | "LOCALAPPDATA"
        );
    if key_sensitive {
        return true;
    }
    let trimmed = val.trim();
    let low = trimmed.to_ascii_lowercase();
    let canon = low.replace('\\', "/");
    trimmed.starts_with('/')
        || trimmed.starts_with("~/")
        || trimmed.starts_with(r"\\")
        || canon.contains(":/")
        || canon.contains("/users/")
        || canon.contains("/home/")
        || low.contains('@')
}

fn scrub_toml_value(key: &str, val: &mut TomlValue, scrubber: &Scrubber) {
    match val {
        TomlValue::Str(s) => {
            if !s.is_empty() && is_path_like_override(key, s) {
                *s = "<REDACTED>".into();
            } else {
                *s = scrubber.scrub_json_str(s);
            }
        }
        TomlValue::Array(items) => {
            for item in items {
                if !item.is_empty() && is_path_like_override(key, item) {
                    *item = "<REDACTED>".into();
                } else {
                    *item = scrubber.scrub_json_str(item);
                }
            }
        }
        _ => {}
    }
}

fn scrub_lmb_config(cfg: &LmbConfig, scrubber: &Scrubber) -> LmbConfig {
    let mut copy = cfg.clone();
    if !copy.meta.game_dir.trim().is_empty() {
        copy.meta.game_dir = "<REDACTED>".into();
    }
    if !copy.meta.cache_dir.trim().is_empty() {
        copy.meta.cache_dir = "<REDACTED>".into();
    }
    if !copy.meta.old_cache_dir.trim().is_empty() {
        copy.meta.old_cache_dir = "<REDACTED>".into();
    }
    for (k, v) in &mut copy.overrides {
        if !v.trim().is_empty() && is_path_like_override(k, v) {
            *v = "<REDACTED>".into();
        } else {
            *v = scrubber.scrub_json_str(v);
        }
    }
    for kvs in copy.extra_keys.values_mut() {
        for (k, v) in kvs {
            scrub_toml_value(k, v, scrubber);
        }
    }
    for kvs in copy.extra_sections.values_mut() {
        for (k, v) in kvs {
            scrub_toml_value(k, v, scrubber);
        }
    }
    copy
}

fn scrub_raw_lmb_toml(raw: &str, scrubber: &Scrubber) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        let trimmed = line.trim_start();
        if !trimmed.starts_with('#') && !trimmed.starts_with(';') && !trimmed.starts_with('[') {
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim().trim_matches(['"', '\'']);
                if matches!(
                    key.to_ascii_lowercase().as_str(),
                    "game_dir" | "cache_dir" | "old_cache_dir"
                ) || is_path_like_override(key, v)
                {
                    out.push_str(k.trim_end());
                    out.push_str(" = \"<REDACTED>\"\n");
                    continue;
                }
            }
        }
        out.push_str(&scrubber.scrub_line(line));
        out.push('\n');
    }
    out
}

fn json_diff(current: &Value, default: &Value) -> Option<Value> {
    if current == default {
        return None;
    }
    match (current, default) {
        (Value::Object(cur), Value::Object(def)) => {
            let mut diff = serde_json::Map::new();
            for (k, cv) in cur {
                if k == "hdr_brightness_default_explicit" {
                    continue;
                }
                match def.get(k) {
                    Some(dv) => {
                        if let Some(sub) = json_diff(cv, dv) {
                            diff.insert(k.clone(), sub);
                        }
                    }
                    None => {
                        diff.insert(k.clone(), cv.clone());
                    }
                }
            }
            if diff.is_empty() {
                None
            } else {
                Some(Value::Object(diff))
            }
        }
        _ => Some(current.clone()),
    }
}

fn parse_kv_value(raw: &str, scrubber: &Scrubber) -> Value {
    let val = raw.trim_matches(['"', '\'', ',', ';']);
    if val == "true" {
        return Value::Bool(true);
    }
    if val == "false" {
        return Value::Bool(false);
    }
    if let Ok(n) = val.parse::<i64>() {
        return Value::Number(n.into());
    }
    if let Ok(f) = val.parse::<f64>() {
        if f.is_finite() {
            if let Some(num) = serde_json::Number::from_f64(f) {
                return Value::Number(num);
            }
        }
    }
    Value::String(scrubber.scrub_json_str(val))
}

fn parse_pacing_logs(sources: &[&str], scrubber: &Scrubber) -> Option<Value> {
    let mut boot: Option<serde_json::Map<String, Value>> = None;
    let mut last_cap: Option<serde_json::Map<String, Value>> = None;
    let mut last_state: Option<serde_json::Map<String, Value>> = None;
    let mut fg_state_samples: u64 = 0;
    let mut transitions: Vec<Value> = Vec::new();
    let mut transition_count: u64 = 0;
    let mut transition_failed_count: u64 = 0;

    for text in sources {
        for line in text.lines() {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            let Some((idx, &event)) = tokens.iter().enumerate().find(|(_, t)| {
                matches!(
                    **t,
                    "fg_boot" | "fg_cap" | "fg_transition" | "fg_transition_failed" | "fg_state"
                )
            }) else {
                continue;
            };
            let mut fields = serde_json::Map::new();
            for token in &tokens[idx + 1..] {
                if let Some((k, v)) = token.split_once('=') {
                    if !k.is_empty()
                        && k.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    {
                        fields.insert(k.to_owned(), parse_kv_value(v, scrubber));
                    }
                }
            }
            if fields.is_empty() {
                continue;
            }
            match event {
                "fg_boot" => boot = Some(fields),
                "fg_cap" => last_cap = Some(fields),
                "fg_state" => {
                    fg_state_samples += 1;
                    last_state = Some(fields);
                }
                "fg_transition" | "fg_transition_failed" => {
                    if event == "fg_transition" {
                        transition_count += 1;
                    } else {
                        transition_failed_count += 1;
                    }
                    fields.insert("event".into(), Value::String(event.into()));
                    if transitions.len() == MAX_TRANSITIONS {
                        transitions.remove(0);
                    }
                    transitions.push(Value::Object(fields));
                }
                _ => {}
            }
        }
    }

    if boot.is_none()
        && last_cap.is_none()
        && last_state.is_none()
        && transition_count == 0
        && transition_failed_count == 0
    {
        return None;
    }

    let mut out = serde_json::Map::new();
    if let Some(src) = last_cap.as_ref().or(boot.as_ref()) {
        for key in [
            "base_cap",
            "shown_cap",
            "base",
            "shown",
            "interval_us",
            "generator",
            "backend",
            "requested",
            "effective",
        ] {
            if let Some(v) = src.get(key) {
                out.insert(key.into(), v.clone());
            }
        }
    }
    if let Some(b) = boot {
        out.insert("boot".into(), Value::Object(b));
    }
    if let Some(c) = last_cap {
        out.insert("last_cap".into(), Value::Object(c));
    }
    if let Some(s) = last_state {
        out.insert("last_state".into(), Value::Object(s));
    }
    out.insert("fg_state_samples".into(), fg_state_samples.into());
    out.insert("transition_count".into(), transition_count.into());
    out.insert(
        "transition_failed_count".into(),
        transition_failed_count.into(),
    );
    if !transitions.is_empty() {
        out.insert("transitions".into(), Value::Array(transitions));
    }
    Some(Value::Object(out))
}

fn stat_cache_dir(dir: &Path) -> Option<(u64, u64)> {
    let md = fs::symlink_metadata(dir).ok()?;
    if md.is_symlink() || !md.is_dir() {
        return None;
    }
    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    let mut files = 0u64;
    let mut bytes = 0u64;
    let mut visited = 0usize;
    while let Some((cur, depth)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            visited += 1;
            if visited > MAX_CACHE_SCAN_ENTRIES {
                return Some((files, bytes));
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_file() {
                files += 1;
                if let Ok(m) = entry.metadata() {
                    bytes = bytes.saturating_add(m.len());
                }
            } else if ft.is_dir() && depth < MAX_CACHE_SCAN_DEPTH {
                stack.push((entry.path(), depth + 1));
            }
        }
    }
    Some((files, bytes))
}

fn scrub_session_json(raw: &Value, scrubber: &Scrubber) -> Value {
    let mut out = serde_json::Map::new();
    for key in [
        "build",
        "cpu_variant",
        "sha256",
        "start",
        "pending",
        "exit_code",
        "spawn_failed",
        "custom_frame_rate",
        "launch_id",
    ] {
        if let Some(v) = raw.get(key) {
            let mut val = v.clone();
            scrubber.scrub_json_value(&mut val);
            out.insert(key.into(), val);
        }
    }
    if let Some(img) = raw.get("image").and_then(Value::as_str) {
        let base = Path::new(img)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| img.to_owned());
        out.insert("image".into(), Value::String(scrubber.scrub_json_str(&base)));
    }
    if let Some(warnings) = raw.get("warnings").and_then(Value::as_array) {
        let scrubbed: Vec<Value> = warnings
            .iter()
            .filter_map(Value::as_str)
            .map(|w| Value::String(scrubber.scrub_json_str(w)))
            .collect();
        out.insert("warnings".into(), Value::Array(scrubbed));
    }
    Value::Object(out)
}

fn system_json(hw: Option<&discover::Hardware>, scrubber: &Scrubber) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("os".into(), Value::String(std::env::consts::OS.into()));
    obj.insert("arch".into(), Value::String(std::env::consts::ARCH.into()));
    obj.insert(
        "logical_cpus".into(),
        std::thread::available_parallelism()
            .ok()
            .map(|n| Value::Number(n.get().into()))
            .unwrap_or(Value::Null),
    );
    if let Some(hw) = hw {
        obj.insert(
            "gpu".into(),
            hw.gpu
                .as_deref()
                .map(|g| Value::String(scrubber.scrub_json_str(g)))
                .unwrap_or(Value::Null),
        );
        obj.insert("vendor".into(), Value::String(hw.vendor_name().into()));
        if let Some(id) = hw.vendor {
            obj.insert("vendor_id".into(), Value::Number(id.into()));
        }
        obj.insert("gpu_arch".into(), Value::String(hw.arch_name().into()));
        obj.insert(
            "dedicated_mib".into(),
            hw.dedicated_mib
                .map(|m| Value::Number(m.into()))
                .unwrap_or(Value::Null),
        );
        obj.insert(
            "driver_version".into(),
            hw.driver_version
                .as_deref()
                .map(|d| Value::String(scrubber.scrub_json_str(d)))
                .unwrap_or(Value::Null),
        );
        obj.insert("ram_mib".into(), Value::Number(hw.ram_mib.into()));
        obj.insert(
            "pagefile_mib".into(),
            hw.pagefile_mib
                .map(|m| Value::Number(m.into()))
                .unwrap_or(Value::Null),
        );
        obj.insert(
            "hags_enabled".into(),
            hw.hags_enabled.map(Value::Bool).unwrap_or(Value::Null),
        );
        obj.insert(
            "developer_mode".into(),
            hw.developer_mode.map(Value::Bool).unwrap_or(Value::Null),
        );
        let monitors: Vec<Value> = hw
            .monitors
            .iter()
            .map(|m| {
                json!({
                    "index": m.index,
                    "device": sanitize_display_device(&m.device, scrubber),
                    "name": scrubber.scrub_json_str(&m.name),
                    "width": m.width,
                    "height": m.height,
                    "refresh": m.refresh,
                    "primary": m.primary,
                    "hdr_capable": m.hdr_capable,
                })
            })
            .collect();
        obj.insert("monitors".into(), Value::Array(monitors));
    }
    Value::Object(obj)
}

fn tail(p: &Path) -> Result<Vec<u8>> {
    clean(p)?;
    let mut f = fs::File::open(p)?;
    let meta = f.metadata()?;
    ensure!(meta.is_file());
    let start = meta.len().saturating_sub(LOG);
    f.seek(SeekFrom::Start(start))?;
    let mut b = vec![];
    f.take(LOG).read_to_end(&mut b)?;
    Ok(b)
}
pub struct ReportPlan<'a> {
    pub include_save: bool,
    pub version: &'a str,
    pub root: &'a Path,
    pub canaries: &'a [&'a str],
    pub hardware: Option<&'a discover::Hardware>,
}
const STEAM_ACCOUNT: &str = "STEAM_ACCOUNT";
fn include_canary(key: &str, value: &str) -> bool {
    !value.is_empty()
        && (!matches!(key, "USERNAME" | STEAM_ACCOUNT) || value.chars().count() >= 5)
}
fn account_canaries(account: u32) -> Vec<String> {
    let id = account.to_string();
    let mut values = vec![
        (76561197960265728u64 + u64::from(account)).to_string(),
        format!("userdata/{id}"),
        format!("[U:1:{id}]"),
        format!("[U:1:{id}:"),
    ];
    if include_canary(STEAM_ACCOUNT, &id) {
        values.push(id)
    }
    values
}
#[test]
fn short_usernames_keep_path_checks() {
    for name in ["User", "root", "Léa"] {
        assert!(!include_canary("USERNAME", name));
    }
    assert!(include_canary("USERNAME", "Alice"));
    assert!(include_canary("USERPROFILE", r"C:\U"));
    assert!(scan(b"Steam/UserData", &[]).is_ok());
    assert!(scan(b"steam/userdata", &[r"Steam\User"]).is_err());
}
#[test]
fn short_steam_accounts_keep_path_and_steam64_checks() {
    let report = br#"{"launcher":"0.7.0","logical_cpus":24}"#;
    for account in [0, 7, 42, 9999] {
        let owned = account_canaries(account);
        let canaries: Vec<_> = owned.iter().map(String::as_str).collect();
        assert!(!owned.contains(&account.to_string()));
        assert!(scan(report, &canaries).is_ok(), "{account}");
        let path = format!(r"Steam\UserData\{account}\config");
        assert!(scan(path.as_bytes(), &canaries).is_err(), "{account}");
        let steam64 = (76561197960265728u64 + u64::from(account)).to_string();
        assert!(scan(steam64.as_bytes(), &canaries).is_err(), "{account}");
        for steam3 in [
            format!("[U:1:{account}]"),
            format!("[u:1:{account}]"),
            format!("[U:1:{account}:1]"),
        ] {
            assert!(scan(steam3.as_bytes(), &canaries).is_err(), "{steam3}");
        }
    }
    let owned = account_canaries(10000);
    let canaries: Vec<_> = owned.iter().map(String::as_str).collect();
    assert!(scan(report, &canaries).is_ok());
    assert!(scan(b"known_bytes=4100002", &canaries).is_err());
}
#[test]
fn runtime_canaries_read_only_the_supplied_steam_roots() {
    let d = tempfile::tempdir().unwrap();
    let steam = d.path().join("steam");
    for account in ["0", "123456789"] {
        fs::create_dir_all(steam.join("userdata").join(account)).unwrap();
    }
    let root = d.path().join("root");
    let none = runtime_canaries(&root, &[]);
    assert_eq!(none[0], root.to_string_lossy());
    assert!(none.iter().all(|v| !v.contains("userdata") && !v.starts_with("7656119")));
    let found = runtime_canaries(&root, std::slice::from_ref(&steam));
    for expected in [
        steam.to_string_lossy().into_owned(),
        "userdata/0".into(),
        "[U:1:0]".into(),
        "[U:1:0:".into(),
        "76561197960265728".into(),
        "123456789".into(),
        "76561198083722517".into(),
    ] {
        assert!(found.contains(&expected), "{expected}");
    }
}
pub fn runtime_canaries(root: &Path, steam: &[PathBuf]) -> Vec<String> {
    let mut values = vec![root.to_string_lossy().into_owned()];
    for k in ["USERNAME", "USERPROFILE", "COMPUTERNAME"] {
        if let Ok(s) = std::env::var(k)
            && include_canary(k, &s)
        {
            values.push(s)
        }
    }
    for steam in steam {
        values.push(steam.to_string_lossy().into_owned());
        if let Ok(ids) = steam_shortcut::accounts(steam) {
            values.extend(ids.into_iter().flat_map(account_canaries))
        }
    }
    values
}
fn scan(b: &[u8], extra: &[&str]) -> Result<()> {
    let s = std::str::from_utf8(b)?.to_lowercase();
    let canonical = s.replace('\\', "/");
    let user_dir = ["", "users", ""].join("/");
    for needle in [
        "privacy_canary",
        "@",
        "\\\\",
        ":/",
        &user_dir,
        "/home/",
        "bearer ",
        "token=",
    ]
    .into_iter()
    .chain(extra.iter().copied())
    {
        ensure!(
            !needle.is_empty()
                && !s.contains(&needle.to_lowercase())
                && !canonical.contains(&needle.to_lowercase().replace('\\', "/")),
            "report blocked by privacy check"
        )
    }
    Ok(())
}
fn metrics(path: &Path, fields: &[&str]) -> Result<Value> {
    clean(path)?;
    if !path.try_exists()? {
        return Ok(Value::Null);
    }
    let v: Value = parse(&read(path, LOG)?)?;
    let mut out = json!({});
    for k in fields {
        let x = &v[k];
        if x.is_u64() || x.is_boolean() {
            out[k] = x.clone()
        }
    }
    Ok(out)
}
pub fn build(plan: ReportPlan<'_>) -> Result<PathBuf> {
    let root = plan.root;
    clean(root)?;
    let logs = inside(root, Path::new("logs"))?;
    let lmb_path = inside(root, Path::new("lmb.toml"))?;
    let lmb_raw = if lmb_path.try_exists()? {
        clean(&lmb_path)?;
        Some(read(&lmb_path, LOG)?)
    } else {
        None
    };
    let lmb_parsed = lmb_raw
        .as_deref()
        .map(|b| LmbConfig::parse(&String::from_utf8_lossy(b)));
    let lmb_ok = lmb_parsed.as_ref().and_then(|r| r.as_ref().ok());
    let scrubber = Scrubber::for_report(root, lmb_ok, plan.canaries);

    let mut entries = Map::<Vec<u8>>::new();
    let mut crash = None;
    let mut play_log_sanitized = String::new();
    let mut play_err_sanitized = String::new();
    for name in [
        "play.log",
        "play.log.err",
        "system.log",
        "launcher.log",
        "plugins.log",
        "pipelines-in-flight.txt",
        "session.log",
    ] {
        let p = logs.join(name);
        clean(&p)?;
        if !p.try_exists()? {
            continue;
        }
        let (s, n) = sanitize_with(&tail(&p)?, &scrubber);
        crash = n.or(crash);
        if name == "play.log" {
            play_log_sanitized = s.clone();
        } else if name == "play.log.err" {
            play_err_sanitized = s.clone();
        }
        entries.insert(format!("logs/{name}"), s.into_bytes());
    }

    // Include data/<title_id>/crashes.log when present
    let data_dir = inside(root, Path::new("data"))?;
    if data_dir.try_exists()? {
        clean(&data_dir)?;
        if data_dir.is_dir() {
            let mut title_dirs: Vec<String> = fs::read_dir(&data_dir)?
                .filter_map(|e| e.ok())
                .filter_map(|e| {
                    let name = e.file_name().to_str()?.to_owned();
                    discover::valid_title_id(&name).then_some(name)
                })
                .collect();
            title_dirs.sort();
            for title_id in title_dirs {
                let rel = Path::new("data").join(&title_id).join("crashes.log");
                let p = inside(root, &rel)?;
                clean(&p)?;
                if !p.try_exists()? {
                    continue;
                }
                let (s, n) = sanitize_with(&tail(&p)?, &scrubber);
                crash = n.or(crash);
                entries.insert(format!("data/{title_id}/crashes.log"), s.into_bytes());
            }
        }
    }

    // Include scrubbed lmb.toml & synthesize settings.diff.json
    let settings_diff = match (&lmb_raw, &lmb_parsed) {
        (_, Some(Ok(cfg))) => {
            let scrubbed_cfg = scrub_lmb_config(cfg, &scrubber);
            let serialized = scrubber.scrub_text(&scrubbed_cfg.serialize());
            entries.insert("lmb.toml".into(), serialized.into_bytes());
            let cur_val = serde_json::to_value(&scrubbed_cfg)?;
            let def_val = serde_json::to_value(LmbConfig::default())?;
            let mut diff = json_diff(&cur_val, &def_val).unwrap_or_else(|| json!({}));
            scrubber.scrub_json_value(&mut diff);
            diff
        }
        (Some(raw), Some(Err(e))) => {
            let scrubbed_raw = scrub_raw_lmb_toml(&String::from_utf8_lossy(raw), &scrubber);
            entries.insert("lmb.toml".into(), scrubbed_raw.into_bytes());
            json!({ "parse_error": scrubber.scrub_json_str(&e.to_string()) })
        }
        _ => {
            let legacy = metrics(
                &logs.join("settings.diff.json"),
                &["vsync", "no_tearing", "frame_rate", "sync_interval"],
            )?;
            if legacy.is_null() { json!({}) } else { legacy }
        }
    };

    // Include logs/prewarm-progress.json when present & synthesize cache-summary.json
    let prewarm_path = logs.join("prewarm-progress.json");
    clean(&prewarm_path)?;
    let prewarm_val = if prewarm_path.try_exists()? {
        let raw = read(&prewarm_path, 65536)?;
        let mut parsed: Value = serde_json::from_slice(&raw)
            .unwrap_or_else(|_| json!({ "raw": scrubber.scrub_json_str(&String::from_utf8_lossy(&raw)) }));
        scrubber.scrub_json_value(&mut parsed);
        entries.insert("logs/prewarm-progress.json".into(), canonical(&parsed)?);
        Some(parsed)
    } else {
        None
    };

    let mut cache_summary = serde_json::Map::new();
    let legacy_cache = metrics(
        &logs.join("cache-status.json"),
        &["known_bytes", "prepared", "total", "complete", "elapsed_ms"],
    )?;
    if let Value::Object(map) = legacy_cache {
        for (k, v) in map {
            cache_summary.insert(k, v);
        }
    }
    if let Some(pw) = prewarm_val {
        cache_summary.insert("prewarm".into(), pw);
    }
    let default_cfg = LmbConfig::default();
    let cfg_ref = lmb_ok.unwrap_or(&default_cfg);
    cache_summary.insert(
        "cache_custom".into(),
        Value::Bool(!cfg_ref.meta.cache_dir.trim().is_empty()),
    );
    if !cfg_ref.meta.cache_epoch.trim().is_empty() {
        cache_summary.insert(
            "cache_epoch".into(),
            Value::String(scrubber.scrub_json_str(&cfg_ref.meta.cache_epoch)),
        );
    }
    if !cfg_ref.meta.cache_slot.trim().is_empty() {
        cache_summary.insert(
            "cache_slot".into(),
            Value::String(scrubber.scrub_json_str(&cfg_ref.meta.cache_slot)),
        );
    }
    let local_app_data = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let resolved_cache = frontier::resolved_cache_dir(root, cfg_ref, local_app_data.as_deref());
    if let Some((files, bytes)) = stat_cache_dir(&resolved_cache) {
        cache_summary.insert("cache_present".into(), Value::Bool(true));
        cache_summary.insert("cache_files".into(), files.into());
        cache_summary.insert("cache_bytes".into(), bytes.into());
    } else {
        cache_summary.insert("cache_present".into(), Value::Bool(false));
    }

    // Parse pacing telemetry from logs/play.log.err (+ play.log) with legacy fallback
    let pacing = match parse_pacing_logs(&[&play_log_sanitized, &play_err_sanitized], &scrubber) {
        Some(v) => v,
        None => {
            let legacy = metrics(&logs.join("pacing.json"), &["base", "shown", "interval_us"])?;
            if legacy.is_null() { json!({}) } else { legacy }
        }
    };

    let mut release = json!({"launcher": env!("CARGO_PKG_VERSION")});
    let session = logs.join("session.json");
    clean(&session)?;
    if session.try_exists()? {
        let v: Value = parse(&read(&session, 65536)?)?;
        if let Some(b) = v["build"].as_str().filter(|b| valid_release(b)) {
            release["release"] = b.into()
        }
        if let Some(h) = v["sha256"].as_str().filter(|h| larp_settings::hash(h)) {
            release["sha256"] = h.into()
        }
        if let Some(n) = v["exit_code"].as_i64().and_then(|v| code(&v.to_string())) {
            crash = Some(n)
        }
        let scrubbed_session = scrub_session_json(&v, &scrubber);
        entries.insert("logs/session.json".into(), canonical(&scrubbed_session)?);
    }
    if release.get("release").is_none() && valid_release(plan.version) {
        release["release"] = plan.version.into();
    }

    entries.insert(
        "summary.md".into(),
        format!(
            "# Launch report\n{}\n",
            crash.map_or("No recorded exit code.".into(), |n| format!(
                "0x{n:08X} {}",
                decode(n)
            ))
        )
        .into_bytes(),
    );
    entries.insert("build.json".into(), canonical(&release)?);
    entries.insert(
        "system.json".into(),
        canonical(&system_json(plan.hardware, &scrubber))?,
    );
    entries.insert(
        "cache-summary.json".into(),
        canonical(&Value::Object(cache_summary))?,
    );
    entries.insert("pacing.json".into(), canonical(&pacing)?);
    entries.insert("settings.diff.json".into(), canonical(&settings_diff)?);

    let blocked = if plan.include_save {
        save::load(root, &mut entries)?;
        Some(save::patterns(plan.canaries)?)
    } else {
        None
    };
    ensure!(entries.len() < u16::MAX as usize, "Too many report files");
    ensure!(
        entries.values().map(Vec::len).sum::<usize>() <= ZIP,
        "Report exceeds 16 MiB"
    );
    let check = |name: &str, data: &[u8]| {
        if name.starts_with("save/") {
            let patterns = blocked.as_ref().context("Unexpected save entry")?;
            save::scan(name.as_bytes(), patterns)?;
            save::scan(data, patterns)
        } else {
            scan(data, plan.canaries)
        }
    };
    let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in entries {
        check(&name, &data)?;
        zip.start_file(
            name,
            zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated),
        )?;
        zip.write_all(&data)?
    }
    let bytes = zip.finish()?.into_inner();
    ensure!(bytes.len() <= ZIP, "Report exceeds 16 MiB");
    let mut archive = zip::ZipArchive::new(Cursor::new(&bytes))?;
    for i in 0..archive.len() {
        let mut b = vec![];
        let mut entry = archive.by_index(i)?;
        entry.read_to_end(&mut b)?;
        check(entry.name(), &b)?
    }
    let dir = root.join("reports");
    clean(&dir)?;
    fs::create_dir_all(&dir)?;
    let now = time::OffsetDateTime::now_utc();
    let timestamp = format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        now.year(),
        now.month() as u8,
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    let version = [
        plan.version,
        release["release"].as_str().unwrap_or(""),
        env!("CARGO_PKG_VERSION"),
    ]
    .into_iter()
    .filter_map(|v| v.split('-').next())
    .map(|v| v.trim_start_matches('v'))
    .find(|v| {
        !v.is_empty()
            && v.len() <= 32
            && v.split('.')
                .all(|part| !part.is_empty() && part.bytes().all(|c| c.is_ascii_digit()))
    })
    .context("Missing build version")?;
    let mut tmp = tempfile::NamedTempFile::new_in(&dir)?;
    tmp.write_all(&bytes)?;
    tmp.as_file().sync_all()?;
    for i in 0..100 {
        let suffix = if i == 0 {
            String::new()
        } else {
            format!("-{i}")
        };
        let path = dir.join(format!(
            "larp-bug-report-v{version}-{timestamp}{suffix}.zip"
        ));
        match tmp.persist_noclobber(&path) {
            Ok(_) => return Ok(path),
            Err(e) if e.error.kind() == std::io::ErrorKind::AlreadyExists => tmp = e.file,
            Err(e) => return Err(e.into()),
        }
    }
    bail!("Too many reports in one second")
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn codes() {
        assert!(decode(0x887a0006).contains("hung"));
        assert!(decode(code("-1073741819").unwrap()).contains("Access violation"));
        assert!(decode(1).starts_with("Generic"));
        assert!(issue_url("v0.6.0", 1).unwrap().len() <= 1800);
        assert!(issue_url("v0.7.0-experimental", 0x887a0006).unwrap().len() <= 1800);
        assert!(issue_url("0.7.0-hotfix1", 1).unwrap().len() <= 1800);
        assert!(issue_url("user@host", 1).is_err());
        assert!(issue_url("", 1).is_err());
    }
    #[test]
    fn privacy() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        fs::create_dir(root.join("logs")).unwrap();
        fs::write(
            root.join("logs/play.log"),
            b"fg_boot base=60 C:\\Users\\PRIVACY_CANARY\\title\nemail=a@b.com\nexit 1",
        )
        .unwrap();
        assert!(
            build(ReportPlan {
                include_save: false,
                version: "",
                root,
                canaries: &["Generic exit"],
                hardware: None,
            })
            .is_err()
        );
        assert!(!root.join("reports").exists());
        let p = build(ReportPlan {
            include_save: false,
            version: "",
            root,
            canaries: &["a@b.com"],
            hardware: None,
        })
        .unwrap();
        assert!(p.metadata().unwrap().len() < ZIP as u64)
    }
    #[test]
    fn bounded_tail() {
        let f = tempfile::NamedTempFile::new().unwrap();
        f.as_file().set_len(3 << 20).unwrap();
        assert_eq!(tail(f.path()).unwrap().len(), LOG as usize)
    }
    #[cfg(unix)]
    #[test]
    fn reject_link() {
        let d = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("/tmp", d.path().join("logs")).unwrap();
        assert!(
            build(ReportPlan {
                include_save: false,
                version: "",
                root: d.path(),
                canaries: &[],
                hardware: None,
            })
            .is_err()
        )
    }

    #[test]
    fn v070_end_to_end_report_preserves_logs_hw_version_and_metrics() -> Result<()> {
        let d = tempfile::tempdir()?;
        let root = d.path();
        let logs = root.join("logs");
        fs::create_dir_all(&logs)?;
        fs::create_dir_all(root.join("data/7952987A"))?;
        fs::create_dir_all(root.join("cache-v07"))?;
        fs::write(root.join("cache-v07/shaders.pack"), vec![0u8; 4096])?;

        let hw = discover::Hardware {
            ram_mib: 32411,
            gpu: Some("NVIDIA GeForce RTX 4080".into()),
            vendor: Some(0x10de),
            dedicated_mib: Some(16048),
            monitor: Some("2560x1440".into()),
            refresh: Some(180),
            resolution: Some("2560x1440".into()),
            monitors: vec![
                discover::MonitorInfo {
                    index: 1,
                    device: r"\\.\DISPLAY1".into(),
                    name: "LG ULTRAGEAR".into(),
                    width: 2560,
                    height: 1440,
                    refresh: 180,
                    primary: true,
                    hdr_capable: false,
                },
                discover::MonitorInfo {
                    index: 2,
                    device: r"\\.\DISPLAY2".into(),
                    name: "ASUS ROG OLED".into(),
                    width: 2560,
                    height: 1440,
                    refresh: 240,
                    primary: false,
                    hdr_capable: true,
                },
            ],
            driver_version: Some("621.47".into()),
            gpu_arch: Some("ada".into()),
            pagefile_mib: Some(54939),
            hags_enabled: Some(true),
            developer_mode: Some(true),
            dualsense_connected: false,
        };

        // Generate real logs/system.log via preflight::run_health_checks()
        let health = preflight::run_health_checks(root, &LmbConfig::default(), &hw, None)?;
        assert!(health.system_log.contains("NVIDIA GeForce RTX 4080"));
        assert!(logs.join("system.log").is_file());

        // Realistic logs/play.log
        fs::write(
            logs.join("play.log"),
            concat!(
                "settings       lmb.toml: LARP_DISPLAY_MODE=borderless\n",
                "mods           winmm.dll: C:\\WINDOWS\\SYSTEM32\\WINMM.dll (Windows' own)\n",
                "title          7952987A, storage E:\\Games\\GTA\\LarpMoreBetter\\data\\7952987A/storage (2048 MB)\n",
                "user_note      C:\\Users\\PRIVACY_CANARY\\Documents\\save\n",
                "console        Xbox Series X\n",
            ),
        )?;

        // Realistic ANSI-timestamped tracing logs/play.log.err matching bug-repro-20261218-063923.zip
        fs::write(
            logs.join("play.log.err"),
            concat!(
                "\x1b[2m2026-12-18T06:38:57.036343Z\x1b[0m \x1b[32m INFO\x1b[0m \x1b[2mlarp::mods\x1b[0m\x1b[2m:\x1b[0m winmm.dll path=C:\\WINDOWS\\SYSTEM32\\WINMM.dll\n",
                "\x1b[2m2026-12-18T06:38:58.704276Z\x1b[0m \x1b[32m INFO\x1b[0m \x1b[2mlarp_gpu::hdrauto\x1b[0m\x1b[2m:\x1b[0m HDR auto-toggle: Windows HDR already on device=\"\\\\\\\\.\\\\DISPLAY2\"\n",
                "\x1b[2m2026-12-18T06:39:11.754608Z\x1b[0m \x1b[32m INFO\x1b[0m \x1b[2mlarp_gpu::pacing\x1b[0m\x1b[2m:\x1b[0m fg_boot R=unknown generator=dlss_sl backend=streamline cap=off requested=2x effective=2x n=1 base_cap=69 shown_cap=138 interval_us=14493\n",
                "\x1b[2m2026-12-18T06:39:12.000000Z\x1b[0m \x1b[32m INFO\x1b[0m \x1b[2mlarp_gpu::pacing\x1b[0m\x1b[2m:\x1b[0m fg_transition reason=tag_gap prior=2x attempted=off accepted=off untagged_streak=0->3 grace=2 frame=10 code=0 status=0x0 repeats=0\n",
                "\x1b[2m2026-12-18T06:39:26.466379Z\x1b[0m \x1b[32m INFO\x1b[0m \x1b[2mlarp_gpu::slfg\x1b[0m\x1b[2m:\x1b[0m fg_state backend=streamline req_mult=2 eff_mult=1 presented_per_real=1.00 status=paused_menu vram_est_mib=107 tag_drops=0 watchdog_rearms=0\n",
                "\x1b[2m2026-12-18T06:39:27.000000Z\x1b[0m \x1b[31mERROR\x1b[0m \x1b[2mlarp::auth\x1b[0m\x1b[2m:\x1b[0m leaked C:\\Users\\PRIVACY_CANARY\\token email=tester@example.com Authorization: Bearer SECRET_BEARER_99 token=SECRET_TOK_77\n",
                "\x1b[2m2026-12-18T06:39:28.000000Z\x1b[0m \x1b[31mERROR\x1b[0m \x1b[2mlarp::run\x1b[0m\x1b[2m:\x1b[0m exit 0x887A0006\n",
            ),
        )?;

        // Launcher log, prewarm progress, crashes.log, lmb.toml, session.json
        fs::write(
            logs.join("launcher.log"),
            "2026-12-18T06:38:55Z launcher started from C:\\Users\\PRIVACY_CANARY\\LMB\n",
        )?;
        fs::write(
            logs.join("prewarm-progress.json"),
            r#"{"phase":"window_ready","done":10,"total":10,"message":"Pipelines ready","pid":4242}"#,
        )?;
        fs::write(
            root.join("data/7952987A/crashes.log"),
            "ExceptionCode: 0xc0000005 path=C:\\Users\\PRIVACY_CANARY\\crash.dmp\n",
        )?;
        let mut cfg = LmbConfig::default();
        cfg.meta.profile = "custom".into();
        cfg.meta.game_dir = r"C:\Users\PRIVACY_CANARY\Games\GTA6".into();
        cfg.meta.cache_dir = r"C:\Users\PRIVACY_CANARY\Cache".into();
        cfg.meta.cache_epoch = "v070-a".into();
        cfg.display.resolution = "2560x1440".into();
        cfg.display.hdr = true;
        cfg.graphics.frame_generation = "2x".into();
        cfg.overrides.insert(
            "LARP_XESS_PATH".into(),
            r"C:\Users\PRIVACY_CANARY\xess\libxess.dll".into(),
        );
        cfg.overrides
            .insert("LARP_PREWARM_TIER".into(), "fast".into());
        fs::write(root.join("lmb.toml"), cfg.serialize())?;
        fs::write(
            logs.join("session.json"),
            r#"{"build":"v0.7.0-experimental","cpu_variant":"znver5","image":"larp-znver5.exe","sha256":"ff9f0dda8ef2ca4bd377a8542627eb81cc7b18bf8a96a14ed8edff22237f1d6b","warnings":["checked C:\\Users\\PRIVACY_CANARY\\dir"],"pending":false}"#,
        )?;

        let zip_path = build(ReportPlan {
            include_save: false,
            version: "0.7.0-hotfix1",
            root,
            canaries: &[],
            hardware: Some(&hw),
        })?;

        let mut archive = zip::ZipArchive::new(fs::File::open(&zip_path)?)?;
        let mut read_entry = |name: &str| -> Result<String> {
            let mut s = String::new();
            archive.by_name(name)?.read_to_string(&mut s)?;
            Ok(s)
        };

        // 1. Non-empty sanitized logs, ANSI-stripped, paths/secrets redacted
        let sys_log = read_entry("logs/system.log")?;
        assert!(sys_log.contains("gpu=NVIDIA GeForce RTX 4080"));
        assert!(sys_log.contains("monitor[1]=DISPLAY1 2560x1440 180Hz"));

        let play_log = read_entry("logs/play.log")?;
        assert!(play_log.contains("console        Xbox Series X"));
        assert!(!play_log.contains("PRIVACY_CANARY"));
        assert!(play_log.contains("<USER_PATH>"));

        let play_err = read_entry("logs/play.log.err")?;
        assert!(!play_err.contains('\x1b'));
        assert!(play_err.contains("fg_boot R=unknown generator=dlss_sl"));
        assert!(play_err.contains("device=\"DISPLAY2\""));
        assert!(!play_err.contains("PRIVACY_CANARY"));
        assert!(!play_err.contains("SECRET_BEARER_99"));
        assert!(!play_err.contains("SECRET_TOK_77"));
        assert!(play_err.contains("<EMAIL>"));

        let launcher_log = read_entry("logs/launcher.log")?;
        assert!(launcher_log.contains("launcher started from <USER_PATH>"));

        let crashes_log = read_entry("data/7952987A/crashes.log")?;
        assert!(crashes_log.contains("ExceptionCode: 0xc0000005"));
        assert!(!crashes_log.contains("PRIVACY_CANARY"));

        // Tracing-prefixed crash detection worked (session.json had no exit_code)
        let summary = read_entry("summary.md")?;
        assert!(
            summary.contains("0xC0000005") || summary.contains("0x887A0006"),
            "unexpected summary: {summary}"
        );

        // 2. Scrubbed lmb.toml & logs/session.json & logs/prewarm-progress.json
        let toml_out = read_entry("lmb.toml")?;
        assert!(toml_out.contains("hdr = true"));
        assert!(toml_out.contains("LARP_PREWARM_TIER = \"fast\""));
        assert!(toml_out.contains("game_dir = \"<REDACTED>\""));
        assert!(toml_out.contains("cache_dir = \"<REDACTED>\""));
        assert!(toml_out.contains("LARP_XESS_PATH = \"<REDACTED>\""));
        assert!(!toml_out.contains("PRIVACY_CANARY"));

        let sess_json: Value = serde_json::from_str(&read_entry("logs/session.json")?)?;
        assert_eq!(sess_json["build"], "v0.7.0-experimental");
        assert_eq!(sess_json["cpu_variant"], "znver5");
        assert_eq!(sess_json["image"], "larp-znver5.exe");
        assert!(!sess_json["warnings"][0].as_str().unwrap().contains("PRIVACY_CANARY"));

        let prewarm_json: Value = serde_json::from_str(&read_entry("logs/prewarm-progress.json")?)?;
        assert_eq!(prewarm_json["phase"], "window_ready");
        assert_eq!(prewarm_json["done"], 10);

        // 3. system.json populated from Hardware
        let sys_json: Value = serde_json::from_str(&read_entry("system.json")?)?;
        assert_eq!(sys_json["gpu"], "NVIDIA GeForce RTX 4080");
        assert_eq!(sys_json["vendor"], "nvidia");
        assert_eq!(sys_json["gpu_arch"], "ada");
        assert_eq!(sys_json["dedicated_mib"], 16048);
        assert_eq!(sys_json["driver_version"], "621.47");
        assert_eq!(sys_json["ram_mib"], 32411);
        assert_eq!(sys_json["pagefile_mib"], 54939);
        assert_eq!(sys_json["hags_enabled"], true);
        assert_eq!(sys_json["developer_mode"], true);
        assert_eq!(sys_json["monitors"][0]["device"], "DISPLAY1");
        assert_eq!(sys_json["monitors"][1]["hdr_capable"], true);

        // 4. build.json reports launcher 0.7.0 and prerelease release string
        let build_json: Value = serde_json::from_str(&read_entry("build.json")?)?;
        assert_eq!(build_json["launcher"], "0.7.0");
        assert_eq!(build_json["release"], "v0.7.0-experimental");

        // 5. Non-null synthesized JSON metrics
        let diff_json: Value = serde_json::from_str(&read_entry("settings.diff.json")?)?;
        assert!(diff_json.is_object());
        assert_eq!(diff_json["display"]["hdr"], true);
        assert_eq!(diff_json["display"]["resolution"], "2560x1440");
        assert_eq!(diff_json["graphics"]["frame_generation"], "2x");
        assert_eq!(diff_json["meta"]["game_dir"], "<REDACTED>");
        assert_eq!(diff_json["overrides"]["LARP_XESS_PATH"], "<REDACTED>");
        assert_eq!(diff_json["overrides"]["LARP_PREWARM_TIER"], "fast");

        let cache_json: Value = serde_json::from_str(&read_entry("cache-summary.json")?)?;
        assert!(cache_json.is_object());
        assert_eq!(cache_json["prewarm"]["phase"], "window_ready");
        assert_eq!(cache_json["cache_epoch"], "v070-a");
        assert_eq!(cache_json["cache_custom"], true);

        let pacing_json: Value = serde_json::from_str(&read_entry("pacing.json")?)?;
        assert!(pacing_json.is_object());
        assert_eq!(pacing_json["boot"]["generator"], "dlss_sl");
        assert_eq!(pacing_json["base_cap"], 69);
        assert_eq!(pacing_json["shown_cap"], 138);
        assert_eq!(pacing_json["interval_us"], 14493);
        assert_eq!(pacing_json["last_state"]["status"], "paused_menu");
        assert_eq!(pacing_json["fg_state_samples"], 1);
        assert_eq!(pacing_json["transition_count"], 1);
        assert_eq!(pacing_json["transitions"][0]["reason"], "tag_gap");

        // Also verify fallback to plan.version when session.json lacks "build"
        fs::write(logs.join("session.json"), r#"{"pending":false}"#)?;
        fs::remove_file(root.join("data/7952987A/crashes.log"))?;
        let zip_fallback = build(ReportPlan {
            include_save: false,
            version: "0.7.0-hotfix1",
            root,
            canaries: &["PRIVACY_CANARY"],
            hardware: Some(&hw),
        })?;
        let mut archive2 = zip::ZipArchive::new(fs::File::open(&zip_fallback)?)?;
        let mut b2 = String::new();
        archive2.by_name("build.json")?.read_to_string(&mut b2)?;
        let build_json2: Value = serde_json::from_str(&b2)?;
        assert_eq!(build_json2["release"], "0.7.0-hotfix1");
        let mut s2 = String::new();
        archive2.by_name("summary.md")?.read_to_string(&mut s2)?;
        assert!(
            s2.contains("0x887A0006"),
            "tracing-prefixed exit code should be detected: {s2}"
        );

        Ok(())
    }
}

#[test]
fn extra_canaries() {
    assert_eq!(code("0X887A0006"), Some(0x887a0006));
    assert!(scan(b"Steam/UserData/42", &[r"STEAM\userdata"]).is_err());
    assert!(scan(br"sTeAm\DATA", &["steam/data"]).is_err())
}
