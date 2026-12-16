//! Secret detection engine: gitleaks rules (regex + entropy + keyword
//! prefilter + stopwords + global allowlist) plus a generic high-entropy
//! token heuristic. In-process, no gitleaks binary. Docs:
//! docs: DESIGN.md (Secrets).
//!
//! Behavioral parity notes (verified against gitleaks v8.30.1 source):
//! - `secretGroup` unset: first non-empty capture group is the secret.
//! - entropy: a finding is skipped when `entropy <= threshold` (strictly
//!   greater passes); entropy is standard shannon entropy over runes.
//! - gitleaks scans line-by-line; we scan whole text with `(?m)`-prefixed
//!   regexes so `^`/`$` behave like line anchors.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::{Regex, RegexBuilder};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct GitleaksConfig {
    #[serde(default)]
    allowlist: Option<Allowlist>,
    #[serde(default, rename = "rules")]
    rule_defs: Vec<RuleDef>,
}

#[derive(Debug, Deserialize)]
struct Allowlist {
    #[serde(default)]
    regexes: Vec<String>,
    #[serde(default)]
    stopwords: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RuleDef {
    id: String,
    #[serde(default)]
    description: String,
    /// Path-only rules (file selection, no content pattern) carry no regex;
    /// they never fire on clipboard text and are ignored.
    #[serde(default)]
    regex: Option<String>,
    #[serde(default)]
    entropy: f64,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default, rename = "secretGroup")]
    secret_group: usize,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub rule_id: String,
    #[allow(dead_code)] // reserved for notify hooks and richer reporting (M4)
    pub description: String,
    /// Tests assert on the extracted secret; production code must never log it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub secret: String,
}

struct CompiledRule {
    id: String,
    description: String,
    /// Eagerly compiled; `Some` only for keyword-less (always-on) rules.
    regex: OnceLock<Regex>,
    /// Keyword-gated rules hold their pattern; the regex compiles on first
    /// keyword hit and is released after the scan. Retaining every gitleaks
    /// NFA costs ~600 MiB RSS.
    lazy: Option<LazySlot>,
    entropy: Option<f64>,
    secret_group: usize,
}

struct LazySlot {
    pattern: String,
    slot: Mutex<Option<Regex>>,
    /// Set on first failed compile; the rule is then skipped permanently.
    failed: AtomicBool,
}

pub struct Engine {
    /// Rules with keywords, in definition order; referenced via `pattern_rules`.
    kw_rules: Vec<CompiledRule>,
    /// Keyword-less rules: always run.
    always_on: Vec<CompiledRule>,
    /// Automaton pattern index -> indices into `kw_rules`.
    pattern_rules: Vec<Vec<usize>>,
    ac: Option<Arc<AhoCorasick>>,
    allowlist_regexes: Vec<Regex>,
    stopwords: Vec<String>,
    pub min_text_len: usize,
    pub scan_max_bytes: usize,
    pub entropy_heuristic: bool,
    /// Rules skipped because their regex did not compile with the Rust regex
    /// crate; `usize::MAX` marks a fully unparsable config.
    pub skipped_rules: usize,
}

const CONTEXT_WORDS: &str =
    "(?i)(?:pass|pwd|key|token|secret|bearer|api|auth|credential|apikey|api_key)";
const TOKEN_RE: &str = r"[A-Za-z0-9_+/=-]{20,}";

impl Engine {
    /// Compile a gitleaks TOML rule set. Rules that fail to compile are
    /// skipped and counted, never fatal — a daemon must keep running with a
    /// partially broken rule set.
    pub fn compile(toml_str: &str) -> (Self, usize) {
        let cfg: GitleaksConfig = match toml::from_str(toml_str) {
            Ok(c) => c,
            Err(_) => {
                return (
                    Self {
                        kw_rules: Vec::new(),
                        always_on: Vec::new(),
                        pattern_rules: Vec::new(),
                        ac: None,
                        allowlist_regexes: Vec::new(),
                        stopwords: Vec::new(),
                        min_text_len: 16,
                        scan_max_bytes: 1024 * 1024,
                        entropy_heuristic: true,
                        skipped_rules: usize::MAX,
                    },
                    usize::MAX,
                );
            }
        };

        let mut skipped = 0usize;
        let allowlist_regexes = cfg
            .allowlist
            .as_ref()
            .map(|a| {
                a.regexes
                    .iter()
                    .filter_map(|r| match compile_with_go_brace_fallback(r) {
                        Some(re) => Some(re),
                        None => {
                            skipped += 1;
                            None
                        }
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let stopwords = cfg.allowlist.map(|a| a.stopwords).unwrap_or_default();

        let mut kw_rules: Vec<CompiledRule> = Vec::new();
        let mut always_on: Vec<CompiledRule> = Vec::new();
        let mut kw_patterns: Vec<String> = Vec::new();
        let mut pattern_rules: Vec<Vec<usize>> = Vec::new();

        for def in &cfg.rule_defs {
            let Some(def_regex) = &def.regex else {
                continue;
            };
            let pattern = if def_regex.starts_with("(?") {
                def_regex.clone()
            } else {
                format!("(?m){def_regex}")
            };
            let mut rule = CompiledRule {
                id: def.id.clone(),
                description: def.description.clone(),
                regex: OnceLock::new(),
                lazy: None,
                entropy: (def.entropy != 0.0).then_some(def.entropy),
                secret_group: def.secret_group,
            };
            if def.keywords.is_empty() {
                let Some(regex) = compile_with_go_brace_fallback(&pattern) else {
                    skipped += 1;
                    continue;
                };
                let rule = rule;
                let _ = rule.regex.set(regex);
                always_on.push(rule);
                continue;
            }
            // keyword-gated: pattern kept, regex compiled on demand
            let rule_idx = kw_rules.len();
            rule.lazy = Some(LazySlot {
                pattern,
                slot: Mutex::new(None),
                failed: AtomicBool::new(false),
            });
            kw_rules.push(rule);
            for kw in &def.keywords {
                let kw = kw.to_lowercase();
                let pos = match kw_patterns.iter().position(|p| p == &kw) {
                    Some(pos) => pos,
                    None => {
                        kw_patterns.push(kw);
                        pattern_rules.push(Vec::new());
                        kw_patterns.len() - 1
                    }
                };
                pattern_rules[pos].push(rule_idx);
            }
        }

        let ac = (!kw_patterns.is_empty()).then(|| {
            Arc::new(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::Standard)
                    .ascii_case_insensitive(true)
                    .build(&kw_patterns)
                    .expect("aho-corasick build of literal patterns"),
            )
        });

        (
            Self {
                kw_rules,
                always_on,
                pattern_rules,
                ac,
                allowlist_regexes,
                stopwords,
                min_text_len: 16,
                scan_max_bytes: 1024 * 1024,
                entropy_heuristic: true,
                skipped_rules: skipped,
            },
            skipped,
        )
    }

    fn rules_from_keyword_hits(&self, text: &str) -> Vec<usize> {
        let Some(ac) = &self.ac else {
            return Vec::new();
        };
        let mut hits = Vec::new();
        for m in ac.find_iter(text) {
            if let Some(rule_idxs) = self.pattern_rules.get(m.pattern().as_usize()) {
                hits.extend_from_slice(rule_idxs);
            }
        }
        hits.sort_unstable();
        hits.dedup();
        hits
    }

    /// Scan text; returns findings (rule id + description + extracted secret).
    /// First match per rule is enough — a verdict, not an audit.
    pub fn scan(&self, text: &str) -> Vec<Finding> {
        if text.len() < self.min_text_len {
            return Vec::new();
        }
        let window = truncate_chars(text, self.scan_max_bytes);

        let mut findings = Vec::new();
        let scan_rule = |rule: &CompiledRule, regex: &Regex, findings: &mut Vec<Finding>| -> bool {
            for c in regex.captures_iter(window) {
                let whole = c.get(0).map_or("", |g| g.as_str()).to_string();
                let groups: Vec<String> = c
                    .iter()
                    .skip(1)
                    .flatten()
                    .map(|g| g.as_str().to_string())
                    .collect();
                let secret = if rule.secret_group > 0 {
                    match groups.get(rule.secret_group - 1) {
                        Some(s) if !s.is_empty() => s.clone(),
                        _ => continue, // gitleaks: missing group -> skip finding
                    }
                } else {
                    groups.into_iter().find(|s| !s.is_empty()).unwrap_or(whole)
                };
                if self
                    .stopwords
                    .iter()
                    .any(|sw| secret.to_lowercase().contains(sw))
                {
                    continue;
                }
                if self.allowlist_regexes.iter().any(|re| re.is_match(&secret)) {
                    continue;
                }
                if let Some(threshold) = rule.entropy
                    && shannon_entropy(&secret) <= threshold
                {
                    continue;
                }
                findings.push(Finding {
                    rule_id: rule.id.clone(),
                    description: rule.description.clone(),
                    secret,
                });
                return true;
            }
            false
        };

        for rule in &self.always_on {
            if let Some(regex) = rule.regex.get() {
                scan_rule(rule, regex, &mut findings);
            }
        }
        for rule_idx in self.rules_from_keyword_hits(window) {
            let Some(rule) = self.kw_rules.get(rule_idx) else {
                continue;
            };
            let Some(lazy) = &rule.lazy else { continue };
            if lazy.failed.load(Ordering::Relaxed) {
                continue;
            }
            let mut guard = lazy.slot.lock().unwrap();
            if guard.is_none() {
                let Some(regex) = compile_with_go_brace_fallback(&lazy.pattern) else {
                    lazy.failed.store(true, Ordering::Relaxed);
                    tracing::warn!(rule = %rule.id, "secret rule failed to compile, skipping");
                    continue;
                };
                *guard = Some(regex);
            }
            let Some(regex) = guard.as_ref() else {
                continue;
            };
            scan_rule(rule, regex, &mut findings);
            *guard = None;
        }

        if findings.is_empty() && self.entropy_heuristic {
            self.entropy_scan(window, &mut findings)
        }
        findings
    }

    /// Generic high-entropy token heuristic: catches unknown formats. A token
    /// of 20+ chars with entropy >= 4.5 counts when a context word
    /// (pass/key/token/…) appears within +-64 bytes; entropy >= 5.5 with
    /// length >= 24 counts anywhere.
    fn entropy_scan(&self, text: &str, findings: &mut Vec<Finding>) {
        let token_re = token_re();
        let ctx_re = context_re();
        for m in token_re.find_iter(text) {
            let token = m.as_str();
            let h = shannon_entropy(token);
            let before = text
                .get(m.start().saturating_sub(64)..m.start())
                .unwrap_or("");
            let after_start = (m.end() + 64).min(text.len());
            let after = text.get(m.end()..after_start).unwrap_or("");
            let has_ctx = ctx_re.is_match(before) || ctx_re.is_match(after);
            if (h >= 4.5 && has_ctx) || (h >= 5.5 && token.len() >= 24) {
                findings.push(Finding {
                    rule_id: "entropy-heuristic".into(),
                    description: "high-entropy token".into(),
                    secret: token.to_string(),
                });
                return;
            }
        }
    }
}

fn token_re() -> Regex {
    Regex::new(TOKEN_RE).unwrap()
}

fn context_re() -> Regex {
    Regex::new(CONTEXT_WORDS).unwrap()
}

fn truncate_chars(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

impl Engine {
    /// Build the engine from config: `rules_path` if set, otherwise the
    /// build-time-fetched (sha256-pinned) gitleaks snapshot embedded in the
    /// binary. Applies tuning knobs from the secrets config section.
    pub fn from_config(cfg: &crate::config::SecretsConfig) -> anyhow::Result<(Self, usize)> {
        let (toml_str, source): (String, &str) = if cfg.rules_path.is_empty() {
            (
                include_str!(concat!(env!("OUT_DIR"), "/gitleaks.toml")).to_string(),
                concat!("embedded gitleaks v", env!("CLIPDIRD_GITLEAKS_VERSION")),
            )
        } else {
            (
                std::fs::read_to_string(&cfg.rules_path)
                    .map_err(|e| anyhow::anyhow!("reading rules_path {}: {e}", cfg.rules_path))?,
                "custom rules_path",
            )
        };
        let (engine, skipped) = Self::compile(&toml_str);
        if engine.skipped_rules == usize::MAX {
            anyhow::bail!("secret detection rules file failed to parse ({source})");
        }
        let mut engine = engine;
        engine.min_text_len = cfg.min_text_len;
        engine.scan_max_bytes = cfg.scan_max_bytes;
        engine.entropy_heuristic = cfg.entropy_heuristic;
        Ok((engine, skipped))
    }
}

/// Go RE2 treats a `{` that does not start a valid counted repetition as a
/// literal brace; the Rust regex crate rejects it. Escape those braces and
/// retry when a gitleaks pattern hits this incompatibility.
fn compile_with_go_brace_fallback(pattern: &str) -> Option<Regex> {
    if let Ok(re) = RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
    {
        return Some(re);
    }
    let mut fixed = String::with_capacity(pattern.len() + 8);
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            // valid repetition: {n}, {n,}, {n,m}
            let valid = valid_repetition(&pattern[i..]);
            if valid {
                fixed.push('{');
            } else {
                fixed.push_str("\\{");
            }
        } else {
            fixed.push(bytes[i] as char);
        }
        i += 1;
    }
    RegexBuilder::new(&fixed)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .ok()
}

const REGEX_SIZE_LIMIT: usize = 50 * 1024 * 1024;

fn valid_repetition(rest: &str) -> bool {
    let Some(r) = rest.strip_prefix('{') else {
        return false;
    };
    let digits = |s: &str| s.bytes().take_while(|b| b.is_ascii_digit()).count();
    let n = digits(r);
    if n == 0 {
        return false;
    }
    let after = &r[n..];
    if after.starts_with('}') {
        return true;
    }
    match after.strip_prefix(',') {
        Some(after2) => {
            let m = digits(after2);
            after2[m..].starts_with('}')
        }
        None => false,
    }
}

pub fn shannon_entropy(data: &str) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = std::collections::HashMap::new();
    for c in data.chars() {
        *counts.entry(c).or_insert(0u32) += 1;
    }
    let inv = 1.0 / data.chars().count() as f64;
    -counts
        .values()
        .map(|&count| {
            let freq = count as f64 * inv;
            freq * freq.log2()
        })
        .sum::<f64>()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
title = "test"
[allowlist]
regexes = [
  '''^EXAMPLE$''',
]
stopwords = ["abcdefghijklmnopqrstuvwxyz"]

[[rules]]
id = "test-aws"
description = "AWS access key"
regex = '''(?:AKIA|ASIA)[A-Z0-9]{16}'''
entropy = 3.5
keywords = ["akia"]

[[rules]]
id = "test-nokey"
description = "no keyword, always on"
regex = '''zzz-always-secret-[0-9]{20}'''

[[rules]]
id = "test-broken"
description = "uncompilable"
regex = '''a(b'''
"#;

    fn engine() -> Engine {
        let (e, skipped) = Engine::compile(SAMPLE);
        assert_eq!(skipped, 1, "one broken rule");
        e
    }

    #[test]
    fn detects_with_keyword_prefilter() {
        let e = engine();
        let f = e.scan("aws_access_key_id = AKIAJ7X3Q5W6L4R2T3Y6\n");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "test-aws");
        assert_eq!(f[0].secret, "AKIAJ7X3Q5W6L4R2T3Y6");
    }

    #[test]
    fn keyword_match_is_case_insensitive() {
        let e = engine();
        // keyword "akia" must hit uppercase text too
        assert_eq!(e.scan("AKIAJ7X3Q5W6L4R2T3Y6")[0].rule_id, "test-aws");
    }

    #[test]
    fn always_on_rule_without_keywords() {
        let e = engine();
        let f = e.scan("value: zzz-always-secret-12345678901234567890");
        assert_eq!(f[0].rule_id, "test-nokey");
    }

    #[test]
    fn entropy_gate_blocks_low_entropy() {
        let e = engine();
        assert!(e.scan("AKIAAAAAAAAAAAAAAAAA\n").is_empty());
    }

    #[test]
    fn allowlist_regex_targets_the_secret() {
        let e = engine();
        // ^EXAMPLE$ must not match the surrounding line, only the secret
        let f = e.scan("key = AKIAJ7X3Q5W6L4R2T3Y6 # EXAMPLE\n");
        assert_eq!(f.len(), 1);
        // allowlist ^EXAMPLE-12345678$ matches the secret itself -> skipped
        let (mut e2, _) = Engine::compile(
            r#"
[allowlist]
regexes = ['''^EXAMPLE-[0-9]{8}$''']
[[rules]]
id = "r"
regex = '''EXAMPLE-[0-9]{8}'''
"#,
        );
        e2.min_text_len = 4;
        assert!(e2.scan("EXAMPLE-12345678").is_empty());
    }

    #[test]
    fn min_len_gate() {
        let mut e = engine();
        e.min_text_len = 1000;
        assert!(e.scan("AKIAJ7X3Q5W6L4R2T3Y6").is_empty());
    }

    #[test]
    fn entropy_heuristic_catches_unknown_token_with_context() {
        let e = engine();
        let token = "Zk9mP2qR8sT4vW6xY8zA1bC3dE5fG7h";
        let text = format!("password: {token}");
        let f = e.scan(&text);
        assert_eq!(f[0].rule_id, "entropy-heuristic");
    }

    #[test]
    fn entropy_heuristic_needs_context_or_extreme_entropy() {
        let e = engine();
        // ~4.46 entropy, no context word -> clean
        let token = "AbCdEfGhIjKlMnOpQrStUv";
        assert!(e.scan(token).is_empty());
    }

    #[test]
    fn plain_sentences_clean() {
        let e = engine();
        assert!(
            e.scan("hello world, this is a normal clipboard entry\nsecond line")
                .is_empty()
        );
    }

    #[test]
    fn vendored_gitleaks_rules_compile() {
        let toml_str = include_str!("../rules/gitleaks-v8.30.1.toml");
        let (e, skipped) = Engine::compile(toml_str);
        assert_eq!(skipped, 0, "all vendored rules must compile");
        assert!(e.kw_rules.len() + e.always_on.len() > 200);
    }

    #[test]
    fn vendored_rules_detect_real_world_tokens() {
        let toml_str = include_str!("../rules/gitleaks-v8.30.1.toml");
        let (e, _) = Engine::compile(toml_str);
        let aws = "aws_secret_access_key = AKIAJ7X3Q5W6L4R2T3Y6";
        let f = e.scan(aws);
        assert!(f.iter().any(|f| f.rule_id == "aws-access-token"), "{f:?}");
        let gh = "ghp_OhbVrpoiVgRV5IfLBcbfnoGMbJmTPSIAoCLr";
        let f = e.scan(gh);
        assert!(f.iter().any(|f| f.rule_id.starts_with("github")), "{f:?}");
        assert!(
            e.scan("commit 3a4f5b6c7d8e9f0a1b2c3d4e5f60718293a4b5c6")
                .is_empty()
        );
    }
}

#[test]
fn go_brace_patterns_compile() {
    for p in [r"^\$(?:\d+|{\d+})$", r"^\${(?:[A-Z_]+|[a-z_]+)}$"] {
        assert!(compile_with_go_brace_fallback(p).is_some(), "{p}");
    }
    // valid quantifiers are untouched
    assert!(compile_with_go_brace_fallback(r"a{2,3}b").is_some());
    assert!(compile_with_go_brace_fallback(r"a{2}b{3,}").is_some());
}
