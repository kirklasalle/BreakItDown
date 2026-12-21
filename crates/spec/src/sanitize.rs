//! Constructive target-content scrubbing and independent `ForbiddenLexicon` zero-leak verification
//! ensuring sealed `spec.bid.json` blueprints contain zero target symbols, verbatim strings,
//! addresses, absolute paths, target hosts, hashes, or secrets.

use crate::{BehavioralBlueprint, SanitizationAudit, SanitizationFinding};
use aho_corasick::AhoCorasick;
use breakitdown_evidence::{Evidence, is_evidence_id};
use breakitdown_evidence_graph::{EvidenceGraph, NodeKind};
use serde_json::Value;
use std::collections::BTreeSet;

/// Generic protocol/schema words that must never trigger false-positive lexical matches.
const SAFE_WORDS: &[&str] = &[
    "get", "post", "put", "delete", "patch", "head", "options", "trace", "connect", "http", "https", "json", "text", "object", "array", "string", "number",
    "integer", "boolean", "null", "param", "path", "route", "state", "error", "status", "query", "mutation", "order", "orders", "item", "items", "user",
    "users", "list", "create", "update", "read", "write", "open", "close", "data", "meta", "type", "name", "role", "value", "result", "response", "request",
    "body", "field", "fields", "schema", "storage", "sqlite", "local", "session", "client", "server", "action", "effect", "event", "events", "control",
];

/// Forbidden tokens harvested from Room 1 inputs for zero-leakage verification.
#[derive(Debug, Clone, Default)]
pub struct ForbiddenLexicon {
    /// Lowercase distinctive tokens (target hashes, filenames, hosts, paths, symbol names, verbatim strings).
    tokens: BTreeSet<String>,
}

impl ForbiddenLexicon {
    /// Build a lexicon from Room 1 evidence, graph symbols, and explicit target paths/hosts.
    pub fn from_room1(evidence: &[Evidence], graph: &EvidenceGraph, forbidden_paths_and_hosts: &[String]) -> Self {
        let mut lex = Self::default();

        for raw in forbidden_paths_and_hosts {
            lex.add_path_or_host(raw);
        }

        for ev in evidence {
            if let Some(sha) = &ev.subject.sha256 {
                lex.add_exact(sha);
            }
            if let Some(name) = &ev.subject.name {
                lex.add_path_or_host(name);
            }
            collect_evidence_target_strings(&ev.result, &mut lex);
        }

        for node in &graph.nodes {
            for sha in &node.target_sha256s {
                lex.add_exact(sha);
            }
            if node.kind == NodeKind::Symbol {
                lex.add_symbol(&node.label);
                lex.add_symbol(&node.key);
            }
        }

        lex
    }

    pub fn add_exact(&mut self, s: &str) {
        let lower = s.trim().to_ascii_lowercase();
        if lower.len() >= 6 && !SAFE_WORDS.contains(&lower.as_str()) {
            self.tokens.insert(lower);
        }
    }

    pub fn add_symbol(&mut self, s: &str) {
        let trimmed = s.trim();
        if trimmed.len() >= 6 {
            let lower = trimmed.to_ascii_lowercase();
            if !SAFE_WORDS.contains(&lower.as_str()) {
                self.tokens.insert(lower);
            }
        }
        // Also harvest identifier segments separated by ::, !, #, / (excluding generic prefixes).
        for part in trimmed.split([':', '!', '#', '/', '\\', ' ']) {
            let p = part.trim().trim_end_matches("()");
            let lower = p.to_ascii_lowercase();
            if lower.len() >= 8
                && !SAFE_WORDS.contains(&lower.as_str())
                && !matches!(lower.as_str(), "symbol" | "native" | "import" | "module" | "unknown" | "artifact")
            {
                self.tokens.insert(lower);
            }
        }
    }

    pub fn add_path_or_host(&mut self, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.len() >= 6 && !SAFE_WORDS.contains(&lower.as_str()) {
            self.tokens.insert(lower);
        }
        // Hostname from URL.
        if let Some(rest) = trimmed.split_once("://").map(|(_, r)| r) {
            let host = rest.split(['/', '?', '#']).next().unwrap_or("").rsplit('@').next().unwrap_or("").split(':').next().unwrap_or("");
            let hl = host.trim_start_matches("www.").to_ascii_lowercase();
            if hl.len() >= 6 && hl.contains('.') {
                self.tokens.insert(hl);
            }
        }
        // Basename from path.
        if let Some(base) = trimmed.rsplit(['/', '\\']).next() {
            let bl = base.to_ascii_lowercase();
            if bl.len() >= 6 && !SAFE_WORDS.contains(&bl.as_str()) {
                self.tokens.insert(bl);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }
}

fn collect_evidence_target_strings(v: &Value, lex: &mut ForbiddenLexicon) {
    let Some(obj) = v.as_object() else { return };
    for field in ["pseudocode", "assembly", "code"] {
        if let Some(s) = obj.get(field).and_then(Value::as_str) {
            for line in s.lines().take(64) {
                let t = line.trim();
                if t.len() >= 10 {
                    lex.add_exact(t);
                }
            }
        }
    }
    for arr_key in ["strings", "matches", "printable_strings", "referenced_strings"] {
        if let Some(arr) = obj.get(arr_key).and_then(Value::as_array) {
            for item in arr.iter().take(256) {
                let s = item.as_str().or_else(|| item.get("text").or_else(|| item.get("value")).and_then(Value::as_str));
                if let Some(text) = s
                    && text.len() >= 8
                {
                    lex.add_exact(text);
                }
            }
        }
    }
    if let Some(rep) = obj.get("report").filter(|r| r.is_object()) {
        collect_evidence_target_strings(rep, lex);
    }
}

/// True for opaque content-addressed IDs (`ev_...`, `eg_...`, `sb_...`, `unk_...`, `crp_...`).
fn is_opaque_id(s: &str) -> bool {
    let has_hex_suffix =
        |prefix: &str, hex_len: usize| s.strip_prefix(prefix).is_some_and(|rest| rest.len() == hex_len && rest.bytes().all(|b| b.is_ascii_hexdigit()));
    is_evidence_id(s)
        || has_hex_suffix("eg_", 64)
        || has_hex_suffix("sb_", 64)
        || has_hex_suffix("crp_", 64)
        || has_hex_suffix("unk_", 16)
        || has_hex_suffix("gn_", 24)
        || has_hex_suffix("ge_", 24)
        || has_hex_suffix("gr_", 24)
}

/// Strip zero-width and soft-hyphen characters that could obfuscate leak patterns or lexicon tokens.
fn strip_zero_width(s: &str) -> String {
    s.chars().filter(|c| !matches!(*c, '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}' | '\u{00AD}')).collect()
}

/// Normalize to lowercase ASCII alphanumeric characters only (stripping `_`, `-`, whitespace, and zero-width chars).
fn compact_ident(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).collect()
}

/// Compiled Aho-Corasick matcher for O(N) normalized `ForbiddenLexicon` scanning.
struct LexiconMatcher {
    exact: Option<AhoCorasick>,
    compact: Option<AhoCorasick>,
}

impl LexiconMatcher {
    fn compile(lex: &ForbiddenLexicon) -> Self {
        let mut exact_pats: Vec<String> = Vec::new();
        let mut compact_pats: Vec<String> = Vec::new();
        let mut compact_seen: BTreeSet<String> = BTreeSet::new();
        for tok in &lex.tokens {
            let norm = strip_zero_width(tok).to_ascii_lowercase();
            if norm.len() >= 6 && !SAFE_WORDS.contains(&norm.as_str()) {
                exact_pats.push(norm);
            }
            let comp = compact_ident(tok);
            if comp.len() >= 8 && !SAFE_WORDS.contains(&comp.as_str()) && compact_seen.insert(comp.clone()) {
                compact_pats.push(comp);
            }
        }
        let exact = (!exact_pats.is_empty()).then(|| AhoCorasick::new(&exact_pats).ok()).flatten();
        let compact = (!compact_pats.is_empty()).then(|| AhoCorasick::new(&compact_pats).ok()).flatten();
        Self { exact, compact }
    }

    fn matches(&self, normalized_lower: &str, compacted: &str) -> Option<usize> {
        if let Some(m) = self.exact.as_ref().and_then(|ac| ac.find(normalized_lower)) {
            return Some(m.end() - m.start());
        }
        if let Some(m) = self.compact.as_ref().and_then(|ac| ac.find(compacted)) {
            return Some(m.end() - m.start());
        }
        None
    }
}

/// Check standalone leak patterns that must never appear in a Room 2 blueprint even without a lexicon.
fn check_leak_patterns(s: &str, location: &str, out: &mut Vec<SanitizationFinding>) {
    let cleaned = strip_zero_width(s);
    let s = cleaned.as_str();
    let lower = s.to_ascii_lowercase();

    // Hex addresses: 0x followed by >= 4 hex chars
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i + 6 <= bytes.len() {
        if bytes.get(i) == Some(&b'0') && bytes.get(i + 1) == Some(&b'x') {
            let mut j = i + 2;
            while j < bytes.len() && bytes.get(j).is_some_and(u8::is_ascii_hexdigit) {
                j += 1;
            }
            if j - (i + 2) >= 4 {
                out.push(SanitizationFinding {
                    category: "hex_address".into(),
                    location: location.into(),
                    detail: "Contains a raw memory/file hex address.".into(),
                });
                break;
            }
            i = j;
        } else {
            i += 1;
        }
    }

    // Mangled or auto-generated native symbol names
    if s.contains("_ZN")
        || s.contains("_RNv")
        || contains_prefixed_hex(s, "sub_", 4)
        || contains_prefixed_hex(s, "FUN_", 4)
        || contains_prefixed_hex(s, "LAB_", 4)
        || contains_prefixed_hex(s, "DAT_", 4)
    {
        out.push(SanitizationFinding {
            category: "native_symbol".into(),
            location: location.into(),
            detail: "Contains a mangled or decompiler-generated symbol identifier.".into(),
        });
    }

    // Absolute URLs or data URIs
    if lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("ws://")
        || lower.contains("wss://")
        || lower.contains("file://")
        || lower.contains("ftp://")
        || lower.contains("data:")
    {
        out.push(SanitizationFinding {
            category: "absolute_url_or_data_uri".into(),
            location: location.into(),
            detail: "Contains an absolute origin URL or inline data URI (use relative path templates only).".into(),
        });
    }

    // Absolute filesystem paths (Windows drive anywhere in string, UNC paths, or Unix system/home prefixes)
    let raw_bytes = s.as_bytes();
    let has_win_drive = raw_bytes.windows(3).enumerate().any(|(idx, w)| {
        let boundary_ok = idx == 0 || !raw_bytes[idx - 1].is_ascii_alphanumeric();
        boundary_ok && w[0].is_ascii_alphabetic() && w[1] == b':' && matches!(w[2], b'\\' | b'/')
    });
    let has_unc = s.match_indices(r"\\").any(|(idx, _)| {
        let rest = &s[idx + 2..];
        let mut chars = rest.chars();
        matches!(chars.next(), Some(c) if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
            && rest.split_once('\\').is_some_and(|(host, share)| {
                !host.is_empty()
                    && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'?'))
                    && share.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'$'))
            })
    });
    let has_unix_abs = ["/users/", "/home/", "/opt/", "/var/", "/etc/", "/usr/", "/tmp/", "/applications/", "/library/"].iter().any(|p| lower.contains(p));
    if has_win_drive || has_unc || has_unix_abs {
        out.push(SanitizationFinding {
            category: "filesystem_path".into(),
            location: location.into(),
            detail: "Contains an absolute host or target filesystem path.".into(),
        });
    }

    // Credential markers
    if s.contains("-----BEGIN ") || s.contains("ghp_") || s.contains("github_pat_") || s.contains("sk_live_") || s.contains("AKIA") {
        out.push(SanitizationFinding {
            category: "credential_marker".into(),
            location: location.into(),
            detail: "Contains a secret or credential marker.".into(),
        });
    }
}

fn contains_prefixed_hex(s: &str, prefix: &str, min_hex: usize) -> bool {
    let mut start = 0usize;
    while let Some(rel) = s.get(start..).and_then(|t| t.find(prefix)) {
        let after = start + rel + prefix.len();
        let hex_len = s.get(after..).map_or(0, |t| t.bytes().take_while(u8::is_ascii_hexdigit).count());
        if hex_len >= min_hex {
            return true;
        }
        start = after;
    }
    false
}

fn walk_json_strings(val: &Value, pointer: &str, matcher: Option<&LexiconMatcher>, checked: &mut usize, findings: &mut Vec<SanitizationFinding>) {
    match val {
        Value::String(s) => {
            if is_opaque_id(s) || pointer.ends_with("/sanitization_audit/findings") || pointer.starts_with("/sanitization_audit/") {
                return;
            }
            *checked += 1;
            check_leak_patterns(s, pointer, findings);
            if let Some(m) = matcher {
                let norm = strip_zero_width(s).to_ascii_lowercase();
                let comp = compact_ident(s);
                if let Some(len) = m.matches(&norm, &comp) {
                    findings.push(SanitizationFinding {
                        category: "forbidden_lexicon_match".into(),
                        location: pointer.into(),
                        detail: format!("Matched a forbidden Room 1 token (len={len})."),
                    });
                }
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                walk_json_strings(item, &format!("{pointer}/{idx}"), matcher, checked, findings);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if k == "sanitization_audit" {
                    continue;
                }
                walk_json_strings(v, &format!("{pointer}/{k}"), matcher, checked, findings);
            }
        }
        _ => {}
    }
}

/// Independently audit a [`BehavioralBlueprint`] against both standalone leak patterns and a Room 1
/// [`ForbiddenLexicon`]. Never echoes leaked text in findings.
pub fn verify_zero_leakage(blueprint: &BehavioralBlueprint, lexicon: &ForbiddenLexicon) -> SanitizationAudit {
    let val = serde_json::to_value(blueprint).unwrap_or(Value::Null);
    let matcher = LexiconMatcher::compile(lexicon);
    let mut checked = 0usize;
    let mut findings = Vec::new();
    walk_json_strings(&val, "", Some(&matcher), &mut checked, &mut findings);
    let violations = findings.len();
    findings.truncate(64);
    SanitizationAudit { checked_strings: checked, lexicon_entries_checked: lexicon.len(), violations, findings }
}

/// Pattern-only audit (usable by Room 2 or `spec_validate` without access to Room 1 inputs).
pub fn scan_blueprint_patterns(blueprint: &BehavioralBlueprint) -> SanitizationAudit {
    let val = serde_json::to_value(blueprint).unwrap_or(Value::Null);
    let mut checked = 0usize;
    let mut findings = Vec::new();
    walk_json_strings(&val, "", None, &mut checked, &mut findings);
    let violations = findings.len();
    findings.truncate(64);
    SanitizationAudit { checked_strings: checked, lexicon_entries_checked: 0, violations, findings }
}

/// Scrub a raw string into a neutral lowercase ASCII identifier safe for Room 2 contracts.
pub fn scrub_slug(raw: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(48));
    for ch in raw.chars().take(64) {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if (ch == '_' || ch == '-') && !out.ends_with('_') && !out.is_empty() {
            out.push('_');
        }
    }
    let clean = out.trim_matches('_').to_string();
    if clean.is_empty() { fallback.to_string() } else { clean }
}

/// Normalize an HTTP path template so it contains no scheme, host, query string, or raw numeric IDs.
pub fn sanitize_path_template(raw: &str) -> String {
    let without_scheme = if let Some(rest) = raw.strip_prefix("https://").or_else(|| raw.strip_prefix("http://")) {
        rest.find('/').and_then(|i| rest.get(i..)).unwrap_or("/")
    } else if let Some(rest) = raw.strip_prefix("wss://").or_else(|| raw.strip_prefix("ws://")) {
        rest.find('/').and_then(|i| rest.get(i..)).unwrap_or("/")
    } else {
        raw
    };
    let no_frag = without_scheme.split('#').next().unwrap_or("/");
    let no_query = no_frag.split('?').next().unwrap_or("/");
    let mut segs = Vec::new();
    for seg in no_query.split('/').filter(|s| !s.is_empty()) {
        if (seg.starts_with('{') && seg.ends_with('}'))
            || seg.starts_with(':')
            || seg.chars().all(|c| c.is_ascii_digit())
            || (seg.len() >= 16 && seg.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
        {
            segs.push("{param}".to_string());
        } else {
            segs.push(scrub_slug(seg, "segment"));
        }
    }
    format!("/{}", segs.join("/"))
}

/// Scrub text against a lexicon, replacing forbidden text with a neutral placeholder.
pub fn scrub_text_with_lexicon(text: &str, lex: &ForbiddenLexicon, fallback: &str) -> String {
    let lower = text.to_ascii_lowercase();
    if lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("data:")
        || lower.contains("_zn")
        || contains_prefixed_hex(text, "sub_", 4)
        || contains_prefixed_hex(text, "FUN_", 4)
        || lex.tokens.iter().any(|t| lower.contains(t.as_str()))
    {
        return fallback.to_string();
    }
    text.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AcceptanceCase, ClauseProvenance, SPEC_BID_VERSION, SpecContracts};
    use breakitdown_evidence_graph::GraphConfidence;

    #[test]
    fn zero_leak_verifier_catches_symbols_addresses_urls_paths_and_lexicon() {
        let mut lex = ForbiddenLexicon::default();
        lex.add_symbol("ProprietaryCalcEngine");
        lex.add_path_or_host("https://secret.example.internal/admin");
        lex.add_exact("deadbeefdeadbeefdeadbeefdeadbeef");

        let mut bp = BehavioralBlueprint {
            version: SPEC_BID_VERSION,
            spec_id: String::new(),
            sealed_for_room2: false,
            title: "Clean Blueprint".into(),
            source_graph_id: None,
            state_machines: Vec::new(),
            contracts: SpecContracts::default(),
            data_shapes: Vec::new(),
            error_semantics: Vec::new(),
            invariants: Vec::new(),
            acceptance_cases: vec![AcceptanceCase {
                id: "ac_01".into(),
                surface: "http".into(),
                stimulus: "GET /api/orders".into(),
                expected_outcome: "Returns 200 JSON list".into(),
                provenance: ClauseProvenance {
                    evidence_ids: vec![format!("ev_{}", "a".repeat(64))],
                    unknown_ids: Vec::new(),
                    assumption: None,
                    confidence: GraphConfidence::Observed,
                },
            }],
            open_assumptions: Vec::new(),
            sanitization_audit: SanitizationAudit::default(),
        };
        bp.spec_id = bp.compute_id();

        let clean_audit = verify_zero_leakage(&bp, &lex);
        assert_eq!(clean_audit.violations, 0, "{:?}", clean_audit.findings);

        // Inject deliberate leaks across all 5 categories.
        bp.acceptance_cases[0].stimulus =
            "call _ZN12Foo3BarE at 0x401000 via https://secret.example.internal/x C:\\Users\\dev\\secret.bin ProprietaryCalcEngine".into();
        let dirty = verify_zero_leakage(&bp, &lex);
        assert!(dirty.violations >= 4, "expected >=4 violations, got {:?}", dirty.findings);
    }

    #[test]
    fn catches_embedded_windows_paths_file_uris_unc_and_rejects_spoofed_ids() {
        assert!(!is_opaque_id("ev_not_hex_payload"));
        assert!(!is_opaque_id("crp_short"));
        assert!(is_opaque_id(&format!("ev_{}", "a".repeat(64))));
        assert!(is_opaque_id(&format!("crp_{}", "b".repeat(64))));

        let lex = ForbiddenLexicon::default();
        for leaked in ["found in C:\\secret\\file.rs", "read file:///etc/passwd", "open \\\\server\\share\\bin"] {
            let mut bp = BehavioralBlueprint {
                version: SPEC_BID_VERSION,
                spec_id: String::new(),
                sealed_for_room2: false,
                title: "Clean".into(),
                source_graph_id: None,
                state_machines: Vec::new(),
                contracts: SpecContracts::default(),
                data_shapes: Vec::new(),
                error_semantics: Vec::new(),
                invariants: Vec::new(),
                acceptance_cases: vec![AcceptanceCase {
                    id: "ac_01".into(),
                    surface: "cli".into(),
                    stimulus: leaked.into(),
                    expected_outcome: "ok".into(),
                    provenance: ClauseProvenance {
                        evidence_ids: vec![format!("ev_{}", "a".repeat(64))],
                        unknown_ids: Vec::new(),
                        assumption: None,
                        confidence: GraphConfidence::Observed,
                    },
                }],
                open_assumptions: Vec::new(),
                sanitization_audit: SanitizationAudit::default(),
            };
            bp.spec_id = bp.compute_id();
            let audit = verify_zero_leakage(&bp, &lex);
            assert!(audit.violations >= 1, "expected leak finding for {leaked:?}, got {:?}", audit.findings);
        }
    }

    #[test]
    fn normalized_aho_corasick_catches_obfuscated_symbols_and_zero_width_leaks() {
        let mut lex = ForbiddenLexicon::default();
        lex.add_symbol("ProprietaryCalcEngine");

        for leaked in ["invokes Proprietary_Calc_Engine internally", "invokes proprietary\u{200b}calcengine internally", "address 0x\u{200b}401000 leaked"] {
            let mut bp = BehavioralBlueprint {
                version: SPEC_BID_VERSION,
                spec_id: String::new(),
                sealed_for_room2: false,
                title: "Clean".into(),
                source_graph_id: None,
                state_machines: Vec::new(),
                contracts: SpecContracts::default(),
                data_shapes: Vec::new(),
                error_semantics: Vec::new(),
                invariants: Vec::new(),
                acceptance_cases: vec![AcceptanceCase {
                    id: "ac_01".into(),
                    surface: "cli".into(),
                    stimulus: leaked.into(),
                    expected_outcome: "ok".into(),
                    provenance: ClauseProvenance {
                        evidence_ids: vec![format!("ev_{}", "a".repeat(64))],
                        unknown_ids: Vec::new(),
                        assumption: None,
                        confidence: GraphConfidence::Observed,
                    },
                }],
                open_assumptions: Vec::new(),
                sanitization_audit: SanitizationAudit::default(),
            };
            bp.spec_id = bp.compute_id();
            let audit = verify_zero_leakage(&bp, &lex);
            assert!(audit.violations >= 1, "expected obfuscated leak detection for {leaked:?}, got {:?}", audit.findings);
        }
    }
}
