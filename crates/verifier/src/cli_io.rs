//! Harness 1: CLI & Native I/O Sandbox Differential Verifier.
//!
//! Runs candidate (and optional baseline) executables inside fresh, isolated temp sandbox
//! directories via `breakitdown_platform::process::Process`, comparing exit codes, normalized
//! stdout/stderr (text, JSON shape, JSON exact, or line-set), and bounded filesystem side effects.

use crate::{
    CaseOutcome, CaseResult, FieldDiff, VerificationReport, VerifierSurface, diff_json_exact, diff_json_shape, is_safe_relative_path, push_diff, round2,
    truncate_chars,
};
use base64::Engine as _;
use breakitdown_evidence::sha256_hex;
use breakitdown_platform::fs::read_file_capped;
use breakitdown_platform::process::{Output, Process};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_SNAPSHOT_FILES: usize = 256;
const MAX_SNAPSHOT_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_STD_STREAM_BYTES: usize = 1024 * 1024;
const MAX_STDERR_STREAM_BYTES: usize = 256 * 1024;

/// How stdout or stderr streams are compared.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OutputCompareMode {
    Exact,
    #[default]
    NormalizedText,
    JsonStructural,
    JsonExact,
    LineSet,
    Ignore,
}

/// Declarative post-run assertion on one relative file inside the sandbox directory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ExpectedFileSpec {
    pub rel_path: String,
    #[serde(default = "default_true")]
    pub exists: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utf8_contains: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json_shape: Option<Value>,
}

fn default_true() -> bool {
    true
}

fn default_timeout_ms() -> u64 {
    10_000
}

fn default_threshold() -> f64 {
    100.0
}

/// One CLI invocation matrix test case.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CliCaseSpec {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin_utf8: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin_base64: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Files created inside the sandbox before execution (UTF-8 text, or `base64:<payload>`).
    #[serde(default)]
    pub seed_files: BTreeMap<String, String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub stdout_mode: OutputCompareMode,
    #[serde(default = "default_ignore")]
    pub stderr_mode: OutputCompareMode,
    #[serde(default = "default_true")]
    pub check_filesystem: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_stdout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_stderr: Option<String>,
    #[serde(default)]
    pub expected_files: Vec<ExpectedFileSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backing_clause_id: Option<String>,
}

fn default_ignore() -> OutputCompareMode {
    OutputCompareMode::Ignore
}

/// Parameters for a CLI & Native I/O differential verification run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CliMatrixRequest {
    pub candidate_executable: PathBuf,
    #[serde(default)]
    pub candidate_base_args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_executable: Option<PathBuf>,
    #[serde(default)]
    pub baseline_base_args: Vec<String>,
    #[serde(default)]
    pub cases: Vec<CliCaseSpec>,
    #[serde(default = "default_threshold")]
    pub threshold: f64,
    #[serde(default)]
    pub clean_room: bool,
}

/// RAII temporary sandbox folder cleaned up when dropped.
struct SandboxDir(PathBuf);

impl SandboxDir {
    fn new(label: &str) -> std::io::Result<Self> {
        let safe: String = label.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').take(24).collect();
        let td = tempfile::Builder::new().prefix(&format!("bid-verify-{safe}-")).tempdir()?;
        Ok(Self(td.keep()))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for SandboxDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run the full CLI matrix and return an honestly graded [`VerificationReport`].
pub fn verify_cli_matrix(req: &CliMatrixRequest) -> VerificationReport {
    let cases = run_cli_cases(req);
    VerificationReport::build(VerifierSurface::CliIo, req.threshold, req.clean_room, None, cases)
}

/// Run individual CLI matrix cases for reuse by [`crate::suite`].
pub fn run_cli_cases(req: &CliMatrixRequest) -> Vec<CaseResult> {
    let mut results = Vec::with_capacity(req.cases.len());
    for case in &req.cases {
        results.push(run_one_case(req, case));
    }
    results
}

fn decode_seed_bytes(spec: &str) -> Result<Vec<u8>, String> {
    if let Some(b64) = spec.strip_prefix("base64:") {
        base64::engine::general_purpose::STANDARD.decode(b64.trim()).map_err(|e| format!("invalid base64 seed file: {e}"))
    } else {
        Ok(spec.as_bytes().to_vec())
    }
}

fn write_seed_files(root: &Path, seeds: &BTreeMap<String, String>) -> Result<BTreeMap<String, String>, String> {
    let mut initial_hashes = BTreeMap::new();
    for (rel, content) in seeds {
        if !is_safe_relative_path(rel) {
            return Err(format!("unsafe seed_files path rejected: {rel}"));
        }
        let bytes = decode_seed_bytes(content)?;
        let dest = root.join(rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("cannot create seed dir {}: {e}", parent.display()))?;
        }
        std::fs::write(&dest, &bytes).map_err(|e| format!("cannot write seed file {rel}: {e}"))?;
        initial_hashes.insert(normalize_rel_key(rel), sha256_hex(&bytes));
    }
    Ok(initial_hashes)
}

fn normalize_rel_key(rel: &str) -> String {
    rel.replace('\\', "/").trim_start_matches("./").to_string()
}

fn snapshot_sandbox(root: &Path, initial: &BTreeMap<String, String>) -> BTreeMap<String, (u64, String)> {
    let mut out = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if out.len() >= MAX_SNAPSHOT_FILES {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            if out.len() >= MAX_SNAPSHOT_FILES {
                break;
            }
            let p = entry.path();
            let Ok(ft) = entry.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file()
                && let Ok(bytes) = read_file_capped(&p, MAX_SNAPSHOT_FILE_BYTES)
            {
                let rel = p.strip_prefix(root).unwrap_or(&p).to_string_lossy().replace('\\', "/");
                let digest = sha256_hex(&bytes);
                if initial.get(&rel).is_some_and(|orig| orig == &digest) {
                    continue;
                }
                out.insert(rel, (bytes.len() as u64, digest));
            }
        }
    }
    // Record deleted seed files so deleting a seed file cannot silently match an empty diff.
    for rel in initial.keys() {
        let p = root.join(rel);
        if !p.exists() && std::fs::symlink_metadata(&p).is_err() {
            out.insert(rel.clone(), (0, "DELETED".to_string()));
        }
    }
    out
}

fn run_program(exe: &Path, base_args: &[String], case: &CliCaseSpec, sandbox: &Path) -> Result<Output, String> {
    if !exe.is_file() {
        return Err(format!("executable not found: {}", exe.display()));
    }
    let timeout = Duration::from_millis(case.timeout_ms.clamp(50, 120_000));
    let mut proc = Process::new(exe)
        .args(base_args)
        .args(&case.args)
        .cwd(sandbox)
        .env_clear()
        .timeout(timeout)
        .idle_timeout(timeout)
        .stdout_cap(MAX_STD_STREAM_BYTES)
        .stderr_cap(MAX_STDERR_STREAM_BYTES);
    for key in
        if cfg!(windows) { ["PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP"].as_slice() } else { ["PATH", "LANG", "LC_ALL", "TMPDIR"].as_slice() }
    {
        if let Some(val) = std::env::var_os(key) {
            proc = proc.env(key, val);
        }
    }
    for (k, v) in &case.env {
        proc = proc.env(k, v);
    }
    if let Some(b64) = &case.stdin_base64 {
        let bytes = base64::engine::general_purpose::STANDARD.decode(b64.trim()).map_err(|e| format!("invalid stdin_base64: {e}"))?;
        proc = proc.stdin_bytes(bytes);
    } else if let Some(text) = &case.stdin_utf8 {
        proc = proc.stdin_bytes(text.as_bytes().to_vec());
    }
    proc.run().map_err(|e| e.to_string())
}

fn normalize_text(raw: &str, sandbox: &Path, exe: &Path) -> String {
    let mut s = raw.replace("\r\n", "\n");
    let sb = sandbox.to_string_lossy();
    if !sb.is_empty() {
        s = s.replace(sb.as_ref(), "<sandbox>");
        let slash = sb.replace('\\', "/");
        s = s.replace(&slash, "<sandbox>");
    }
    if let Some(stem) = exe.file_stem().and_then(|x| x.to_str()).filter(|x| x.len() >= 2) {
        s = s.replace(stem, "<program>");
    }
    scrub_loopback_ports(&s)
}

fn scrub_loopback_ports(input: &str) -> String {
    let mut s = input.to_string();
    for host in ["127.0.0.1:", "localhost:", "[::1]:"] {
        let mut out = String::with_capacity(s.len());
        let mut rest = s.as_str();
        while let Some(idx) = rest.find(host) {
            let end = idx + host.len();
            out.push_str(rest.get(..end).unwrap_or_default());
            let after = rest.get(end..).unwrap_or_default();
            let digits = after.len() - after.trim_start_matches(|c: char| c.is_ascii_digit()).len();
            if digits > 0 {
                out.push_str("<port>");
            }
            rest = after.get(digits..).unwrap_or_default();
        }
        out.push_str(rest);
        s = out;
    }
    s
}

fn compare_stream(field: &str, mode: OutputCompareMode, expected: &str, actual: &str, redact_expected: bool, diffs: &mut Vec<FieldDiff>) {
    if mode == OutputCompareMode::Ignore {
        return;
    }
    let show_exp = |s: &str| if redact_expected { "<redacted-baseline>".to_string() } else { truncate_chars(s, 512) };
    match mode {
        OutputCompareMode::Ignore => {}
        OutputCompareMode::Exact | OutputCompareMode::NormalizedText => {
            if expected != actual {
                push_diff(diffs, FieldDiff::new(field, "text_mismatch", show_exp(expected), actual));
            }
        }
        OutputCompareMode::LineSet => {
            let exp_set: BTreeSet<&str> = expected.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
            let act_set: BTreeSet<&str> = actual.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
            if exp_set != act_set {
                let missing: Vec<&str> = exp_set.difference(&act_set).copied().take(8).collect();
                let extra: Vec<&str> = act_set.difference(&exp_set).copied().take(8).collect();
                push_diff(
                    diffs,
                    FieldDiff::new(
                        field,
                        "line_set_mismatch",
                        if redact_expected { format!("{} line(s) missing", missing.len()) } else { format!("missing: {missing:?}") },
                        format!("extra: {extra:?}"),
                    ),
                );
            }
        }
        OutputCompareMode::JsonStructural | OutputCompareMode::JsonExact => {
            let exp_json: Result<Value, _> = serde_json::from_str(expected);
            let act_json: Result<Value, _> = serde_json::from_str(actual);
            match (exp_json, act_json) {
                (Ok(ev), Ok(av)) => {
                    let mut inner = Vec::new();
                    if mode == OutputCompareMode::JsonStructural {
                        diff_json_shape(field, &ev, &av, &mut inner);
                    } else {
                        diff_json_exact(field, &ev, &av, &mut inner);
                    }
                    for mut d in inner {
                        if redact_expected {
                            d.expected = "<redacted-baseline>".into();
                        }
                        push_diff(diffs, d);
                    }
                }
                (Err(_), _) => push_diff(diffs, FieldDiff::new(field, "invalid_expected_json", "valid JSON", "non-JSON baseline")),
                (_, Err(e)) => push_diff(diffs, FieldDiff::new(field, "invalid_json", "valid JSON", e.to_string())),
            }
        }
    }
}

fn run_one_case(req: &CliMatrixRequest, case: &CliCaseSpec) -> CaseResult {
    let start = Instant::now();
    let title = case.title.clone().unwrap_or_else(|| case.id.clone());
    let has_explicit_oracle =
        case.expected_exit_code.is_some() || case.expected_stdout.is_some() || case.expected_stderr.is_some() || !case.expected_files.is_empty();
    if req.baseline_executable.is_none() && !has_explicit_oracle {
        return CaseResult {
            id: case.id.clone(),
            title,
            surface: VerifierSurface::CliIo,
            outcome: CaseOutcome::Unverified,
            score: None,
            duration_ms: start.elapsed().as_millis() as u64,
            diffs: Vec::new(),
            limitations: vec!["No baseline executable or expected CLI oracle provided.".into()],
            backing_clause_id: case.backing_clause_id.clone(),
        };
    }

    for ef in &case.expected_files {
        if !is_safe_relative_path(&ef.rel_path) {
            return CaseResult {
                id: case.id.clone(),
                title,
                surface: VerifierSurface::CliIo,
                outcome: CaseOutcome::Failed,
                score: Some(0.0),
                duration_ms: start.elapsed().as_millis() as u64,
                diffs: vec![FieldDiff::new(&ef.rel_path, "unsafe_path", "safe relative path", &ef.rel_path)],
                limitations: Vec::new(),
                backing_clause_id: case.backing_clause_id.clone(),
            };
        }
    }

    let cand_sb = match SandboxDir::new(&format!("cand-{}", case.id)) {
        Ok(d) => d,
        Err(e) => return failed_setup(case, title, start, format!("cannot create candidate sandbox: {e}")),
    };
    let cand_init = match write_seed_files(cand_sb.path(), &case.seed_files) {
        Ok(m) => m,
        Err(e) => return failed_setup(case, title, start, e),
    };
    let cand_out = match run_program(&req.candidate_executable, &req.candidate_base_args, case, cand_sb.path()) {
        Ok(o) => o,
        Err(e) => return failed_setup(case, title, start, format!("candidate failed to execute: {e}")),
    };

    let mut diffs = Vec::new();
    let mut limitations = Vec::new();
    let mut checks_total = 0u32;
    let mut checks_passed = 0u32;

    if cand_out.code.is_none() {
        push_diff(&mut diffs, FieldDiff::new("exit_code", "abnormal_termination", "normal exit code", "terminated by signal or timeout"));
    }

    if let Some(base_exe) = &req.baseline_executable {
        let base_sb = match SandboxDir::new(&format!("base-{}", case.id)) {
            Ok(d) => d,
            Err(e) => return failed_setup(case, title, start, format!("cannot create baseline sandbox: {e}")),
        };
        let base_init = match write_seed_files(base_sb.path(), &case.seed_files) {
            Ok(m) => m,
            Err(e) => return failed_setup(case, title, start, e),
        };
        let base_out = match run_program(base_exe, &req.baseline_base_args, case, base_sb.path()) {
            Ok(o) => o,
            Err(e) => return failed_setup(case, title, start, format!("baseline failed to execute: {e}")),
        };

        checks_total += 1;
        if cand_out.code == base_out.code {
            checks_passed += 1;
        } else {
            push_diff(&mut diffs, FieldDiff::new("exit_code", "exit_code_mismatch", format!("{:?}", base_out.code), format!("{:?}", cand_out.code)));
        }

        if case.stdout_mode != OutputCompareMode::Ignore {
            checks_total += 1;
            let (exp_s, act_s) = match case.stdout_mode {
                OutputCompareMode::NormalizedText | OutputCompareMode::LineSet => (
                    normalize_text(&base_out.stdout_text(), base_sb.path(), base_exe),
                    normalize_text(&cand_out.stdout_text(), cand_sb.path(), &req.candidate_executable),
                ),
                _ => (base_out.stdout_text(), cand_out.stdout_text()),
            };
            let before = diffs.len();
            compare_stream("stdout", case.stdout_mode, &exp_s, &act_s, req.clean_room, &mut diffs);
            if diffs.len() == before {
                checks_passed += 1;
            }
        }

        if case.stderr_mode != OutputCompareMode::Ignore {
            checks_total += 1;
            let (exp_s, act_s) = match case.stderr_mode {
                OutputCompareMode::NormalizedText | OutputCompareMode::LineSet => (
                    normalize_text(&base_out.stderr_text(), base_sb.path(), base_exe),
                    normalize_text(&cand_out.stderr_text(), cand_sb.path(), &req.candidate_executable),
                ),
                _ => (base_out.stderr_text(), cand_out.stderr_text()),
            };
            let before = diffs.len();
            compare_stream("stderr", case.stderr_mode, &exp_s, &act_s, req.clean_room, &mut diffs);
            if diffs.len() == before {
                checks_passed += 1;
            }
        }

        if case.check_filesystem {
            checks_total += 1;
            let base_fs = snapshot_sandbox(base_sb.path(), &base_init);
            let cand_fs = snapshot_sandbox(cand_sb.path(), &cand_init);
            if base_fs == cand_fs {
                checks_passed += 1;
            } else {
                let all_keys: BTreeSet<&String> = base_fs.keys().chain(cand_fs.keys()).collect();
                for key in all_keys {
                    match (base_fs.get(key), cand_fs.get(key)) {
                        (Some((bs, bh)), Some((cs, ch))) if bs != cs || bh != ch => {
                            push_diff(
                                &mut diffs,
                                FieldDiff::new(
                                    format!("fs:{key}"),
                                    "file_changed",
                                    format!("size={bs} sha256={}", &bh[..12]),
                                    format!("size={cs} sha256={}", &ch[..12]),
                                ),
                            );
                        }
                        (Some(_), None) => push_diff(&mut diffs, FieldDiff::new(format!("fs:{key}"), "missing_file", "created", "absent")),
                        (None, Some(_)) => push_diff(&mut diffs, FieldDiff::new(format!("fs:{key}"), "unexpected_file", "absent", "created")),
                        _ => {}
                    }
                }
            }
        }
        if base_out.stdout_truncated || cand_out.stdout_truncated {
            limitations.push("stdout exceeded 1 MiB cap and was truncated before comparison.".into());
        }
    }

    if let Some(code) = case.expected_exit_code {
        checks_total += 1;
        if cand_out.code == Some(code) {
            checks_passed += 1;
        } else {
            push_diff(&mut diffs, FieldDiff::new("exit_code", "exit_code_mismatch", code.to_string(), format!("{:?}", cand_out.code)));
        }
    }
    if let Some(exp_stdout) = &case.expected_stdout {
        checks_total += 1;
        let mode = if case.stdout_mode == OutputCompareMode::Ignore { OutputCompareMode::NormalizedText } else { case.stdout_mode };
        let act = match mode {
            OutputCompareMode::NormalizedText | OutputCompareMode::LineSet => {
                normalize_text(&cand_out.stdout_text(), cand_sb.path(), &req.candidate_executable)
            }
            _ => cand_out.stdout_text(),
        };
        let exp = match mode {
            OutputCompareMode::NormalizedText | OutputCompareMode::LineSet => exp_stdout.replace("\r\n", "\n"),
            _ => exp_stdout.clone(),
        };
        let before = diffs.len();
        compare_stream("stdout", mode, &exp, &act, false, &mut diffs);
        if diffs.len() == before {
            checks_passed += 1;
        }
    }
    if let Some(exp_stderr) = &case.expected_stderr {
        checks_total += 1;
        let mode = if case.stderr_mode == OutputCompareMode::Ignore { OutputCompareMode::NormalizedText } else { case.stderr_mode };
        let act = normalize_text(&cand_out.stderr_text(), cand_sb.path(), &req.candidate_executable);
        let before = diffs.len();
        compare_stream("stderr", mode, &exp_stderr.replace("\r\n", "\n"), &act, false, &mut diffs);
        if diffs.len() == before {
            checks_passed += 1;
        }
    }
    for ef in &case.expected_files {
        checks_total += 1;
        let target = cand_sb.path().join(&ef.rel_path);
        let sym_meta = std::fs::symlink_metadata(&target);
        if sym_meta.as_ref().is_ok_and(|m| m.file_type().is_symlink()) {
            push_diff(&mut diffs, FieldDiff::new(format!("fs:{}", ef.rel_path), "symlink_rejected", "regular file inside sandbox", "symlink"));
            continue;
        }
        let exists = sym_meta.is_ok_and(|m| m.is_file());
        if exists != ef.exists {
            push_diff(&mut diffs, FieldDiff::new(format!("fs:{}", ef.rel_path), "file_existence", ef.exists.to_string(), exists.to_string()));
            continue;
        }
        if !exists {
            checks_passed += 1;
            continue;
        }
        if !cand_sb
            .path()
            .canonicalize()
            .ok()
            .zip(target.canonicalize().ok())
            .is_some_and(|(sb, t)| breakitdown_platform::fs::normalize_canonical(&t).starts_with(breakitdown_platform::fs::normalize_canonical(&sb)))
        {
            push_diff(&mut diffs, FieldDiff::new(format!("fs:{}", ef.rel_path), "path_escape", "file inside sandbox", "path outside sandbox"));
            continue;
        }
        let Ok(bytes) = read_file_capped(&target, MAX_SNAPSHOT_FILE_BYTES) else {
            push_diff(&mut diffs, FieldDiff::new(format!("fs:{}", ef.rel_path), "file_unreadable", "readable <= 4 MiB", "unreadable or oversized"));
            continue;
        };
        let before = diffs.len();
        if let Some(exp_sha) = &ef.sha256 {
            let act_sha = sha256_hex(&bytes);
            if !act_sha.eq_ignore_ascii_case(exp_sha) {
                push_diff(&mut diffs, FieldDiff::new(format!("fs:{}", ef.rel_path), "sha256_mismatch", exp_sha.as_str(), act_sha));
            }
        }
        if let Some(needle) = &ef.utf8_contains {
            let text = String::from_utf8_lossy(&bytes);
            if !text.contains(needle.as_str()) {
                push_diff(&mut diffs, FieldDiff::new(format!("fs:{}", ef.rel_path), "missing_substring", needle.as_str(), "not found"));
            }
        }
        if let Some(shape) = &ef.json_shape {
            match serde_json::from_slice::<Value>(&bytes) {
                Ok(actual) => diff_json_shape(&format!("fs:{}", ef.rel_path), shape, &actual, &mut diffs),
                Err(e) => push_diff(&mut diffs, FieldDiff::new(format!("fs:{}", ef.rel_path), "invalid_json", "valid JSON", e.to_string())),
            }
        }
        if diffs.len() == before {
            checks_passed += 1;
        }
    }

    let score = if checks_total > 0 { Some(round2((checks_passed as f64 / checks_total as f64) * 100.0)) } else { None };
    let outcome = if !diffs.is_empty() {
        CaseOutcome::Failed
    } else if !limitations.is_empty() {
        CaseOutcome::Partial
    } else {
        CaseOutcome::Passed
    };

    CaseResult {
        id: case.id.clone(),
        title,
        surface: VerifierSurface::CliIo,
        outcome,
        score,
        duration_ms: start.elapsed().as_millis() as u64,
        diffs,
        limitations,
        backing_clause_id: case.backing_clause_id.clone(),
    }
}

fn failed_setup(case: &CliCaseSpec, title: String, start: Instant, msg: String) -> CaseResult {
    CaseResult {
        id: case.id.clone(),
        title,
        surface: VerifierSurface::CliIo,
        outcome: CaseOutcome::Failed,
        score: Some(0.0),
        duration_ms: start.elapsed().as_millis() as u64,
        diffs: vec![FieldDiff::new("setup", "execution_error", "runnable command", msg)],
        limitations: Vec::new(),
        backing_clause_id: case.backing_clause_id.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VerificationGrade;

    #[test]
    fn cli_matrix_honestly_grades_unverified_when_no_oracle_exists() {
        let req = CliMatrixRequest {
            candidate_executable: PathBuf::from("nonexistent"),
            candidate_base_args: Vec::new(),
            baseline_executable: None,
            baseline_base_args: Vec::new(),
            cases: vec![CliCaseSpec {
                id: "no-oracle".into(),
                title: None,
                args: Vec::new(),
                stdin_utf8: None,
                stdin_base64: None,
                env: BTreeMap::new(),
                seed_files: BTreeMap::new(),
                timeout_ms: 1000,
                stdout_mode: OutputCompareMode::NormalizedText,
                stderr_mode: OutputCompareMode::Ignore,
                check_filesystem: false,
                expected_exit_code: None,
                expected_stdout: None,
                expected_stderr: None,
                expected_files: Vec::new(),
                backing_clause_id: None,
            }],
            threshold: 100.0,
            clean_room: true,
        };
        let r = verify_cli_matrix(&req);
        assert_eq!(r.grade, VerificationGrade::Unverified);
        assert_eq!(r.cases_unverified, 1);
    }

    #[test]
    fn cli_matrix_verifies_exit_stdout_json_shape_and_filesystem_side_effects() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("fx.rs");
        let exe = tmp.path().join(if cfg!(windows) { "fx.exe" } else { "fx" });
        std::fs::write(
            &src,
            r#"
use std::io::Read;
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("json") => println!("{{\"ok\":true,\"items\":[{{\"id\":1}}]}}"),
        Some("write") => {
            let mut buf = String::new();
            let _ = std::io::stdin().read_to_string(&mut buf);
            std::fs::write("out.txt", format!("got:{buf}")).unwrap();
            println!("wrote 127.0.0.1:43210");
        }
        Some("fail") => std::process::exit(3),
        _ => println!("hello world"),
    }
}
"#,
        )
        .unwrap();
        let status = Process::new("rustc").args([src.to_str().unwrap(), "-o", exe.to_str().unwrap()]).run().unwrap();
        assert!(status.success, "rustc failed: {}", status.stderr_text());

        let req = CliMatrixRequest {
            candidate_executable: exe.clone(),
            candidate_base_args: Vec::new(),
            baseline_executable: Some(exe.clone()),
            baseline_base_args: Vec::new(),
            cases: vec![
                CliCaseSpec {
                    id: "json".into(),
                    title: Some("JSON contract".into()),
                    args: vec!["json".into()],
                    stdin_utf8: None,
                    stdin_base64: None,
                    env: BTreeMap::new(),
                    seed_files: BTreeMap::new(),
                    timeout_ms: 5000,
                    stdout_mode: OutputCompareMode::JsonStructural,
                    stderr_mode: OutputCompareMode::Ignore,
                    check_filesystem: true,
                    expected_exit_code: Some(0),
                    expected_stdout: None,
                    expected_stderr: None,
                    expected_files: Vec::new(),
                    backing_clause_id: None,
                },
                CliCaseSpec {
                    id: "write".into(),
                    title: Some("File side effect".into()),
                    args: vec!["write".into()],
                    stdin_utf8: Some("payload".into()),
                    stdin_base64: None,
                    env: BTreeMap::new(),
                    seed_files: BTreeMap::new(),
                    timeout_ms: 5000,
                    stdout_mode: OutputCompareMode::NormalizedText,
                    stderr_mode: OutputCompareMode::Ignore,
                    check_filesystem: true,
                    expected_exit_code: Some(0),
                    expected_stdout: Some("wrote 127.0.0.1:<port>\n".into()),
                    expected_stderr: None,
                    expected_files: vec![ExpectedFileSpec {
                        rel_path: "out.txt".into(),
                        exists: true,
                        sha256: None,
                        utf8_contains: Some("got:payload".into()),
                        json_shape: None,
                    }],
                    backing_clause_id: None,
                },
                CliCaseSpec {
                    id: "mismatch".into(),
                    title: Some("Intentional exit mismatch".into()),
                    args: vec!["fail".into()],
                    stdin_utf8: None,
                    stdin_base64: None,
                    env: BTreeMap::new(),
                    seed_files: BTreeMap::new(),
                    timeout_ms: 5000,
                    stdout_mode: OutputCompareMode::Ignore,
                    stderr_mode: OutputCompareMode::Ignore,
                    check_filesystem: false,
                    expected_exit_code: Some(0),
                    expected_stdout: None,
                    expected_stderr: None,
                    expected_files: Vec::new(),
                    backing_clause_id: None,
                },
            ],
            threshold: 100.0,
            clean_room: false,
        };
        let report = verify_cli_matrix(&req);
        assert_eq!(report.cases_passed, 2);
        assert_eq!(report.cases_failed, 1);
        assert_eq!(report.grade, VerificationGrade::VerifiedFail);
        assert!(report.verify_id());
    }
}
