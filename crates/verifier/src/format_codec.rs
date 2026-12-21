//! Harness 4: Format & Codec Differential Corpus Verifier.
//!
//! Tests candidate decoders/parsers (and optional encoders for `decode -> encode -> decode`
//! round-trip fidelity) across `valid`, `boundary`, and `hostile` inputs against an optional
//! baseline executable, a built-in pure-Rust `breakitdown-formats` oracle, or explicit
//! expectations. Crashes, signals, or timeouts on any input fail immediately.

use crate::{CaseOutcome, CaseResult, FieldDiff, VerificationReport, VerifierSurface, diff_json_exact, push_diff, round2};
use base64::Engine as _;
use breakitdown_evidence::sha256_hex;
use breakitdown_platform::fs::read_file_capped;
use breakitdown_platform::process::{Output, Process};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_CORPUS_BYTES: u64 = 16 * 1024 * 1024;
const MAX_OUT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CorpusCaseKind {
    Valid,
    Boundary,
    Hostile,
}

/// Built-in pure-Rust `breakitdown-formats` accept/reject oracles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BuiltinCodecOracle {
    Json,
    Har,
    Pcap,
    Zip,
    Tar,
    SqliteHeader,
    PeHeader,
    ElfHeader,
    WasmModule,
    Utf8Lines,
}

/// One corpus input sample (`inline UTF-8`, `base64`, or file path).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CorpusInput {
    pub id: String,
    pub kind: CorpusCaseKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_utf8: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_accept: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_decoded_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_decoded_json: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backing_clause_id: Option<String>,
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

/// Parameters for a Format & Codec differential corpus run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CodecVerifyRequest {
    pub candidate_executable: PathBuf,
    /// Args for decoding; `"{input}"` is replaced by a temp input file path (else piped via stdin).
    #[serde(default)]
    pub candidate_decode_args: Vec<String>,
    /// Optional encoder args enabling `decode -> encode -> decode` round-trip fidelity checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_encode_args: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_executable: Option<PathBuf>,
    #[serde(default)]
    pub baseline_decode_args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builtin_oracle: Option<BuiltinCodecOracle>,
    #[serde(default)]
    pub corpus: Vec<CorpusInput>,
    #[serde(default = "default_true")]
    pub include_synthetic_hostile: bool,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_threshold")]
    pub threshold: f64,
    #[serde(default)]
    pub clean_room: bool,
}

/// Run the format/codec differential corpus verifier and return an honestly graded report.
pub fn verify_format_codec(req: &CodecVerifyRequest) -> VerificationReport {
    let cases = run_codec_cases(req);
    VerificationReport::build(VerifierSurface::FormatCodec, req.threshold, req.clean_room, None, cases)
}

/// Run individual format/codec cases for reuse by [`crate::suite`].
pub fn run_codec_cases(req: &CodecVerifyRequest) -> Vec<CaseResult> {
    let mut all_inputs = req.corpus.clone();
    if req.include_synthetic_hostile {
        all_inputs.extend(synthetic_hostile_inputs(&req.corpus, req.builtin_oracle));
    }

    let mut results = Vec::with_capacity(all_inputs.len());
    for sample in &all_inputs {
        results.push(run_one_sample(req, sample));
    }
    results
}

fn synthetic_hostile_inputs(corpus: &[CorpusInput], oracle: Option<BuiltinCodecOracle>) -> Vec<CorpusInput> {
    let mut out = vec![
        CorpusInput {
            id: "syn-empty-0-bytes".into(),
            kind: CorpusCaseKind::Boundary,
            input_base64: Some(String::new()),
            input_utf8: None,
            input_path: None,
            expected_accept: None,
            expected_decoded_sha256: None,
            expected_decoded_json: None,
            backing_clause_id: None,
        },
        CorpusInput {
            id: "syn-truncated-1-byte".into(),
            kind: CorpusCaseKind::Hostile,
            input_base64: Some(base64::engine::general_purpose::STANDARD.encode([0x7bu8])),
            input_utf8: None,
            input_path: None,
            expected_accept: None,
            expected_decoded_sha256: None,
            expected_decoded_json: None,
            backing_clause_id: None,
        },
        CorpusInput {
            id: "syn-bad-magic-ff".into(),
            kind: CorpusCaseKind::Hostile,
            input_base64: Some(base64::engine::general_purpose::STANDARD.encode([0xffu8; 16])),
            input_utf8: None,
            input_path: None,
            expected_accept: None,
            expected_decoded_sha256: None,
            expected_decoded_json: None,
            backing_clause_id: None,
        },
        CorpusInput {
            id: "syn-oversized-len-header".into(),
            kind: CorpusCaseKind::Hostile,
            input_base64: Some(base64::engine::general_purpose::STANDARD.encode([0xff, 0xff, 0xff, 0x7f, 0x00, 0x00, 0x00, 0x00])),
            input_utf8: None,
            input_path: None,
            expected_accept: None,
            expected_decoded_sha256: None,
            expected_decoded_json: None,
            backing_clause_id: None,
        },
        CorpusInput {
            id: "syn-invalid-utf8-fe-ff".into(),
            kind: CorpusCaseKind::Hostile,
            input_base64: Some(base64::engine::general_purpose::STANDARD.encode([0xfe, 0xff, 0x80, 0xc0])),
            input_utf8: None,
            input_path: None,
            expected_accept: None,
            expected_decoded_sha256: None,
            expected_decoded_json: None,
            backing_clause_id: None,
        },
    ];
    // Add truncated seed prefix when a valid input exists.
    if let Some(valid_seed) = corpus.iter().find(|c| c.kind == CorpusCaseKind::Valid)
        && let Ok(bytes) = resolve_input_bytes(valid_seed)
        && bytes.len() >= 4
    {
        let half = bytes.len() / 2;
        out.push(CorpusInput {
            id: format!("syn-truncated-seed-{half}b"),
            kind: CorpusCaseKind::Hostile,
            input_base64: Some(base64::engine::general_purpose::STANDARD.encode(&bytes[..half])),
            input_utf8: None,
            input_path: None,
            expected_accept: if matches!(oracle, Some(BuiltinCodecOracle::Json | BuiltinCodecOracle::Zip | BuiltinCodecOracle::WasmModule)) {
                Some(false)
            } else {
                None
            },
            expected_decoded_sha256: None,
            expected_decoded_json: None,
            backing_clause_id: None,
        });
    }
    out
}

fn resolve_input_bytes(sample: &CorpusInput) -> Result<Vec<u8>, String> {
    if let Some(b64) = &sample.input_base64 {
        base64::engine::general_purpose::STANDARD.decode(b64.trim()).map_err(|e| format!("invalid input_base64: {e}"))
    } else if let Some(text) = &sample.input_utf8 {
        Ok(text.as_bytes().to_vec())
    } else if let Some(p) = &sample.input_path {
        read_file_capped(p, MAX_CORPUS_BYTES).map_err(|e| format!("cannot read corpus input {}: {e}", p.display()))
    } else {
        Err("corpus input has no input_base64, input_utf8, or input_path".into())
    }
}

fn eval_builtin_oracle(oracle: BuiltinCodecOracle, bytes: &[u8]) -> bool {
    match oracle {
        BuiltinCodecOracle::Json => serde_json::from_slice::<Value>(bytes).is_ok(),
        BuiltinCodecOracle::Har => breakitdown_formats::har::parse(bytes, 128).is_ok(),
        BuiltinCodecOracle::Pcap => breakitdown_formats::pcap::summarize(bytes, &|| false).is_ok(),
        BuiltinCodecOracle::Zip => breakitdown_formats::zip::parse(bytes, 4096).is_ok(),
        BuiltinCodecOracle::Tar => breakitdown_formats::tarcpio::tar(bytes, 1024).is_some(),
        BuiltinCodecOracle::SqliteHeader => breakitdown_formats::sqlite::SqliteDb::parse(bytes).is_ok(),
        BuiltinCodecOracle::PeHeader => breakitdown_formats::pe::headers(bytes).is_ok(),
        BuiltinCodecOracle::ElfHeader => breakitdown_formats::elf::program_headers(bytes).is_ok(),
        BuiltinCodecOracle::WasmModule => breakitdown_formats::wasm::inspect(bytes).is_ok(),
        BuiltinCodecOracle::Utf8Lines => std::str::from_utf8(bytes).is_ok(),
    }
}

fn run_with_bytes(exe: &Path, args: &[String], input: &[u8], timeout_ms: u64, label: &str) -> Result<Output, String> {
    if !exe.is_file() {
        return Err(format!("executable not found: {}", exe.display()));
    }
    let timeout = Duration::from_millis(timeout_ms.clamp(50, 120_000));
    let uses_file = args.iter().any(|a| a.contains("{input}"));
    let temp_file = if uses_file {
        let mut f = tempfile::Builder::new()
            .prefix(&format!("bid-codec-{label}-"))
            .suffix(".bin")
            .tempfile()
            .map_err(|e| format!("cannot create temp corpus file: {e}"))?;
        std::io::Write::write_all(&mut f, input).map_err(|e| format!("cannot write temp corpus file: {e}"))?;
        Some(f.into_temp_path())
    } else {
        None
    };
    let mut resolved_args = Vec::with_capacity(args.len());
    if let Some(ref tf) = temp_file {
        let s = tf.to_string_lossy().into_owned();
        for a in args {
            resolved_args.push(a.replace("{input}", &s));
        }
    } else {
        resolved_args.extend(args.iter().cloned());
    }
    let mut proc = Process::new(exe).args(&resolved_args).env_clear().timeout(timeout).idle_timeout(timeout).stdout_cap(MAX_OUT_BYTES).stderr_cap(256 * 1024);
    for key in
        if cfg!(windows) { ["PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP"].as_slice() } else { ["PATH", "LANG", "LC_ALL", "TMPDIR"].as_slice() }
    {
        if let Some(val) = std::env::var_os(key) {
            proc = proc.env(key, val);
        }
    }
    if !uses_file {
        proc = proc.stdin_bytes(input.to_vec());
    }
    let res = proc.run().map_err(|e| e.to_string());
    drop(temp_file);
    res
}

fn run_one_sample(req: &CodecVerifyRequest, sample: &CorpusInput) -> CaseResult {
    let start = Instant::now();
    let title = format!("{:?} input `{}`", sample.kind, sample.id);
    let input = match resolve_input_bytes(sample) {
        Ok(b) => b,
        Err(e) => {
            return CaseResult {
                id: sample.id.clone(),
                title,
                surface: VerifierSurface::FormatCodec,
                outcome: CaseOutcome::Failed,
                score: Some(0.0),
                duration_ms: start.elapsed().as_millis() as u64,
                diffs: vec![FieldDiff::new("input", "input_error", "valid corpus input", e)],
                limitations: Vec::new(),
                backing_clause_id: sample.backing_clause_id.clone(),
            };
        }
    };

    let cand_out = match run_with_bytes(&req.candidate_executable, &req.candidate_decode_args, &input, req.timeout_ms, "cand") {
        Ok(o) => o,
        Err(e) => {
            return CaseResult {
                id: sample.id.clone(),
                title,
                surface: VerifierSurface::FormatCodec,
                outcome: CaseOutcome::Failed,
                score: Some(0.0),
                duration_ms: start.elapsed().as_millis() as u64,
                diffs: vec![FieldDiff::new("decode", "execution_error", "clean exit", e)],
                limitations: Vec::new(),
                backing_clause_id: sample.backing_clause_id.clone(),
            };
        }
    };

    let mut diffs = Vec::new();
    let mut limitations = Vec::new();
    if cand_out.code.is_none() {
        push_diff(&mut diffs, FieldDiff::new("exit_code", "crash_or_timeout", "clean exit code", "signal or timeout"));
    }
    let cand_accept = cand_out.code == Some(0);

    let mut baseline_stdout = None;
    let oracle_accept = if let Some(base_exe) = &req.baseline_executable {
        match run_with_bytes(base_exe, &req.baseline_decode_args, &input, req.timeout_ms, "base") {
            Ok(bo) => {
                if bo.code.is_none() {
                    limitations.push("baseline executable hung or crashed on this input".into());
                    None
                } else {
                    baseline_stdout = Some(bo.stdout.clone());
                    Some(bo.code == Some(0))
                }
            }
            Err(e) => {
                limitations.push(format!("baseline failed to execute: {e}"));
                None
            }
        }
    } else if let Some(oracle) = req.builtin_oracle {
        Some(eval_builtin_oracle(oracle, &input))
    } else {
        sample.expected_accept
    };

    let mut checks_total = 0u32;
    let mut checks_passed = 0u32;
    if let Some(exp_acc) = oracle_accept {
        checks_total += 1;
        if cand_accept == exp_acc {
            checks_passed += 1;
        } else {
            push_diff(&mut diffs, FieldDiff::new("accept", "accept_mismatch", exp_acc.to_string(), cand_accept.to_string()));
        }
    } else {
        limitations.push("No accept/reject oracle available for this corpus input.".into());
    }

    if cand_accept {
        if let Some(exp_sha) = &sample.expected_decoded_sha256 {
            checks_total += 1;
            let act_sha = sha256_hex(&cand_out.stdout);
            if act_sha.eq_ignore_ascii_case(exp_sha) {
                checks_passed += 1;
            } else {
                push_diff(&mut diffs, FieldDiff::new("decoded.sha256", "sha256_mismatch", exp_sha.as_str(), act_sha));
            }
        }
        if let Some(exp_json) = &sample.expected_decoded_json {
            checks_total += 1;
            match serde_json::from_slice::<Value>(&cand_out.stdout) {
                Ok(act_json) => {
                    let before = diffs.len();
                    diff_json_exact("$", exp_json, &act_json, &mut diffs);
                    if diffs.len() == before {
                        checks_passed += 1;
                    }
                }
                Err(e) => push_diff(&mut diffs, FieldDiff::new("decoded.json", "invalid_json", "valid JSON", e.to_string())),
            }
        }
        if let Some(base_bytes) = baseline_stdout
            && oracle_accept == Some(true)
        {
            checks_total += 1;
            if cand_out.stdout == base_bytes {
                checks_passed += 1;
            } else if let (Ok(bv), Ok(cv)) = (serde_json::from_slice::<Value>(&base_bytes), serde_json::from_slice::<Value>(&cand_out.stdout)) {
                let before = diffs.len();
                diff_json_exact("$", &bv, &cv, &mut diffs);
                if diffs.len() == before {
                    checks_passed += 1;
                }
            } else {
                let bsha = sha256_hex(&base_bytes);
                let csha = sha256_hex(&cand_out.stdout);
                push_diff(
                    &mut diffs,
                    FieldDiff::new(
                        "decoded.bytes",
                        "output_mismatch",
                        if req.clean_room { "<redacted-baseline>".into() } else { format!("sha256={}", &bsha[..16]) },
                        format!("sha256={}", &csha[..16]),
                    ),
                );
            }
        }

        // Round-trip fidelity check: decode -> encode -> decode.
        if sample.kind == CorpusCaseKind::Valid
            && let Some(enc_args) = &req.candidate_encode_args
        {
            checks_total += 1;
            let dec1 = &cand_out.stdout;
            match run_with_bytes(&req.candidate_executable, enc_args, dec1, req.timeout_ms, "enc") {
                Ok(enc_out) if enc_out.code == Some(0) => {
                    match run_with_bytes(&req.candidate_executable, &req.candidate_decode_args, &enc_out.stdout, req.timeout_ms, "dec2") {
                        Ok(dec2_out) if dec2_out.code == Some(0) => {
                            let same_bytes = dec2_out.stdout == *dec1;
                            let same_json = matches!(
                                (serde_json::from_slice::<Value>(dec1), serde_json::from_slice::<Value>(&dec2_out.stdout)),
                                (Ok(a), Ok(b)) if a == b
                            );
                            if same_bytes || same_json {
                                checks_passed += 1;
                            } else {
                                push_diff(
                                    &mut diffs,
                                    FieldDiff::new(
                                        "roundtrip",
                                        "roundtrip_mismatch",
                                        format!("sha256={}", &sha256_hex(dec1)[..16]),
                                        format!("sha256={}", &sha256_hex(&dec2_out.stdout)[..16]),
                                    ),
                                );
                            }
                        }
                        Ok(dec2_out) => {
                            push_diff(&mut diffs, FieldDiff::new("roundtrip.decode2", "roundtrip_failed", "exit 0", format!("{:?}", dec2_out.code)));
                        }
                        Err(e) => push_diff(&mut diffs, FieldDiff::new("roundtrip.decode2", "execution_error", "exit 0", e)),
                    }
                }
                Ok(enc_out) => push_diff(&mut diffs, FieldDiff::new("roundtrip.encode", "roundtrip_failed", "exit 0", format!("{:?}", enc_out.code))),
                Err(e) => push_diff(&mut diffs, FieldDiff::new("roundtrip.encode", "execution_error", "exit 0", e)),
            }
        }
    }

    let score = if checks_total > 0 { Some(round2((checks_passed as f64 / checks_total as f64) * 100.0)) } else { None };
    let outcome = if !diffs.is_empty() {
        CaseOutcome::Failed
    } else if oracle_accept.is_none() {
        CaseOutcome::Unverified
    } else if !limitations.is_empty() {
        CaseOutcome::Partial
    } else {
        CaseOutcome::Passed
    };

    CaseResult {
        id: sample.id.clone(),
        title,
        surface: VerifierSurface::FormatCodec,
        outcome,
        score,
        duration_ms: start.elapsed().as_millis() as u64,
        diffs,
        limitations,
        backing_clause_id: sample.backing_clause_id.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VerificationGrade;

    #[test]
    fn codec_corpus_checks_json_oracle_roundtrip_and_hostile_inputs() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("codec.rs");
        let exe = tmp.path().join(if cfg!(windows) { "codec.exe" } else { "codec" });
        std::fs::write(
            &src,
            r#"
use std::io::{Read, Write};
fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    let s = match std::str::from_utf8(&input) {
        Ok(t) => t.trim(),
        Err(_) => std::process::exit(2),
    };
    if !(s.starts_with('{') && s.ends_with('}')) && !(s.starts_with('[') && s.ends_with(']')) {
        std::process::exit(2);
    }
    if mode == "enc" || mode == "dec" {
        std::io::stdout().write_all(s.as_bytes()).unwrap();
    }
}
"#,
        )
        .unwrap();
        let built = Process::new("rustc").args([src.to_str().unwrap(), "-o", exe.to_str().unwrap()]).run().unwrap();
        assert!(built.success, "rustc failed: {}", built.stderr_text());

        let rep = verify_format_codec(&CodecVerifyRequest {
            candidate_executable: exe,
            candidate_decode_args: vec!["dec".into()],
            candidate_encode_args: Some(vec!["enc".into()]),
            baseline_executable: None,
            baseline_decode_args: Vec::new(),
            builtin_oracle: Some(BuiltinCodecOracle::Json),
            corpus: vec![CorpusInput {
                id: "valid-obj".into(),
                kind: CorpusCaseKind::Valid,
                input_base64: None,
                input_utf8: Some(r#"{"a":1}"#.into()),
                input_path: None,
                expected_accept: Some(true),
                expected_decoded_sha256: None,
                expected_decoded_json: None,
                backing_clause_id: None,
            }],
            include_synthetic_hostile: true,
            timeout_ms: 5000,
            threshold: 100.0,
            clean_room: true,
        });
        assert_eq!(rep.grade, VerificationGrade::VerifiedPass);
        assert!(rep.cases_total >= 6);
        assert_eq!(rep.cases_failed, 0);
        assert!(rep.verify_id());
    }
}
