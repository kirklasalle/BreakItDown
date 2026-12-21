//! Harness 2: HTTP / JSON-RPC / Protocol Contract Replay Verifier.
//!
//! Replays sequential HTTP/RPC request sequences from explicit steps, HAR 1.2 recordings, or
//! PCAP/PCAPNG captures against a **loopback-only** live server (with persistent Cookie jar),
//! captured response lists, or a candidate HAR file. Diffs status codes, normalized media types,
//! required headers, JSON-RPC 2.0 envelopes, and recursive JSON structural outlines.

use crate::{CaseOutcome, CaseResult, FieldDiff, VerificationReport, VerifierSurface, diff_json_outline, json_outline, push_diff, round2};
use breakitdown_formats::har;
use breakitdown_formats::pcap::{self, Capture, Decoded};
use breakitdown_platform::fs::read_file_capped;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_CAPTURE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_HTTP_TIMEOUT_MS: u64 = 5_000;

/// Baseline source defining the expected request sequence and response contracts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProtocolBaselineSource {
    Steps {
        steps: Vec<ProtocolStepSpec>,
    },
    HarFile {
        path: PathBuf,
        #[serde(default)]
        only_hosts: Vec<String>,
        #[serde(default = "default_max_steps")]
        max_steps: usize,
    },
    PcapFile {
        path: PathBuf,
        #[serde(default = "default_max_steps")]
        max_steps: usize,
    },
}

fn default_max_steps() -> usize {
    128
}

fn default_threshold() -> f64 {
    100.0
}

fn default_timeout_ms() -> u64 {
    DEFAULT_HTTP_TIMEOUT_MS
}

/// Candidate target receiving the replayed requests.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProtocolCandidateTarget {
    LiveLoopback {
        base_url: String,
        #[serde(default = "default_timeout_ms")]
        timeout_ms: u64,
    },
    CapturedResponses {
        responses: Vec<CapturedHttpResponse>,
    },
    HarFile {
        path: PathBuf,
    },
}

/// One expected HTTP or JSON-RPC step contract.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ProtocolStepSpec {
    pub id: String,
    pub method: String,
    pub path_and_query: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_utf8: Option<String>,
    pub expected_status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_content_type: Option<String>,
    #[serde(default)]
    pub expected_headers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_json_outline: Option<Value>,
    #[serde(default)]
    pub is_jsonrpc: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_jsonrpc_error: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backing_clause_id: Option<String>,
}

/// A previously captured candidate response for offline contract diffing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CapturedHttpResponse {
    pub method: String,
    pub path_and_query: String,
    pub status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_utf8: Option<String>,
}

/// Request payload for HTTP / RPC / Protocol differential replay verification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct HttpVerifyRequest {
    pub baseline: ProtocolBaselineSource,
    pub candidate: ProtocolCandidateTarget,
    #[serde(default = "default_threshold")]
    pub threshold: f64,
    #[serde(default)]
    pub clean_room: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackEndpoint {
    pub addr: SocketAddr,
    pub host_header: String,
}

/// Strictly validate that `base_url` is plain `http://` targeting loopback only (`127.0.0.1`,
/// `[::1]`, or `localhost`, with a non-zero port and no credentials/path/query).
pub fn validate_loopback_base_url(base_url: &str) -> Result<LoopbackEndpoint, String> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let rest = trimmed.strip_prefix("http://").ok_or_else(|| format!("only loopback http:// URLs are allowed (rejected `{base_url}`)"))?;
    if rest.contains('@') || rest.contains('/') || rest.contains('?') || rest.contains('#') {
        return Err(format!("base_url must be http://<loopback-host>:<port> without credentials, path, or query: `{base_url}`"));
    }
    let (host, port_str) = if let Some(after_bracket) = rest.strip_prefix('[') {
        let (h, tail) = after_bracket.split_once(']').ok_or_else(|| format!("unclosed IPv6 bracket in `{base_url}`"))?;
        let p = tail.strip_prefix(':').ok_or_else(|| format!("explicit port required in `{base_url}`"))?;
        (h, p)
    } else {
        rest.rsplit_once(':').ok_or_else(|| format!("explicit port required in `{base_url}`"))?
    };
    let port: u16 = port_str.parse().map_err(|_| format!("invalid port `{port_str}` in `{base_url}`"))?;
    if port == 0 {
        return Err("port must be greater than 0".into());
    }
    let (ip, host_header) = match host.to_ascii_lowercase().as_str() {
        "127.0.0.1" => (IpAddr::V4(Ipv4Addr::LOCALHOST), format!("127.0.0.1:{port}")),
        "localhost" => (IpAddr::V4(Ipv4Addr::LOCALHOST), format!("localhost:{port}")),
        "::1" => (IpAddr::V6(Ipv6Addr::LOCALHOST), format!("[::1]:{port}")),
        other => return Err(format!("non-loopback host `{other}` is refused (SSRF guard allows only 127.0.0.1, localhost, or [::1])")),
    };
    Ok(LoopbackEndpoint { addr: SocketAddr::new(ip, port), host_header })
}

struct ExtractedStep {
    spec: ProtocolStepSpec,
    limitations: Vec<String>,
}

/// Run the HTTP / RPC / Protocol replay verifier and return an honestly graded report.
pub fn verify_http_protocol(req: &HttpVerifyRequest) -> Result<VerificationReport, String> {
    if let ProtocolCandidateTarget::LiveLoopback { base_url, .. } = &req.candidate {
        let _ = validate_loopback_base_url(base_url)?;
    }
    let cases = run_http_cases(req)?;
    Ok(VerificationReport::build(VerifierSurface::HttpProtocol, req.threshold, req.clean_room, None, cases))
}

/// Run individual HTTP / RPC protocol steps for reuse by [`crate::suite`].
pub fn run_http_cases(req: &HttpVerifyRequest) -> Result<Vec<CaseResult>, String> {
    let endpoint = match &req.candidate {
        ProtocolCandidateTarget::LiveLoopback { base_url, timeout_ms } => {
            Some((validate_loopback_base_url(base_url)?, Duration::from_millis((*timeout_ms).clamp(100, 60_000))))
        }
        _ => None,
    };
    let steps = load_baseline_steps(&req.baseline)?;
    let offline_responses = match &req.candidate {
        ProtocolCandidateTarget::CapturedResponses { responses } => Some(responses.clone()),
        ProtocolCandidateTarget::HarFile { path } => Some(load_candidate_har(path)?),
        ProtocolCandidateTarget::LiveLoopback { .. } => None,
    };

    let mut cookie_jar: BTreeMap<String, String> = BTreeMap::new();
    let mut results = Vec::with_capacity(steps.len());
    for (idx, extracted) in steps.into_iter().enumerate() {
        let start = Instant::now();
        let step = extracted.spec;
        let mut limitations = extracted.limitations;
        let actual_res = if let Some((ref ep, timeout)) = endpoint {
            send_loopback_request(ep, timeout, &step, &mut cookie_jar)
        } else if let Some(ref list) = offline_responses {
            match list.get(idx) {
                Some(r) => Ok(r.clone()),
                None => Err(format!("candidate supplied only {} response(s); missing step #{idx}", list.len())),
            }
        } else {
            Err("no candidate target configured".into())
        };

        let actual = match actual_res {
            Ok(a) => a,
            Err(e) => {
                results.push(CaseResult {
                    id: step.id.clone(),
                    title: format!("{} {}", step.method, step.path_and_query),
                    surface: VerifierSurface::HttpProtocol,
                    outcome: CaseOutcome::Failed,
                    score: Some(0.0),
                    duration_ms: start.elapsed().as_millis() as u64,
                    diffs: vec![FieldDiff::new("transport", "replay_error", "HTTP response", e)],
                    limitations,
                    backing_clause_id: step.backing_clause_id.clone(),
                });
                continue;
            }
        };

        let (score, diffs) = compare_step(&step, &actual, &mut limitations);
        let outcome = if !diffs.is_empty() {
            CaseOutcome::Failed
        } else if !limitations.is_empty() {
            CaseOutcome::Partial
        } else {
            CaseOutcome::Passed
        };
        results.push(CaseResult {
            id: step.id.clone(),
            title: format!("{} {}", step.method, step.path_and_query),
            surface: VerifierSurface::HttpProtocol,
            outcome,
            score: Some(score),
            duration_ms: start.elapsed().as_millis() as u64,
            diffs,
            limitations,
            backing_clause_id: step.backing_clause_id.clone(),
        });
    }
    Ok(results)
}

fn load_baseline_steps(source: &ProtocolBaselineSource) -> Result<Vec<ExtractedStep>, String> {
    match source {
        ProtocolBaselineSource::Steps { steps } => Ok(steps.iter().cloned().map(|spec| ExtractedStep { spec, limitations: Vec::new() }).collect()),
        ProtocolBaselineSource::HarFile { path, only_hosts, max_steps } => {
            let bytes = read_file_capped(path, MAX_CAPTURE_BYTES).map_err(|e| format!("cannot read HAR {}: {e}", path.display()))?;
            let parsed = har::parse(&bytes, (*max_steps).clamp(1, 512)).map_err(|e| format!("HAR parse failed: {e:?}"))?;
            let mut out = Vec::new();
            for (i, entry) in parsed.entries.iter().enumerate() {
                let Some((host, path_q)) = split_host_and_path(&entry.request.url) else { continue };
                if !only_hosts.is_empty() && !only_hosts.iter().any(|h| h.eq_ignore_ascii_case(&host)) {
                    continue;
                }
                let mut limitations = Vec::new();
                let headers: BTreeMap<String, String> =
                    entry.request.headers.iter().filter(|(k, _)| !is_credential_header(k)).map(|(k, v)| (k.to_ascii_lowercase(), v.clone())).collect();
                let body_utf8 = entry.request.post.as_ref().and_then(|p| p.text.clone());
                let content_type = header_value_ci(&entry.response.headers, "content-type").map(normalize_media_type);
                let resp_body = entry.response.text.as_deref();
                let status = u16::try_from(entry.response.status).unwrap_or(0);
                let mut expected_json_outline = None;
                let mut is_jsonrpc = false;
                let mut expect_jsonrpc_error = None;
                if let Some(text) = resp_body
                    && let Ok(val) = serde_json::from_str::<Value>(text)
                {
                    if val.get("jsonrpc").and_then(Value::as_str) == Some("2.0") {
                        is_jsonrpc = true;
                        expect_jsonrpc_error = Some(val.get("error").is_some());
                    }
                    expected_json_outline = Some(json_outline(&val));
                }
                if status == 304 && resp_body.is_none_or(str::is_empty) {
                    limitations.push("Recorded HTTP 304 response has no cached body to verify.".into());
                }
                out.push(ExtractedStep {
                    spec: ProtocolStepSpec {
                        id: format!("har-{:03}", i + 1),
                        method: entry.request.method.to_ascii_uppercase(),
                        path_and_query: path_q,
                        headers,
                        body_utf8,
                        expected_status: status,
                        expected_content_type: content_type,
                        expected_headers: Vec::new(),
                        expected_json_outline,
                        is_jsonrpc,
                        expect_jsonrpc_error,
                        backing_clause_id: None,
                    },
                    limitations,
                });
            }
            Ok(out)
        }
        ProtocolBaselineSource::PcapFile { path, max_steps } => {
            let bytes = read_file_capped(path, MAX_CAPTURE_BYTES).map_err(|e| format!("cannot read PCAP {}: {e}", path.display()))?;
            let cap = Capture::new(&bytes).map_err(|e| format!("PCAP parse failed: {e:?}"))?;
            let limit = (*max_steps).clamp(1, 512);
            let mut pending: BTreeMap<(IpAddr, u16, IpAddr, u16), (String, String)> = BTreeMap::new();
            let mut out = Vec::new();
            for frame in cap {
                if out.len() >= limit {
                    break;
                }
                let Decoded { ip, transport, http, .. } = pcap::decode(frame.link_type, frame.data);
                let (Some(ip), Some(tr), Some(h)) = (ip, transport, http) else { continue };
                let (Some(sp), Some(dp)) = (tr.src_port, tr.dst_port) else { continue };
                match h.kind {
                    "request" => {
                        if let (Some(method), Some(target)) = (h.method, h.target) {
                            pending.insert((ip.src, sp, ip.dst, dp), (method, target));
                        }
                    }
                    "response" => {
                        if let Some(status) = h.status {
                            let rev = (ip.dst, dp, ip.src, sp);
                            let Some((method, target)) = pending.remove(&rev) else { continue };
                            out.push(ExtractedStep {
                                spec: ProtocolStepSpec {
                                    id: format!("pcap-{:03}", out.len() + 1),
                                    method,
                                    path_and_query: target,
                                    headers: BTreeMap::new(),
                                    body_utf8: None,
                                    expected_status: status,
                                    expected_content_type: None,
                                    expected_headers: Vec::new(),
                                    expected_json_outline: None,
                                    is_jsonrpc: false,
                                    expect_jsonrpc_error: None,
                                    backing_clause_id: None,
                                },
                                limitations: vec!["PCAP frame header capture contains status/path only; response body schema was not captured.".into()],
                            });
                        }
                    }
                    _ => {}
                }
            }
            Ok(out)
        }
    }
}

fn load_candidate_har(path: &Path) -> Result<Vec<CapturedHttpResponse>, String> {
    let bytes = read_file_capped(path, MAX_CAPTURE_BYTES).map_err(|e| format!("cannot read candidate HAR {}: {e}", path.display()))?;
    let parsed = har::parse(&bytes, 512).map_err(|e| format!("candidate HAR parse failed: {e:?}"))?;
    let mut out = Vec::with_capacity(parsed.entries.len());
    for entry in &parsed.entries {
        let path_q = split_host_and_path(&entry.request.url).map(|(_, p)| p).unwrap_or_else(|| entry.request.url.clone());
        let headers: BTreeMap<String, String> =
            entry.response.headers.iter().filter(|(k, _)| !is_credential_header(k)).map(|(k, v)| (k.to_ascii_lowercase(), v.clone())).collect();
        let content_type = headers.get("content-type").map(|s| normalize_media_type(s));
        out.push(CapturedHttpResponse {
            method: entry.request.method.to_ascii_uppercase(),
            path_and_query: path_q,
            status: u16::try_from(entry.response.status).unwrap_or(0),
            content_type,
            headers,
            body_utf8: entry.response.text.clone(),
        });
    }
    Ok(out)
}

fn split_host_and_path(url: &str) -> Option<(String, String)> {
    if let Some(rest) = url.strip_prefix("http://").or_else(|| url.strip_prefix("https://")) {
        let (host, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        Some((host.to_string(), path.to_string()))
    } else if url.starts_with('/') {
        Some((String::new(), url.to_string()))
    } else {
        None
    }
}

fn is_credential_header(name: &str) -> bool {
    matches!(name.to_ascii_lowercase().as_str(), "authorization" | "proxy-authorization" | "cookie" | "set-cookie")
}

fn header_value_ci<'a>(headers: &'a [(String, String)], target: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(target)).map(|(_, v)| v.as_str())
}

fn normalize_media_type(raw: &str) -> String {
    raw.split(';').next().unwrap_or(raw).trim().to_ascii_lowercase()
}

fn send_loopback_request(
    ep: &LoopbackEndpoint,
    timeout: Duration,
    step: &ProtocolStepSpec,
    cookie_jar: &mut BTreeMap<String, String>,
) -> Result<CapturedHttpResponse, String> {
    let mut stream = TcpStream::connect_timeout(&ep.addr, timeout).map_err(|e| format!("loopback connect failed ({}): {e}", ep.addr))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let method = step.method.trim().to_ascii_uppercase();
    let target = if step.path_and_query.starts_with('/') { step.path_and_query.clone() } else { format!("/{}", step.path_and_query) };
    if method.is_empty() || method.bytes().any(|b| b <= 0x20 || b == 0x7f) || target.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("control characters or whitespace rejected in HTTP request line".into());
    }
    let body_bytes = step.body_utf8.as_deref().unwrap_or("").as_bytes();
    let mut req_buf = format!("{method} {target} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n", ep.host_header);
    let mut has_ct = false;
    for (k, v) in &step.headers {
        let lk = k.to_ascii_lowercase();
        if matches!(lk.as_str(), "host" | "content-length" | "transfer-encoding" | "connection" | "cookie")
            || k.contains('\r')
            || k.contains('\n')
            || v.contains('\r')
            || v.contains('\n')
        {
            continue;
        }
        if lk == "content-type" {
            has_ct = true;
        }
        req_buf.push_str(&format!("{k}: {v}\r\n"));
    }
    if !cookie_jar.is_empty() {
        let joined: Vec<String> = cookie_jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
        req_buf.push_str(&format!("Cookie: {}\r\n", joined.join("; ")));
    }
    if !body_bytes.is_empty() {
        if !has_ct {
            let ct = if step.is_jsonrpc || body_bytes.first() == Some(&b'{') || body_bytes.first() == Some(&b'[') { "application/json" } else { "text/plain" };
            req_buf.push_str(&format!("Content-Type: {ct}\r\n"));
        }
        req_buf.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
    }
    req_buf.push_str("\r\n");

    stream.write_all(req_buf.as_bytes()).map_err(|e| format!("write request head failed: {e}"))?;
    if !body_bytes.is_empty() {
        stream.write_all(body_bytes).map_err(|e| format!("write request body failed: {e}"))?;
    }
    stream.flush().map_err(|e| format!("flush failed: {e}"))?;

    let mut reader = BufReader::new(stream);
    const MAX_HEADER_LINE: usize = 16 * 1024;
    const MAX_HEADERS: usize = 256;
    let status_line = read_line_capped(&mut reader, MAX_HEADER_LINE, "status line")?;
    if status_line.is_empty() {
        return Err("empty HTTP response".into());
    }
    let status: u16 = status_line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or_else(|| format!("malformed status line: {status_line:?}"))?;

    let mut headers = BTreeMap::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut header_count = 0usize;
    loop {
        let line = read_line_capped(&mut reader, MAX_HEADER_LINE, "header")?;
        if line.is_empty() || line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > MAX_HEADERS {
            return Err(format!("HTTP response exceeded {MAX_HEADERS} headers"));
        }
        if let Some((k, v)) = line.trim_end_matches(['\r', '\n']).split_once(':') {
            let lk = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if lk == "set-cookie" {
                if let Some((pair, _)) = val.split_once(';').or(Some((val.as_str(), "")))
                    && let Some((ck, cv)) = pair.split_once('=')
                {
                    let ck = ck.trim();
                    if !ck.is_empty() {
                        cookie_jar.insert(ck.to_string(), cv.trim().to_string());
                    }
                }
                continue;
            }
            if lk == "content-length" {
                content_length = val.parse().ok();
            } else if lk == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            if !is_credential_header(&lk) {
                headers.insert(lk, val);
            }
        }
    }

    let body = if method == "HEAD" || matches!(status, 204 | 304) {
        Vec::new()
    } else if is_chunked {
        read_chunked(&mut reader, MAX_HTTP_BODY_BYTES)?
    } else if let Some(len) = content_length {
        if len > MAX_HTTP_BODY_BYTES {
            return Err(format!("HTTP Content-Length {len} exceeds {MAX_HTTP_BODY_BYTES} byte cap"));
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).map_err(|e| format!("read body failed: {e}"))?;
        buf
    } else {
        let mut buf = Vec::new();
        reader.take(MAX_HTTP_BODY_BYTES as u64 + 1).read_to_end(&mut buf).map_err(|e| format!("read body failed: {e}"))?;
        if buf.len() > MAX_HTTP_BODY_BYTES {
            return Err(format!("HTTP response exceeded {MAX_HTTP_BODY_BYTES} byte cap"));
        }
        buf
    };

    let content_type = headers.get("content-type").map(|s| normalize_media_type(s));
    Ok(CapturedHttpResponse {
        method,
        path_and_query: target,
        status,
        content_type,
        headers,
        body_utf8: (!body.is_empty()).then(|| String::from_utf8_lossy(&body).into_owned()),
    })
}

fn read_line_capped<R: BufRead>(reader: &mut R, cap: usize, label: &str) -> Result<String, String> {
    let mut out = Vec::new();
    loop {
        let buf = reader.fill_buf().map_err(|e| format!("read {label} failed: {e}"))?;
        if buf.is_empty() {
            break;
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len().saturating_add(take) > cap {
                return Err(format!("HTTP {label} exceeded {cap} byte cap"));
            }
            out.extend_from_slice(&buf[..take]);
            reader.consume(take);
            break;
        }
        let len = buf.len();
        if out.len().saturating_add(len) > cap {
            return Err(format!("HTTP {label} exceeded {cap} byte cap"));
        }
        out.extend_from_slice(buf);
        reader.consume(len);
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn read_chunked<R: BufRead>(reader: &mut R, cap: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let size_line = read_line_capped(reader, 1024, "chunk size")?;
        if size_line.is_empty() {
            break;
        }
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex, 16).map_err(|_| format!("invalid chunk size: {hex:?}"))?;
        if size == 0 {
            break;
        }
        if out.len().saturating_add(size) > cap {
            return Err("chunked response exceeded 4 MiB body cap".into());
        }
        let mut chunk = vec![0u8; size];
        reader.read_exact(&mut chunk).map_err(|e| format!("chunk data read failed: {e}"))?;
        out.extend_from_slice(&chunk);
        let _ = read_line_capped(reader, 1024, "chunk terminator")?;
    }
    Ok(out)
}

fn compare_step(step: &ProtocolStepSpec, actual: &CapturedHttpResponse, _limitations: &mut Vec<String>) -> (f64, Vec<FieldDiff>) {
    let mut diffs = Vec::new();
    let mut total = 1u32;
    let mut passed = 0u32;

    if actual.status == step.expected_status {
        passed += 1;
    } else {
        push_diff(&mut diffs, FieldDiff::new("status", "status_mismatch", step.expected_status.to_string(), actual.status.to_string()));
    }

    if let Some(exp_ct) = &step.expected_content_type {
        total += 1;
        let exp_norm = normalize_media_type(exp_ct);
        let act_norm = actual.content_type.as_deref().map(normalize_media_type).unwrap_or_default();
        if act_norm == exp_norm {
            passed += 1;
        } else {
            push_diff(&mut diffs, FieldDiff::new("headers.content-type", "content_type_mismatch", exp_norm, act_norm));
        }
    }

    for req_hdr in &step.expected_headers {
        total += 1;
        let key = req_hdr.to_ascii_lowercase();
        if actual.headers.keys().any(|k| k.eq_ignore_ascii_case(&key)) {
            passed += 1;
        } else {
            push_diff(&mut diffs, FieldDiff::new(format!("headers.{key}"), "missing_header", "present", "absent"));
        }
    }

    if step.is_jsonrpc || step.expected_json_outline.is_some() {
        let body_text = actual.body_utf8.as_deref().unwrap_or("");
        match serde_json::from_str::<Value>(body_text) {
            Ok(val) => {
                if step.is_jsonrpc {
                    total += 1;
                    let before = diffs.len();
                    if val.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
                        push_diff(&mut diffs, FieldDiff::new("$.jsonrpc", "jsonrpc_version", "2.0", format!("{}", val.get("jsonrpc").unwrap_or(&Value::Null))));
                    }
                    if let Some(want_err) = step.expect_jsonrpc_error {
                        let has_err = val.get("error").is_some();
                        let has_res = val.get("result").is_some();
                        if want_err && (!has_err || val.pointer("/error/code").and_then(Value::as_i64).is_none()) {
                            push_diff(&mut diffs, FieldDiff::new("$.error", "jsonrpc_envelope", "error object with numeric code", "missing error"));
                        } else if !want_err && (!has_res || has_err) {
                            push_diff(&mut diffs, FieldDiff::new("$.result", "jsonrpc_envelope", "result without error", body_text));
                        }
                    }
                    if diffs.len() == before {
                        passed += 1;
                    }
                }
                if let Some(outline) = &step.expected_json_outline {
                    total += 1;
                    let before = diffs.len();
                    diff_json_outline("$", outline, &val, &mut diffs);
                    if diffs.len() == before {
                        passed += 1;
                    }
                }
            }
            Err(e) => {
                total += 1;
                push_diff(&mut diffs, FieldDiff::new("body", "invalid_json", "valid JSON body", e.to_string()));
            }
        }
    }

    (round2((passed as f64 / total as f64) * 100.0), diffs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VerificationGrade;
    use breakitdown_platform::standin_server::{self, Limits, Request, Response};
    use serde_json::json;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn loopback_ssrf_guard_rejects_non_loopback_and_non_http_urls() {
        for bad in [
            "http://example.com:8080",
            "https://127.0.0.1:8080",
            "http://192.168.1.10:8080",
            "http://user:pw@127.0.0.1:8080",
            "http://127.0.0.1:0",
            "http://127.0.0.1:8080/api",
        ] {
            assert!(validate_loopback_base_url(bad).is_err(), "must reject {bad}");
        }
        assert!(validate_loopback_base_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_loopback_base_url("http://localhost:3000/").is_ok());
        assert!(validate_loopback_base_url("http://[::1]:9000").is_ok());
    }

    #[test]
    fn replays_stateful_http_and_jsonrpc_against_loopback_server() {
        let created = Arc::new(AtomicBool::new(false));
        let flag = created.clone();
        let server = standin_server::serve(
            0,
            Limits::default(),
            Arc::new(move |req: &Request| match (req.method.as_str(), req.path.as_str()) {
                ("POST", "/items") => {
                    flag.store(true, Ordering::SeqCst);
                    Response {
                        status: 201,
                        headers: vec![("Content-Type".into(), "application/json".into()), ("Set-Cookie".into(), "sid=abc; Path=/".into())],
                        body: br#"{"id":1,"name":"widget"}"#.to_vec(),
                    }
                }
                ("GET", "/items") => {
                    let body = if flag.load(Ordering::SeqCst) { json!([{"id": 1, "name": "widget"}]) } else { json!([]) };
                    Response::json(200, &body)
                }
                ("POST", "/rpc") => Response::json(200, &json!({"jsonrpc": "2.0", "id": 1, "result": {"sum": 7}})),
                _ => Response::json(404, &json!({"error": "not found"})),
            }),
        )
        .unwrap();

        let req = HttpVerifyRequest {
            baseline: ProtocolBaselineSource::Steps {
                steps: vec![
                    ProtocolStepSpec {
                        id: "create".into(),
                        method: "POST".into(),
                        path_and_query: "/items".into(),
                        headers: BTreeMap::new(),
                        body_utf8: Some(r#"{"name":"widget"}"#.into()),
                        expected_status: 201,
                        expected_content_type: Some("application/json".into()),
                        expected_headers: Vec::new(),
                        expected_json_outline: Some(json!({"id": "number", "name": "string"})),
                        is_jsonrpc: false,
                        expect_jsonrpc_error: None,
                        backing_clause_id: None,
                    },
                    ProtocolStepSpec {
                        id: "list".into(),
                        method: "GET".into(),
                        path_and_query: "/items".into(),
                        headers: BTreeMap::new(),
                        body_utf8: None,
                        expected_status: 200,
                        expected_content_type: Some("application/json".into()),
                        expected_headers: Vec::new(),
                        expected_json_outline: Some(json!([{"id": "number", "name": "string"}])),
                        is_jsonrpc: false,
                        expect_jsonrpc_error: None,
                        backing_clause_id: None,
                    },
                    ProtocolStepSpec {
                        id: "rpc".into(),
                        method: "POST".into(),
                        path_and_query: "/rpc".into(),
                        headers: BTreeMap::new(),
                        body_utf8: Some(r#"{"jsonrpc":"2.0","id":1,"method":"add","params":[3,4]}"#.into()),
                        expected_status: 200,
                        expected_content_type: Some("application/json".into()),
                        expected_headers: Vec::new(),
                        expected_json_outline: Some(json!({"result": {"sum": "number"}})),
                        is_jsonrpc: true,
                        expect_jsonrpc_error: Some(false),
                        backing_clause_id: None,
                    },
                ],
            },
            candidate: ProtocolCandidateTarget::LiveLoopback { base_url: server.url(), timeout_ms: 3000 },
            threshold: 100.0,
            clean_room: true,
        };
        let report = verify_http_protocol(&req).unwrap();
        assert_eq!(report.grade, VerificationGrade::VerifiedPass);
        assert_eq!(report.cases_passed, 3);
        assert!(report.verify_id());
    }

    #[test]
    fn har_304_without_body_and_pcap_captures_grade_partial_honestly() {
        let tmp = tempfile::tempdir().unwrap();
        let har_path = tmp.path().join("cap.har");
        std::fs::write(
            &har_path,
            r#"{"log":{"entries":[{"request":{"method":"GET","url":"http://api.local/a","headers":[]},"response":{"status":304,"headers":[],"content":{"text":""}}}]}}"#,
        )
        .unwrap();
        let report = verify_http_protocol(&HttpVerifyRequest {
            baseline: ProtocolBaselineSource::HarFile { path: har_path, only_hosts: Vec::new(), max_steps: 10 },
            candidate: ProtocolCandidateTarget::CapturedResponses {
                responses: vec![CapturedHttpResponse {
                    method: "GET".into(),
                    path_and_query: "/a".into(),
                    status: 304,
                    content_type: None,
                    headers: BTreeMap::new(),
                    body_utf8: None,
                }],
            },
            threshold: 100.0,
            clean_room: true,
        })
        .unwrap();
        assert_eq!(report.grade, VerificationGrade::Partial);
        assert_eq!(report.cases_partial, 1);

        let pcap_path = tmp.path().join("cap.pcap");
        let frames = breakitdown_testkit::pcap::sample_frames();
        std::fs::write(&pcap_path, breakitdown_testkit::pcap::pcap(&frames)).unwrap();
        let steps = load_baseline_steps(&ProtocolBaselineSource::PcapFile { path: pcap_path, max_steps: 16 }).unwrap();
        // Either empty (no paired HTTP in fixture) or explicitly limited — never falsely complete.
        for s in steps {
            assert!(!s.limitations.is_empty());
        }
    }

    #[test]
    fn rejects_oversized_header_line_and_crlf_in_request_path() {
        let huge = format!("{}\n", "X".repeat(20_000));
        let mut cursor = std::io::Cursor::new(huge.into_bytes());
        assert!(read_line_capped(&mut cursor, 16 * 1024, "header line").is_err());

        let step = ProtocolStepSpec {
            id: "crlf".into(),
            method: "GET".into(),
            path_and_query: "/ok\r\nInjected: yes".into(),
            headers: BTreeMap::new(),
            body_utf8: None,
            expected_status: 200,
            expected_content_type: None,
            expected_headers: Vec::new(),
            expected_json_outline: None,
            is_jsonrpc: false,
            expect_jsonrpc_error: None,
            backing_clause_id: None,
        };
        let ep = validate_loopback_base_url("http://127.0.0.1:9").unwrap();
        let mut jar = BTreeMap::new();
        assert!(send_loopback_request(&ep, Duration::from_millis(200), &step, &mut jar).is_err());
    }
}
