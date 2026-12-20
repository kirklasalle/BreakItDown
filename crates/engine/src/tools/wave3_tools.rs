//! Stage S3 Wave 3 pure-Rust engine tools (`L4` wrappers over `breakitdown_formats`):
//! - `api_contract_show` (graduates REA `inspect_api_contract`)
//! - `runtime_bundle_show` (graduates REA `inspect_v8_code_cache` and `inspect_erlang_beam`)
//! - `mobile_apk_signing_show` (graduates REA `inspect_apk_signature`)
//! - `security_release_audit` (graduates REA `audit_release_exposure`)
//!
//! All four run purely in Rust with zero external runtime requirements and are refused
//! in Clean room mode (`deep_mode == false`).

use super::artifact_tools::{WalkLimits, WalkOptions, abs_path, read_capped, walk_dir_within};
use super::native_common::{params_json, spec};
use super::static_input::{self, builder, format_err};
use super::{Detail, detailed};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use breakitdown_evidence::{Authority, Confidence, Coverage, ErrorCode, Limitation, Location, Subject, ToolError, sha256_hex};
use breakitdown_formats::release_audit::{self, AuditInput, AuditMember, AuditTargetKind};
use breakitdown_formats::{api_contract, apk_signing_full, runtime_bundle};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub fn specs() -> Vec<ToolSpec> {
    let e = Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT;
    vec![
        spec(
            "api_contract_show",
            "API & schema contracts",
            "Inspect declared APIs and schemas without network calls or execution: OpenAPI 3.0/3.1/3.2 (and Swagger 2.0) JSON with same-document Path Item $ref resolution, AsyncAPI 2.x/3.x JSON, GraphQL SDL (with optional operations_path field-binding resolution), JSON Schema (Draft-04/07/2019-09/2020-12), and Protobuf/gRPC binary FileDescriptorSet/FileDescriptorProto or .proto IDL text. Built-in pure-Rust parser.",
            "Inspect an OpenAPI, AsyncAPI, GraphQL, JSON Schema, or Protobuf contract file.",
            Toolset::Application,
            e,
            Requires::Nothing,
            schema_of::<ApiContractParams>,
            api_contract_show,
        ),
        spec(
            "runtime_bundle_show",
            "Runtime bundles & bytecode",
            "Inspect modern runtime bundles and bytecode containers without execution or external runtimes: Erlang BEAM (FOR1/BEAM chunks, AtU8/Atom, Code, ExpT, ImpT, FunT), V8 code cache / Bytenode .jsc (pinned header validation & payload strings), Bun standalone executables, Node.js SEA, Deno standalone trailers, Hermes bytecode (.hbc), QuickJS bytecode headers, CPython .pyc, Lua 5.1-5.4/LuaJIT/Luau bytecode headers, and .NET binary .resources streams. Built-in pure-Rust parser.",
            "Inspect a standalone JS runtime binary, bytecode file, BEAM module, or .NET .resources stream.",
            Toolset::Formats,
            e,
            Requires::Nothing,
            schema_of::<RuntimeBundleParams>,
            runtime_bundle_show,
        ),
        spec(
            "mobile_apk_signing_show",
            "APK v1-v4 signatures & lineage",
            "Inspect Android APK Signature Scheme v1 (JAR META-INF), v2, v3, v3.1, and optional v4 (.apk.idsig): signer certificates with SHA-256/SHA-1 fingerprints, content-digest and cryptographic signature verification, v3 Proof-of-Rotation lineage (0x3ba06f8c), Source Stamp v1/v2, and signing posture flags. Built-in pure-Rust parser.",
            "Inspect an APK's signing schemes, certificates, rotation lineage, source stamp, and v4 .idsig.",
            Toolset::Android,
            e,
            Requires::Nothing,
            schema_of::<ApkSigningParams>,
            mobile_apk_signing_show,
        ),
        spec(
            "security_release_audit",
            "Release exposure audit",
            "Audit a shipped directory, .app bundle, ASAR, ZIP/APK archive, or native/packed executable across 15 static exposure checks: JS source maps & embedded sourcesContent, Electron fuse hardening (RunAsNode, ASAR integrity, OnlyLoadAppFromAsar, node/CLI inspect), extractable payloads, debug companions & PE PDB paths, Go/Rust metadata, native mitigations, Mach-O signing, AndroidManifest flags, and redacted credential markers. Built-in pure-Rust analyzer; never executes target code or claims an artifact is secure.",
            "Check a shipped app folder, archive, or binary for leaked source maps, debug info, weak fuses, or secrets.",
            Toolset::Application,
            e,
            Requires::Nothing,
            schema_of::<ReleaseAuditParams>,
            security_release_audit,
        ),
    ]
}

fn d_32m() -> u64 {
    32 << 20
}
fn d_64m() -> u64 {
    64 << 20
}
fn d_256m() -> u64 {
    256 << 20
}
fn d_max_entries() -> usize {
    api_contract::DEFAULT_MAX_ENTRIES
}
fn d_max_chunks() -> usize {
    runtime_bundle::DEFAULT_MAX_CHUNKS
}
fn d_max_atoms() -> usize {
    runtime_bundle::DEFAULT_MAX_ATOMS
}
fn d_max_table_rows() -> usize {
    runtime_bundle::DEFAULT_MAX_TABLE_ROWS
}
fn d_max_strings() -> usize {
    runtime_bundle::DEFAULT_MAX_STRINGS
}
fn d_min_str() -> usize {
    runtime_bundle::DEFAULT_MIN_STRING_BYTES
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApiContractFormatParam {
    #[default]
    Auto,
    OpenApi,
    AsyncApi,
    GraphqlSdl,
    JsonSchema,
    Protobuf,
}

impl From<ApiContractFormatParam> for api_contract::ApiContractFormat {
    fn from(v: ApiContractFormatParam) -> Self {
        match v {
            ApiContractFormatParam::Auto => Self::Auto,
            ApiContractFormatParam::OpenApi => Self::OpenApi,
            ApiContractFormatParam::AsyncApi => Self::AsyncApi,
            ApiContractFormatParam::GraphqlSdl => Self::GraphqlSdl,
            ApiContractFormatParam::JsonSchema => Self::JsonSchema,
            ApiContractFormatParam::Protobuf => Self::Protobuf,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApiContractParams {
    /// Absolute path of the contract/schema file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Contract format (`auto` detects from content).
    #[serde(default)]
    pub format: ApiContractFormatParam,
    /// Optional absolute path to a GraphQL executable operations file for field-binding resolution.
    #[serde(default)]
    pub operations_path: Option<String>,
    /// Maximum file size to read in bytes (default 32 MiB).
    #[serde(default = "d_32m")]
    pub max_file_bytes: u64,
    /// Maximum operations/types/schemas/refs returned (default 4,096).
    #[serde(default = "d_max_entries")]
    pub max_entries: usize,
    /// `complete` (default) or `summary`.
    #[serde(default)]
    pub detail: Detail,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeFormatParam {
    #[default]
    Auto,
    ErlangBeam,
    V8CodeCache,
    BunStandalone,
    NodeSea,
    DenoStandalone,
    HermesBytecode,
    QuickJsBytecode,
    PythonPyc,
    LuaBytecode,
    DotnetResources,
}

impl From<RuntimeFormatParam> for runtime_bundle::RuntimeFormat {
    fn from(v: RuntimeFormatParam) -> Self {
        match v {
            RuntimeFormatParam::Auto => Self::Auto,
            RuntimeFormatParam::ErlangBeam => Self::ErlangBeam,
            RuntimeFormatParam::V8CodeCache => Self::V8CodeCache,
            RuntimeFormatParam::BunStandalone => Self::BunStandalone,
            RuntimeFormatParam::NodeSea => Self::NodeSea,
            RuntimeFormatParam::DenoStandalone => Self::DenoStandalone,
            RuntimeFormatParam::HermesBytecode => Self::HermesBytecode,
            RuntimeFormatParam::QuickJsBytecode => Self::QuickJsBytecode,
            RuntimeFormatParam::PythonPyc => Self::PythonPyc,
            RuntimeFormatParam::LuaBytecode => Self::LuaBytecode,
            RuntimeFormatParam::DotnetResources => Self::DotnetResources,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RuntimeBundleParams {
    /// Absolute path of the runtime bundle or bytecode file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Format (`auto` detects from magic/headers).
    #[serde(default)]
    pub format: RuntimeFormatParam,
    /// Maximum file size to read in bytes (default 64 MiB).
    #[serde(default = "d_64m")]
    pub max_file_bytes: u64,
    #[serde(default = "d_max_chunks")]
    pub max_chunks: usize,
    #[serde(default = "d_max_atoms")]
    pub max_atoms: usize,
    #[serde(default = "d_max_table_rows")]
    pub max_table_rows: usize,
    #[serde(default = "d_max_strings")]
    pub max_strings: usize,
    #[serde(default = "d_min_str")]
    pub min_string_bytes: usize,
    /// `complete` (default) or `summary`.
    #[serde(default)]
    pub detail: Detail,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApkSigningParams {
    /// Absolute path of an APK (or standalone `.apk.idsig`); the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Optional absolute path to a paired APK Signature Scheme v4 `.apk.idsig` file.
    #[serde(default)]
    pub idsig_path: Option<String>,
    /// Maximum file size to read in bytes (default 256 MiB).
    #[serde(default = "d_256m")]
    pub max_file_bytes: u64,
    /// `complete` (default) or `summary`.
    #[serde(default)]
    pub detail: Detail,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReleaseAuditParams {
    /// Absolute path of a directory, `.app` bundle, ASAR, ZIP/APK archive, or executable file.
    pub path: String,
    /// Maximum bytes read per file / archive (default 256 MiB).
    #[serde(default = "d_256m")]
    pub max_file_bytes: u64,
    /// `complete` (default) or `summary`.
    #[serde(default)]
    pub detail: Detail,
}

fn api_contract_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ApiContractParams = parse_params(params)?;
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    let operations_sdl = match p.operations_path.as_deref() {
        Some(op) => Some(static_input::load_path(op, p.max_file_bytes)?.bytes.to_vec()),
        None => None,
    };
    ctx.report(None, format!("Inspecting API contract {}", input.name));
    let opts = api_contract::ApiContractOptions { format: p.format.into(), operations_sdl, max_entries: p.max_entries.max(1) };
    let report = api_contract::inspect(&input.bytes, &opts).map_err(|e| format_err(e, "an OpenAPI, AsyncAPI, GraphQL, JSON Schema, or Protobuf file"))?;
    ctx.cancel.check()?;

    let kind = report.kind_name();
    let summary = match &report {
        api_contract::ApiContractReport::OpenApi(o) => format!(
            "OpenAPI {} ({}): {} operation(s), {} schema(s), {} unresolved $ref(s).",
            o.openapi,
            o.info.title.as_deref().unwrap_or("untitled"),
            o.operations.len(),
            o.schemas.len(),
            o.unresolved_ref_count
        ),
        api_contract::ApiContractReport::AsyncApi(a) => {
            format!("AsyncAPI {}: {} channel(s), {} operation(s).", a.asyncapi, a.channels.len(), a.operations.len())
        }
        api_contract::ApiContractReport::GraphqlContract(g) => format!(
            "GraphQL SDL: {} type(s), {} directive(s), {} field binding(s), {} fragment spread(s).",
            g.types.len(),
            g.directives.len(),
            g.field_bindings.len(),
            g.fragment_spreads.len()
        ),
        api_contract::ApiContractReport::JsonSchema(j) => {
            format!(
                "JSON Schema ({}): {} property(ies), {} def(s), {} $ref(s).",
                j.root_type.as_deref().unwrap_or("any"),
                j.properties.len(),
                j.definitions_count,
                j.refs.len()
            )
        }
        api_contract::ApiContractReport::Protobuf(pb) => {
            let msgs: usize = pb.files.iter().map(|f| f.messages.len()).sum();
            let svcs: usize = pb.files.iter().map(|f| f.services.len()).sum();
            format!("Protobuf ({}): {} file(s), {} message(s), {} service(s).", pb.encoding, pb.files.len(), msgs, svcs)
        }
    };
    let ev = builder(ctx, "api_contract_show", input.subject.clone(), params_json(&p))
        .result(json!({"path": input.path, "report": report}))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .limitations(vec![Limitation::new(
            "declarations_only",
            "Only static declarations inside the supplied document are inspected; external $refs, network introspection, and runtime behavior remain unknown.",
        )])
        .coverage(Coverage::complete(1))
        .location(Location::new("path", input.path.display().to_string()))
        .target_content(true)
        .build()?;
    detailed(ctx, ev, p.detail, json!({"kind": kind, "file_size": input.bytes.len()}))
}

fn runtime_bundle_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: RuntimeBundleParams = parse_params(params)?;
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    ctx.report(None, format!("Inspecting runtime bundle {}", input.name));
    let opts = runtime_bundle::RuntimeOptions {
        format: p.format.into(),
        max_chunks: p.max_chunks.max(1),
        max_atoms: p.max_atoms.max(1),
        max_table_rows: p.max_table_rows.max(1),
        max_strings: p.max_strings.max(1),
        min_string_bytes: p.min_string_bytes.max(2),
    };
    let report = runtime_bundle::inspect(&input.bytes, &opts).map_err(|e| format_err(e, "a supported runtime bundle or bytecode file"))?;
    ctx.cancel.check()?;

    let kind = report.kind_name();
    let summary = match &report {
        runtime_bundle::RuntimeReport::ErlangBeam(b) => format!(
            "Erlang BEAM: {} chunk(s), {} atom(s), {} export(s), {} import(s).",
            b.chunks.len(),
            b.atoms.len(),
            b.exports.as_ref().map_or(0, Vec::len),
            b.imports.as_ref().map_or(0, Vec::len)
        ),
        runtime_bundle::RuntimeReport::V8CodeCache(v) => format!(
            "V8 code cache (magic {:#010x}, {}B header): {}B payload, {} printable string(s).",
            v.magic,
            v.header_bytes,
            v.payload_bytes,
            v.printable_strings.len()
        ),
        runtime_bundle::RuntimeReport::BunStandalone(r) | runtime_bundle::RuntimeReport::NodeSea(r) => {
            format!("{}: {} packed entry(ies).", r.title, r.entry_count)
        }
        runtime_bundle::RuntimeReport::DenoStandalone(d) => format!("Deno standalone executable (trailer @ {:#x}).", d.trailer_offset),
        runtime_bundle::RuntimeReport::HermesBytecode(h) => {
            format!("Hermes bytecode v{}: {} function(s), {} string(s).", h.version, h.function_count, h.string_count)
        }
        runtime_bundle::RuntimeReport::QuickJsBytecode(q) => format!("QuickJS bytecode v{}: {} atom(s).", q.version, q.atom_count),
        runtime_bundle::RuntimeReport::PythonPyc(py) => {
            format!("CPython .pyc ({}): {} code object(s).", py.header.version.unwrap_or("unknown"), py.code_object_count)
        }
        runtime_bundle::RuntimeReport::LuaBytecode(l) => format!("{} bytecode v{}.", l.dialect, l.version),
        runtime_bundle::RuntimeReport::DotnetResources(dr) => {
            format!(".NET .resources v{}: {} entry(ies) ({} .baml).", dr.resource_set_version, dr.resource_count, dr.baml_count)
        }
    };
    let ev = builder(ctx, "runtime_bundle_show", input.subject.clone(), params_json(&p))
        .result(json!({"path": input.path, "report": report}))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .limitations(vec![Limitation::new(
            "static_runtime_inspection",
            "Runtime bundles and bytecode containers are parsed statically without execution or decompilation.",
        )])
        .coverage(Coverage::complete(1))
        .location(Location::new("path", input.path.display().to_string()))
        .target_content(true)
        .build()?;
    detailed(ctx, ev, p.detail, json!({"kind": kind, "file_size": input.bytes.len()}))
}

fn mobile_apk_signing_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ApkSigningParams = parse_params(params)?;
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    let idsig_bytes = match p.idsig_path.as_deref() {
        Some(ip) => Some(static_input::load_path(ip, p.max_file_bytes)?.bytes),
        None => None,
    };
    ctx.report(None, format!("Inspecting APK signatures in {}", input.name));
    let report = apk_signing_full::inspect_apk(&input.bytes, idsig_bytes.as_deref()).map_err(|e| format_err(e, "an APK archive or .apk.idsig file"))?;
    ctx.cancel.check()?;

    let summary = format!(
        "APK signing (strongest={:?}, verified={}, v1={}, v2={}, v3={}, v3.1={}, v4={}, rotation={}, stamp={}).",
        report.posture.strongest_scheme,
        report.posture.cryptographically_verified,
        report.schemes.v1.present,
        report.schemes.v2.present,
        report.schemes.v3.present,
        report.schemes.v3_1.present,
        report.posture.v4_present,
        report.posture.rotation_present,
        report.posture.source_stamp_present,
    );
    let ev = builder(ctx, "mobile_apk_signing_show", input.subject.clone(), params_json(&p))
        .result(json!({"path": input.path, "report": report}))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .limitations(vec![Limitation::new(
            "trust_not_verified",
            "Certificate revocation, OS/store trust policy, and source-stamp cryptographic trust are not verified.",
        )])
        .coverage(Coverage::complete(1))
        .location(Location::new("path", input.path.display().to_string()))
        .target_content(true)
        .build()?;
    detailed(ctx, ev, p.detail, json!({"posture": report.posture}))
}

fn security_release_audit(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ReleaseAuditParams = parse_params(params)?;
    let path = abs_path(&p.path, "path")?;
    if !path.exists() {
        return Err(ToolError::new(ErrorCode::FileError, format!("{} does not exist", path.display())));
    }
    ctx.report(None, format!("Auditing release exposure of {}", path.display()));

    let (input, subject) = if path.is_dir() {
        let opts = WalkOptions { max_files: 2_048, max_depth: 12, skip_dir: &|_| false, gitignore: false, include_hidden: true };
        let walk = walk_dir_within(&path, &opts, WalkLimits { max_entries: 16_384, max_path_bytes: 16_384 * 256 }, &ctx.cancel)?;
        let mut members = Vec::new();
        let mut total_bytes = 0usize;
        let max_total = 64usize << 20;
        for f in &walk.files {
            ctx.cancel.check()?;
            if total_bytes >= max_total {
                break;
            }
            let cap = p.max_file_bytes.min((max_total - total_bytes) as u64).min(8 << 20);
            if let Ok(bytes) = read_capped(&f.abs, cap) {
                total_bytes += bytes.len();
                members.push(AuditMember { rel_path: f.rel.clone(), display_path: f.abs.display().to_string(), bytes, is_sibling_companion: false });
            }
        }
        let has_unpacked_electron_app_dir = path.join("resources/app").is_dir() && !path.join("resources/app.asar").is_file();
        let kind = if path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("app")) {
            AuditTargetKind::AppBundle
        } else {
            AuditTargetKind::Directory
        };
        let digest = sha256_hex(path.display().to_string().as_bytes());
        let audit_in = AuditInput { selected_path: path.display().to_string(), kind, root_sha256: None, has_unpacked_electron_app_dir, members };
        (
            audit_in,
            Subject {
                kind: "directory".to_string(),
                sha256: Some(digest),
                name: Some(path.file_name().and_then(|n| n.to_str()).unwrap_or("directory").to_string()),
            },
        )
    } else {
        let bytes = read_capped(&path, p.max_file_bytes)?;
        let mut companions = Vec::new();
        if let Some(parent) = path.parent()
            && let Ok(rd) = std::fs::read_dir(parent)
        {
            for entry in rd.flatten().take(256) {
                let cp = entry.path();
                if cp == path {
                    continue;
                }
                let lower = cp.file_name().and_then(|n| n.to_str()).unwrap_or("").to_ascii_lowercase();
                if lower.ends_with(".pdb") || lower.ends_with(".dsym") || lower.ends_with(".debug") || lower.ends_with(".map") {
                    companions.push(AuditMember { rel_path: lower, display_path: cp.display().to_string(), bytes: Vec::new(), is_sibling_companion: true });
                }
            }
        }
        let digest = sha256_hex(&bytes);
        let audit_in = release_audit::expand_single_artifact(&path.display().to_string(), &bytes, companions);
        (
            audit_in,
            Subject { kind: "file".to_string(), sha256: Some(digest), name: Some(path.file_name().and_then(|n| n.to_str()).unwrap_or("file").to_string()) },
        )
    };

    let report = release_audit::audit(&input);
    let summary = format!(
        "Release audit ({} member(s)): {} exposed (high={}, med={}, low={}), {} hardened, {} unknown, {} inapplicable.",
        report.coverage.examined_members,
        report.summary.exposed_count,
        report.summary.high_count,
        report.summary.medium_count,
        report.summary.low_count,
        report.summary.hardened_count,
        report.summary.unknown_count,
        report.coverage.inapplicable_checks.len(),
    );
    let ev = builder(ctx, "security_release_audit", subject, params_json(&p))
        .result(json!({"path": path, "report": report}))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .limitations(vec![Limitation::new(
            "not_security_certification",
            "Static exposure checks do not prove an application is secure. Credential marker values are redacted.",
        )])
        .coverage(Coverage::complete(report.checks.len() as u64))
        .location(Location::new("path", path.display().to_string()))
        .target_content(true)
        .build()?;
    detailed(ctx, ev, p.detail, json!({"summary": report.summary, "inapplicable_checks": report.coverage.inapplicable_checks}))
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::call;
    use crate::{CallOptions, Caller, Consent, Engine, clean_room};
    use breakitdown_testkit::temp_file;
    use serde_json::json;

    #[test]
    fn wave3_tools_return_target_content_evidence_and_refuse_clean_room() {
        let oa = temp_file(
            "openapi.json",
            br#"{"openapi":"3.1.0","info":{"title":"T","version":"1"},"paths":{"/a":{"get":{"responses":{"200":{"description":"ok"}}}}}}"#,
        );
        let mut s = crate::testing::session();
        s.settings.deep_mode = true;
        let eng = Engine::new(s);
        let ev = call(&eng, "api_contract_show", json!({"path": oa}));
        assert_eq!(ev["carries_target_content"], true);
        assert_eq!(ev["result"]["report"]["operations"].as_array().map(Vec::len), Some(1));

        let mut clean = crate::testing::session();
        clean.settings.deep_mode = false;
        let clean_eng = Engine::new(clean);
        for id in ["api_contract_show", "runtime_bundle_show", "mobile_apk_signing_show", "security_release_audit"] {
            let err = clean_eng.call(id, json!({"path": oa}), CallOptions::new(Caller::Cli).with_consent(Consent::Granted)).unwrap_err();
            assert!(clean_room::is_refusal(&err), "Clean room must refuse {id}: {err:?}");
        }
    }
}
