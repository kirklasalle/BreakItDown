//! Stage S3 Wave 1 pure-Rust engine tools (`L4` wrappers over `breakitdown_formats`):
//! - `native_hardening_show` (graduates REA `inspect_binary_hardening` and `inspect_pe_load_config`)
//! - `core_entropy_show` (graduates REA `inspect_byte_entropy` and `inspect_pe_overlay`)
//! - `native_unwind_and_debug_show` (graduates REA `inspect_pe_unwind_ranges`,
//!   `inspect_elf_unwind_ranges`, `inspect_macho_function_starts`, `inspect_dwarf_units`, and
//!   `inspect_elf_debug_link`, plus Go `.gopclntab` and Rust `.dep-v0`/toolchain summaries)
//!
//! All three read target bytes statically with zero external runtime requirements and are
//! refused in Clean room mode (`deep_mode == false`).

use super::native_common::{params_json, spec};
use super::static_input::{self, builder, format_err};
use super::{Detail, detailed};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use breakitdown_evidence::{Authority, Confidence, Coverage, Limitation, Location, ToolError};
use breakitdown_formats::{entropy_map, hardening, unwind_debug};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub fn specs() -> Vec<ToolSpec> {
    let e = Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT;
    vec![
        spec(
            "native_hardening_show",
            "Binary hardening & PE load config",
            "Inspect static hardening declarations in an ELF, PE, or Mach-O (including every Universal Mach-O slice): PIE/ASLR, high-entropy ASLR, NX/DEP, RELRO, stack canary, FORTIFY_SOURCE, Control Flow Guard, x86 CET SHSTK/IBT, ARM PAC/BTI, SafeSEH, RWX regions, risky RPATH/RUNPATH entries, Mach-O code-signing flags, and PE TLS callbacks / LoadConfig (security cookie, CFG, EH continuation, XFG, CET_COMPAT). Built-in pure-Rust parser; never executes the target or claims signature trust.",
            "Check the security mitigations and loader configuration declared by a program.",
            Toolset::Formats,
            e,
            Requires::Nothing,
            schema_of::<HardeningParams>,
            native_hardening_show,
        ),
        spec(
            "core_entropy_show",
            "Byte entropy & PE overlay",
            "Compute file-wide SHA-256 and Shannon byte entropy, power-of-two block entropy over an optional offset/length window (up to 32,768 blocks), coalesced high (>=7.2) and low (<=1.0) entropy runs, packing indicators, and PE32/PE32+ overlay splitting (certificate_table vs other ranges with SHA-256, 4 KiB entropy sample, first 16 bytes, and leading format sniff). Entropy cannot distinguish compression from encryption. Built-in pure-Rust parser.",
            "Measure randomness across a file to spot packed, compressed, encrypted, or appended data.",
            Toolset::Formats,
            e,
            Requires::Nothing,
            schema_of::<EntropyParams>,
            core_entropy_show,
        ),
        spec(
            "native_unwind_and_debug_show",
            "Unwind ranges & debug metadata",
            "Inspect strip-resilient function unwind and debug metadata in an ELF, PE, or Mach-O (pass architecture for multi-slice Universal Mach-O): PE32+ .pdata RUNTIME_FUNCTION ranges with chained parent/primary resolution, ELF .eh_frame/.eh_frame_hdr CIE+FDE ranges, Mach-O LC_FUNCTION_STARTS and LC_DATA_IN_CODE, DWARF v2-v5 compile-unit headers and root DIEs (including compressed ELF sections and DW_FORM_implicit_const), separate debug links (.gnu_debuglink, .gnu_debugaltlink, GNU build-id, .gnu_debugdata, optional candidate verification, PE CodeView RSDS/Repro, Mach-O LC_UUID), plus Go (.gopclntab) and Rust (.dep-v0/toolchain) summaries. Built-in pure-Rust parser.",
            "Recover function ranges, compiler/language info, and debug-file links even from stripped binaries.",
            Toolset::Formats,
            e,
            Requires::Nothing,
            schema_of::<UnwindDebugParams>,
            native_unwind_and_debug_show,
        ),
    ]
}

fn d_max_64m() -> u64 {
    64 << 20
}
fn d_max_128m() -> u64 {
    128 << 20
}
fn d_max_256m() -> u64 {
    256 << 20
}
fn d_max_table() -> usize {
    hardening::DEFAULT_MAX_TABLE_ENTRIES
}
fn d_block_size() -> usize {
    entropy_map::DEFAULT_BLOCK_SIZE
}
fn d_max_decomp() -> usize {
    unwind_debug::DEFAULT_MAX_DECOMPRESSED_BYTES
}
fn d_max_unwind_entries() -> usize {
    unwind_debug::DEFAULT_MAX_ENTRIES
}
fn d_limit() -> usize {
    64
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HardeningParams {
    /// Absolute path of an ELF, PE, or Mach-O file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Maximum file size to read in bytes (default 64 MiB).
    #[serde(default = "d_max_64m")]
    pub max_file_bytes: u64,
    /// Maximum symbol/import/callback table entries examined (default 65,536).
    #[serde(default = "d_max_table")]
    pub max_table_entries: usize,
    /// `complete` (default) or `summary`.
    #[serde(default)]
    pub detail: Detail,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EntropyParams {
    /// Absolute path of the file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Block size in bytes (power of two from 256 to 65,536, default 4,096).
    #[serde(default = "d_block_size")]
    pub block_size: usize,
    /// Window start offset in bytes (default 0).
    #[serde(default)]
    pub offset: u64,
    /// Window length in bytes (defaults to remainder of file).
    #[serde(default)]
    pub length: Option<u64>,
    /// Maximum file size to read in bytes (default 256 MiB).
    #[serde(default = "d_max_256m")]
    pub max_file_bytes: u64,
    /// `complete` (default) or `summary`.
    #[serde(default)]
    pub detail: Detail,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UnwindDebugParams {
    /// Absolute path of an ELF, PE, or Mach-O file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Required architecture slice for multi-slice Universal Mach-O files (e.g. `arm64`, `x86_64`).
    #[serde(default)]
    pub architecture: Option<String>,
    /// Optional absolute path to a candidate separate debug file to verify against ELF debuglink/build-id.
    #[serde(default)]
    pub candidate_path: Option<String>,
    /// Maximum target file size to read in bytes (default 128 MiB).
    #[serde(default = "d_max_128m")]
    pub max_file_bytes: u64,
    /// Shared budget for reading/decompressing DWARF sections in bytes (default 256 MiB).
    #[serde(default = "d_max_decomp")]
    pub max_decompressed_bytes: usize,
    /// Maximum unwind / function-start entries scanned (default 262,144).
    #[serde(default = "d_max_unwind_entries")]
    pub max_entries: usize,
    /// First row of paged unwind/DWARF lists (default 0).
    #[serde(default)]
    pub offset: usize,
    /// Maximum rows returned per page (1..=5000, default 64).
    #[serde(default = "d_limit")]
    pub limit: usize,
    /// `complete` (default) or `summary`.
    #[serde(default)]
    pub detail: Detail,
}

fn native_hardening_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: HardeningParams = parse_params(params)?;
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    ctx.report(None, format!("Inspecting hardening declarations in {}", input.name));
    let report = hardening::inspect(&input.bytes, &hardening::HardeningLimits { max_table_entries: p.max_table_entries.max(1) })
        .map_err(|e| format_err(e, "an ELF, PE, or Mach-O binary"))?;
    ctx.cancel.check()?;

    let summary = if let Some(first) = report.slices.first() {
        format!(
            "Hardening ({}, {} slice(s)): PIE/ASLR={:?}, NX={:?}, RELRO={:?}, CFG={:?}, canary={:?}, signing={:?}.",
            report.container,
            report.slice_count,
            first.mitigations.pie_aslr.status,
            first.mitigations.nx_dep.status,
            first.mitigations.relro.status,
            first.mitigations.control_flow_guard.status,
            first.mitigations.stack_canary.status,
            first.mitigations.code_signing.status,
        )
    } else {
        format!("Hardening ({}, 0 slices).", report.container)
    };

    let lims = vec![
        Limitation::new(
            "static_declarations_only",
            "Mitigations are inferred from static headers, notes, imports, and load configuration without executing the target.",
        ),
        Limitation::new("signature_not_verified", "Code-signing presence does not verify cryptographic signatures, revocation, or OS trust policy."),
    ];

    let mut b = builder(ctx, "native_hardening_show", input.subject.clone(), params_json(&p))
        .result(json!({"path": input.path, "file_size": input.bytes.len(), "report": report}))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .limitations(lims)
        .coverage(Coverage::complete(report.slice_count as u64))
        .location(Location::new("path", input.path.display().to_string()))
        .target_content(true);
    for s in &report.slices {
        if s.slice_offset > 0 {
            b = b.location(Location::new("file_offset", format!("{:#x}", s.slice_offset)).with_label(s.architecture.clone()));
        }
    }
    let extras = json!({"container": report.container, "slice_count": report.slice_count});
    detailed(ctx, b.build()?, p.detail, extras)
}

fn core_entropy_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: EntropyParams = parse_params(params)?;
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    ctx.report(None, format!("Computing byte entropy for {}", input.name));
    let report = entropy_map::inspect(&input.bytes, &entropy_map::EntropyOptions { block_size: p.block_size, offset: p.offset, length: p.length })
        .map_err(|e| format_err(e, "byte entropy input"))?;
    ctx.cancel.check()?;

    let overlay_note = match &report.pe_overlay {
        Some(ov) if ov.present => format!(" PE overlay: {} bytes @ {:#x} ({} range(s)).", ov.overlay_size, ov.overlay_offset.unwrap_or(0), ov.ranges.len()),
        Some(_) => " No PE overlay.".into(),
        None => String::new(),
    };
    let summary = format!(
        "Entropy {:.3} bits/byte across {} bytes ({} block(s) of {}, {} high/low run(s), {} packing indicator(s)).{overlay_note}",
        report.file_entropy,
        report.file_size,
        report.block_count,
        report.block_size,
        report.run_count,
        report.packing_indicators.len(),
    );

    let lims = vec![Limitation::new("entropy_ambiguity", "Shannon byte entropy cannot distinguish compressed data from encrypted or random data.")];
    let extras = json!({
        "file_size": report.file_size,
        "sha256": report.sha256,
        "file_entropy": report.file_entropy,
        "block_count": report.block_count,
        "run_count": report.run_count,
        "longest_runs": report.longest_runs,
        "pe_overlay_present": report.pe_overlay.as_ref().map(|o| o.present),
    });

    let ev = builder(ctx, "core_entropy_show", input.subject.clone(), params_json(&p))
        .result(json!({"path": input.path, "report": report}))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .limitations(lims)
        .coverage(Coverage::complete(report.block_count as u64))
        .location(Location::new("path", input.path.display().to_string()))
        .target_content(true)
        .build()?;
    detailed(ctx, ev, p.detail, extras)
}

fn native_unwind_and_debug_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: UnwindDebugParams = parse_params(params)?;
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    ctx.report(None, format!("Inspecting unwind and debug metadata in {}", input.name));
    let opts = unwind_debug::UnwindDebugOptions {
        architecture: p.architecture.clone(),
        max_entries: p.max_entries.max(1),
        max_decompressed_bytes: p.max_decompressed_bytes.max(1),
        offset: p.offset,
        limit: p.limit.clamp(1, 5000),
    };
    let report = unwind_debug::inspect(&input.bytes, &opts).map_err(|e| format_err(e, "an ELF, PE, or Mach-O binary"))?;
    ctx.cancel.check()?;

    let candidate_verification = match (&p.candidate_path, &report.elf_debug_link) {
        (Some(cand_path), Some(link)) => {
            let cand = static_input::load_path(cand_path, p.max_file_bytes)?;
            Some(unwind_debug::verify_debug_candidate(link, &cand.bytes))
        }
        (Some(_), None) => None,
        (None, _) => None,
    };

    let mut parts = vec![format!("{} metadata", report.container)];
    if let Some(pu) = &report.pe_unwind {
        parts.push(format!(".pdata={} ({} primary, {} chained)", pu.total_entries, pu.primary_count, pu.chained_count));
    }
    if let Some(eu) = &report.elf_unwind {
        parts.push(format!(".eh_frame={} CIE / {} FDE", eu.cie_count, eu.fde_count));
    }
    if let Some(mu) = &report.macho_unwind {
        parts.push(format!("function_starts={}, data_in_code={}", mu.function_start_count, mu.data_in_code_count));
    }
    if let Some(dw) = &report.dwarf {
        parts.push(format!("DWARF CUs={}", dw.unit_count));
    }
    if let Some(go_s) = &report.go_summary {
        parts.push(format!("Go funcs={}", go_s.function_count));
    }
    if let Some(rs_s) = &report.rust_summary {
        parts.push(format!("Rust crates={}", rs_s.crate_count));
    }
    if let Some(cv) = &candidate_verification {
        parts.push(format!("candidate={}", cv.verdict));
    }

    let mut lims = vec![Limitation::new(
        "leaf_and_absent_metadata",
        "Leaf functions may omit unwind entries, and absent debug sections apply only to this file rather than proving no separate debug file exists.",
    )];
    if p.candidate_path.is_some() && report.elf_debug_link.is_none() {
        lims.push(Limitation::new("candidate_ignored", "candidate_path applies to ELF debuglink/build-id verification and was ignored for this container."));
    }

    let mut result = json!({"path": input.path, "file_size": input.bytes.len(), "report": report});
    if let Some(cv) = &candidate_verification {
        result["candidate_verification"] = serde_json::to_value(cv).unwrap_or(Value::Null);
    }
    let extras = json!({
        "container": report.container,
        "architecture": report.architecture,
        "dwarf_units": report.dwarf.as_ref().map(|d| d.unit_count),
        "pe_unwind_entries": report.pe_unwind.as_ref().map(|u| u.total_entries),
        "elf_fde_count": report.elf_unwind.as_ref().map(|u| u.fde_count),
        "macho_function_starts": report.macho_unwind.as_ref().map(|u| u.function_start_count),
    });

    let ev = builder(ctx, "native_unwind_and_debug_show", input.subject.clone(), params_json(&p))
        .result(result)
        .summary(format!("{}.", parts.join(", ")))
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .limitations(lims)
        .coverage(Coverage::complete(1))
        .location(Location::new("path", input.path.display().to_string()))
        .target_content(true)
        .build()?;
    detailed(ctx, ev, p.detail, extras)
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::call;
    use crate::Engine;
    use breakitdown_formats::unwind_debug::crc32_ieee;
    use breakitdown_testkit::{Buf, ElfArch, elf64, temp_file};
    use serde_json::json;

    fn elf64_with_debuglink(link_name: &str, candidate_bytes: &[u8]) -> Vec<u8> {
        let crc = crc32_ieee(candidate_bytes);
        let mut dl = link_name.as_bytes().to_vec();
        dl.push(0);
        while !dl.len().is_multiple_of(4) {
            dl.push(0);
        }
        dl.extend_from_slice(&crc.to_le_bytes());

        let shstr = b"\0.shstrtab\0.gnu_debuglink\0";
        let mut b = Buf::with_len(0x280);
        b.put(0, b"\x7fELF\x02\x01\x01");
        b.u16(16, 2); // ET_EXEC
        b.u16(18, 62); // x86_64
        b.u32(20, 1);
        b.u64(40, 0x100); // e_shoff
        b.u16(52, 64);
        b.u16(58, 64);
        b.u16(60, 3); // NULL, .shstrtab, .gnu_debuglink
        b.u16(62, 1);

        b.put(0x200, shstr);
        b.put(0x230, &dl);

        // shdr 1: .shstrtab
        let s1 = 0x100 + 64;
        b.u32(s1, 1);
        b.u32(s1 + 4, 3);
        b.u64(s1 + 24, 0x200);
        b.u64(s1 + 32, shstr.len() as u64);
        // shdr 2: .gnu_debuglink
        let s2 = s1 + 64;
        b.u32(s2, 11);
        b.u32(s2 + 4, 1);
        b.u64(s2 + 24, 0x230);
        b.u64(s2 + 32, dl.len() as u64);
        b.into_vec()
    }

    #[test]
    fn wave1_tools_read_active_target_and_summary_detail() {
        let e = Engine::new(crate::testing::session());
        let (bytes, _) = elf64(ElfArch::X86_64, true);
        let path = temp_file("wave1_active.elf", &bytes);
        call(&e, "core_target_open", json!({"path": path}));

        let h = call(&e, "native_hardening_show", json!({}));
        assert_eq!(h["carries_target_content"], true);
        assert_eq!(h["result"]["report"]["container"], "elf");

        let ent = call(&e, "core_entropy_show", json!({"block_size": 256, "detail": "summary"}));
        assert_eq!(ent["result"]["record"]["carries_target_content"], true);
        assert!(ent["result"]["saved_evidence"]["evidence_id"].is_string());
        assert!(ent["result"]["longest_runs"].is_array());
        assert!(ent["result"]["pe_overlay_present"].is_null());

        let uw = call(&e, "native_unwind_and_debug_show", json!({}));
        assert_eq!(uw["carries_target_content"], true);
        assert_eq!(uw["result"]["report"]["container"], "elf");
    }

    #[test]
    fn debuglink_candidate_verification_matches_and_detects_tamper() {
        let e = Engine::new(crate::testing::session());
        let cand_bytes = b"synthetic-debug-payload-for-wave1";
        let elf_bytes = elf64_with_debuglink("wave1.debug", cand_bytes);
        let elf_path = temp_file("wave1_link.elf", &elf_bytes);
        let good_cand = temp_file("wave1_good.debug", cand_bytes);
        let bad_cand = temp_file("wave1_bad.debug", b"tampered-debug-payload");

        let ok = call(&e, "native_unwind_and_debug_show", json!({"path": elf_path, "candidate_path": good_cand}));
        assert_eq!(ok["result"]["candidate_verification"]["verdict"], "matches");
        assert_eq!(ok["result"]["report"]["elf_debug_link"]["debuglink_file"], "wave1.debug");

        let bad = call(&e, "native_unwind_and_debug_show", json!({"path": elf_path, "candidate_path": bad_cand}));
        assert_eq!(bad["result"]["candidate_verification"]["verdict"], "does_not_match");
    }
}
