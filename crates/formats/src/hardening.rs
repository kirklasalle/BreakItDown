//! Pure-Rust static binary hardening and PE load-configuration analyzer for ELF, PE, and Mach-O
//! (including every slice of a Universal Mach-O). Zero `unsafe`, `wasm32-unknown-unknown`-safe.
//!
//! Reports declared exploit mitigations and supporting header/import/note facts honestly:
//! missing import signs on stripped/static binaries are marked `unknown`, never `disabled`,
//! and signature presence never claims cryptographic trust or validity.

use crate::binary::{Format, parse_binary};
use crate::bytes::Reader;
use crate::{FormatError, codesign, elf, hex_addr, macho, pe};
use serde::Serialize;

pub const DEFAULT_MAX_TABLE_ENTRIES: usize = 65_536;
const DEFAULT_MAX_CALLBACKS: usize = 256;
const MAX_GNU_NOTES: usize = 1024;
const MAX_GNU_PROPS: usize = 1024;
const MAX_LOAD_CMDS: usize = 4096;

#[derive(Debug, Clone, Copy)]
pub struct HardeningLimits {
    pub max_table_entries: usize,
}

impl Default for HardeningLimits {
    fn default() -> Self {
        Self { max_table_entries: DEFAULT_MAX_TABLE_ENTRIES }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MitigationStatus {
    Enabled,
    Disabled,
    Partial,
    NotApplicable,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MitigationVerdict {
    pub status: MitigationStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub basis: String,
}

impl MitigationVerdict {
    fn new(status: MitigationStatus, value: Option<String>, basis: impl Into<String>) -> Self {
        Self { status, value, basis: basis.into() }
    }

    fn na(basis: impl Into<String>) -> Self {
        Self::new(MitigationStatus::NotApplicable, None, basis)
    }

    fn unknown(basis: impl Into<String>) -> Self {
        Self::new(MitigationStatus::Unknown, None, basis)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MitigationSet {
    pub pie_aslr: MitigationVerdict,
    pub high_entropy_aslr: MitigationVerdict,
    pub nx_dep: MitigationVerdict,
    pub relro: MitigationVerdict,
    pub stack_canary: MitigationVerdict,
    pub fortify_source: MitigationVerdict,
    pub control_flow_guard: MitigationVerdict,
    pub cet_shadow_stack: MitigationVerdict,
    pub indirect_branch_tracking: MitigationVerdict,
    pub arm_pac_bti: MitigationVerdict,
    pub safe_seh: MitigationVerdict,
    pub code_signing: MitigationVerdict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TlsCallback {
    #[serde(with = "hex_addr")]
    pub va: u64,
    #[serde(with = "hex_addr")]
    pub rva: u64,
    pub file_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeTlsReport {
    #[serde(with = "hex_addr")]
    pub start_address_of_raw_data: u64,
    #[serde(with = "hex_addr")]
    pub end_address_of_raw_data: u64,
    #[serde(with = "hex_addr")]
    pub address_of_index: u64,
    #[serde(with = "hex_addr")]
    pub address_of_callbacks: u64,
    pub callbacks: Vec<TlsCallback>,
    pub callbacks_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeLoadConfigFields {
    pub declared_size: u32,
    #[serde(with = "hex_addr::opt", skip_serializing_if = "Option::is_none")]
    pub security_cookie: Option<u64>,
    #[serde(with = "hex_addr::opt", skip_serializing_if = "Option::is_none")]
    pub se_handler_table: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub se_handler_count: Option<u64>,
    #[serde(with = "hex_addr::opt", skip_serializing_if = "Option::is_none")]
    pub guard_cf_check_function_pointer: Option<u64>,
    #[serde(with = "hex_addr::opt", skip_serializing_if = "Option::is_none")]
    pub guard_cf_dispatch_function_pointer: Option<u64>,
    #[serde(with = "hex_addr::opt", skip_serializing_if = "Option::is_none")]
    pub guard_cf_function_table: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guard_cf_function_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub guard_flags: Option<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub guard_flag_names: Vec<&'static str>,
    #[serde(with = "hex_addr::opt", skip_serializing_if = "Option::is_none")]
    pub eh_continuation_table: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eh_continuation_count: Option<u64>,
    #[serde(with = "hex_addr::opt", skip_serializing_if = "Option::is_none")]
    pub xfg_check_function_pointer: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeLoadConfigReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<PeTlsReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load_config: Option<PeLoadConfigFields>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cet_compat_debug_dir: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MachoSigningSummary {
    pub present: bool,
    pub ad_hoc: Option<bool>,
    pub hardened_runtime: Option<bool>,
    pub library_validation: Option<bool>,
    pub restrict: Option<bool>,
    pub encrypted: bool,
    pub code_directory_flags: Vec<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SliceHardening {
    pub format: Format,
    pub architecture: String,
    pub bits: u8,
    pub little_endian: bool,
    pub image_kind: String,
    pub slice_offset: u64,
    pub slice_size: u64,
    pub mitigations: MitigationSet,
    pub stripped: bool,
    pub rwx_regions: Vec<String>,
    pub runpath_risks: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pe_load_config: Option<PeLoadConfigReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub macho_signing: Option<MachoSigningSummary>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HardeningReport {
    pub container: String,
    pub slice_count: usize,
    pub slices: Vec<SliceHardening>,
}

pub fn inspect(data: &[u8], limits: &HardeningLimits) -> Result<HardeningReport, FormatError> {
    let r = Reader::new(data);
    let be32 = r.u32_be(0);

    // Universal Mach-O (fat or fat64). Java class files share 0xcafebabe with n_arch >= 45.
    if matches!(be32, Some(0xcafe_babe | 0xcafe_babf))
        && let Ok(fat) = macho::fat_slices(data)
    {
        let mut slices = Vec::with_capacity(fat.len());
        for s in fat {
            let start = usize::try_from(s.offset).map_err(|_| FormatError::Malformed("fat slice offset overflow".into()))?;
            let len = usize::try_from(s.size).map_err(|_| FormatError::Malformed("fat slice size overflow".into()))?;
            let bytes = r.slice(start, len).ok_or_else(|| FormatError::Truncated("universal Mach-O slice".into()))?;
            let mut parsed = inspect_macho_slice(bytes, s.offset, limits)?;
            if parsed.architecture == "unknown" {
                parsed.architecture = s.arch;
            }
            slices.push(parsed);
        }
        let slice_count = slices.len();
        return Ok(HardeningReport { container: "macho-universal".into(), slice_count, slices });
    }

    if data.starts_with(b"\x7fELF") {
        let slice = inspect_elf(data, limits)?;
        return Ok(HardeningReport { container: "elf".into(), slice_count: 1, slices: vec![slice] });
    }

    if craft_pe::has_pe_header(data) {
        let slice = inspect_pe(data, limits)?;
        return Ok(HardeningReport { container: "pe".into(), slice_count: 1, slices: vec![slice] });
    }

    if is_thin_macho(data) {
        let slice = inspect_macho_slice(data, 0, limits)?;
        return Ok(HardeningReport { container: "macho".into(), slice_count: 1, slices: vec![slice] });
    }

    Err(FormatError::Unsupported("expected an ELF, PE, or Mach-O executable or library".into()))
}

fn is_thin_macho(data: &[u8]) -> bool {
    matches!(Reader::new(data).u32_be(0), Some(0xfeed_face | 0xfeed_facf | 0xcefa_edfe | 0xcffa_edfe))
}

fn is_risky_runpath(entry: &str) -> bool {
    let trimmed = entry.trim();
    trimmed.is_empty() || trimmed == "." || trimmed.contains("$ORIGIN") || (!trimmed.starts_with('/') && !trimmed.starts_with('@'))
}

// ---------------------------------------------------------------------------------------------
// ELF

#[derive(Default)]
struct ElfGnuProps {
    x86_ibt: Option<bool>,
    x86_shstk: Option<bool>,
    aarch64_bti: Option<bool>,
    aarch64_pac: Option<bool>,
    saw_property_note: bool,
    truncated: bool,
}

fn read_u16_end(r: Reader<'_>, off: usize, le: bool) -> Option<u16> {
    if le { r.u16_le(off) } else { r.u16_be(off) }
}

fn read_u32_end(r: Reader<'_>, off: usize, le: bool) -> Option<u32> {
    if le { r.u32_le(off) } else { r.u32_be(off) }
}

fn parse_gnu_property_notes(note_bytes: &[u8], is64: bool, le: bool, out: &mut ElfGnuProps) {
    let r = Reader::new(note_bytes);
    let align = if is64 { 8usize } else { 4usize };
    let mut off = 0usize;
    let mut seen = 0usize;
    while off < note_bytes.len() && seen < MAX_GNU_NOTES {
        let (Some(namesz), Some(descsz), Some(ntype)) = (read_u32_end(r, off, le), read_u32_end(r, off + 4, le), read_u32_end(r, off + 8, le)) else {
            out.truncated = true;
            break;
        };
        seen += 1;
        let name_off = match off.checked_add(12) {
            Some(v) => v,
            None => {
                out.truncated = true;
                break;
            }
        };
        let name_pad = (namesz as usize).checked_add(3).map(|v| v & !3);
        let desc_off = name_pad.and_then(|p| name_off.checked_add(p));
        let desc_pad = (descsz as usize).checked_add(3).map(|v| v & !3);
        let next_off = desc_off.and_then(|d| desc_pad.and_then(|p| d.checked_add(p)));
        let (Some(desc_off), Some(next_off)) = (desc_off, next_off) else {
            out.truncated = true;
            break;
        };
        if next_off > note_bytes.len() {
            out.truncated = true;
            break;
        }
        let name_bytes = r.slice(name_off, namesz as usize).unwrap_or(&[]);
        let is_gnu = name_bytes == b"GNU\0" || name_bytes == b"GNU";
        if is_gnu && ntype == 5 {
            out.saw_property_note = true;
            let desc = r.slice(desc_off, descsz as usize).unwrap_or(&[]);
            let dr = Reader::new(desc);
            let mut p = 0usize;
            let mut prop_count = 0usize;
            while p < desc.len() && prop_count < MAX_GNU_PROPS {
                let (Some(pr_type), Some(pr_datasz)) = (read_u32_end(dr, p, le), read_u32_end(dr, p + 4, le)) else {
                    out.truncated = true;
                    break;
                };
                prop_count += 1;
                let data_off = match p.checked_add(8) {
                    Some(v) => v,
                    None => {
                        out.truncated = true;
                        break;
                    }
                };
                let data_len = pr_datasz as usize;
                let Some(prop_data) = dr.slice(data_off, data_len) else {
                    out.truncated = true;
                    break;
                };
                let val = if prop_data.len() >= 4 { read_u32_end(Reader::new(prop_data), 0, le) } else { None };
                if let Some(bits) = val {
                    match pr_type {
                        // GNU_PROPERTY_X86_FEATURE_1_AND
                        0xc000_0002 => {
                            out.x86_ibt = Some((bits & 0x1) != 0);
                            out.x86_shstk = Some((bits & 0x2) != 0);
                        }
                        // GNU_PROPERTY_AARCH64_FEATURE_1_AND
                        0xc000_0000 => {
                            out.aarch64_bti = Some((bits & 0x1) != 0);
                            out.aarch64_pac = Some((bits & 0x2) != 0);
                        }
                        _ => {}
                    }
                }
                let mask = align.saturating_sub(1);
                let padded = match data_len.checked_add(mask) {
                    Some(v) => v & !mask,
                    None => {
                        out.truncated = true;
                        break;
                    }
                };
                p = match data_off.checked_add(padded) {
                    Some(v) => v,
                    None => {
                        out.truncated = true;
                        break;
                    }
                };
            }
        }
        off = next_off;
    }
}

fn inspect_elf(data: &[u8], limits: &HardeningLimits) -> Result<SliceHardening, FormatError> {
    let r = Reader::new(data);
    let class = r.u8(4).ok_or_else(|| FormatError::Truncated("ELF ident class".into()))?;
    let enc = r.u8(5).ok_or_else(|| FormatError::Truncated("ELF ident encoding".into()))?;
    if !matches!(class, 1 | 2) || !matches!(enc, 1 | 2) {
        return Err(FormatError::Malformed("invalid ELF class or endianness".into()));
    }
    let is64 = class == 2;
    let le = enc == 1;
    let e_type = read_u16_end(r, 16, le).ok_or_else(|| FormatError::Truncated("ELF e_type".into()))?;
    let e_machine = read_u16_end(r, 18, le).ok_or_else(|| FormatError::Truncated("ELF e_machine".into()))?;
    let phdrs = elf::program_headers(data)?;
    let dyns = craft_elf::dynamic_entries(data, &phdrs).unwrap_or_default();
    let mut warnings = Vec::new();
    let parsed = parse_binary(data).ok();
    if parsed.is_none() {
        warnings.push("generic object parser could not decode sections/symbols; header and segment facts retained".into());
    }

    let mut flags = 0u64;
    let mut flags1 = 0u64;
    let mut bind_now = false;
    let has_interp = phdrs.iter().any(|p| p.p_type == 3);
    for (tag, val) in &dyns {
        match *tag {
            24 => bind_now = true,         // DT_BIND_NOW
            30 => flags |= *val,           // DT_FLAGS
            0x6fff_fffb => flags1 |= *val, // DT_FLAGS_1
            _ => {}
        }
    }
    let df_bind_now = bind_now || (flags & 0x8) != 0 || (flags1 & 0x1) != 0;
    let df_1_pie = (flags1 & 0x0800_0000) != 0;

    let pie_aslr = match e_type {
        3 => {
            if df_1_pie {
                MitigationVerdict::new(MitigationStatus::Enabled, Some("pie".into()), "ET_DYN with DF_1_PIE set")
            } else if has_interp {
                MitigationVerdict::new(MitigationStatus::Enabled, Some("pie".into()), "ET_DYN with PT_INTERP")
            } else {
                MitigationVerdict::new(MitigationStatus::Enabled, Some("pic/dso".into()), "ET_DYN relocatable base (shared library or static-pie)")
            }
        }
        2 => MitigationVerdict::new(MitigationStatus::Disabled, Some("fixed".into()), "ET_EXEC fixed virtual load address"),
        1 => MitigationVerdict::na("ET_REL relocatable object file"),
        4 => MitigationVerdict::na("ET_CORE core dump"),
        other => MitigationVerdict::unknown(format!("unrecognized e_type {other:#x}")),
    };

    let nx_dep = match phdrs.iter().find(|p| p.p_type == 0x6474_e551) {
        Some(stack) if (stack.p_flags & 1) == 0 => {
            MitigationVerdict::new(MitigationStatus::Enabled, Some("non_exec_stack".into()), "PT_GNU_STACK present without PF_X")
        }
        Some(_) => MitigationVerdict::new(MitigationStatus::Disabled, Some("exec_stack".into()), "PT_GNU_STACK has PF_X executable stack flag"),
        None => MitigationVerdict::unknown("no PT_GNU_STACK program header; kernel/architecture default applies"),
    };

    let has_relro = phdrs.iter().any(|p| p.p_type == 0x6474_e552);
    let relro = if has_relro && df_bind_now {
        MitigationVerdict::new(MitigationStatus::Enabled, Some("full".into()), "PT_GNU_RELRO with DT_BIND_NOW / DF_BIND_NOW / DF_1_NOW")
    } else if has_relro {
        MitigationVerdict::new(MitigationStatus::Partial, Some("partial".into()), "PT_GNU_RELRO without eager binding (lazy PLT remains writable)")
    } else {
        MitigationVerdict::new(MitigationStatus::Disabled, Some("none".into()), "no PT_GNU_RELRO segment")
    };

    // Symbols/imports scan (bounded by limits.max_table_entries).
    let mut canary_hit: Option<String> = None;
    let mut fortify_hits = 0usize;
    let mut stripped = true;
    let mut rwx_regions = Vec::new();
    let mut runpath_risks = Vec::new();

    for p in &phdrs {
        if (p.p_flags & 0x2) != 0 && (p.p_flags & 0x1) != 0 {
            rwx_regions.push(format!("segment {} @ {:#x} (flags {})", p.kind, p.vaddr, p.flags));
        }
    }

    if let Some(ref b) = parsed {
        let cap = limits.max_table_entries;
        for sym in b.symbols.iter().take(cap) {
            check_elf_symbol(&sym.name, &mut canary_hit, &mut fortify_hits);
        }
        for imp in b.imports.iter().take(cap) {
            check_elf_symbol(&imp.name, &mut canary_hit, &mut fortify_hits);
        }
        for sec in &b.sections {
            if sec.alloc && sec.write && sec.exec {
                rwx_regions.push(format!("section {} @ {:#x}", sec.name, sec.addr));
            }
        }
        for key in ["rpath", "runpath"] {
            if let Some(val) = b.info.get(key) {
                for entry in val.split(':') {
                    if is_risky_runpath(entry) {
                        runpath_risks.push(format!("{key}: {entry}"));
                    }
                }
            }
        }
        stripped = b.mitigations.stripped;
    }

    let stack_canary = match canary_hit {
        Some(sym) => MitigationVerdict::new(MitigationStatus::Enabled, Some(sym), "stack-protector symbol/import observed"),
        None => MitigationVerdict::unknown("no __stack_chk_* symbol observed (may be static, stripped, or unused)"),
    };

    let fortify_source = if fortify_hits > 0 {
        MitigationVerdict::new(MitigationStatus::Enabled, Some(format!("{fortify_hits} symbol(s)")), "checked __*_chk libc symbols observed")
    } else {
        MitigationVerdict::unknown("no __*_chk fortified symbols observed (may be static, stripped, or unused)")
    };

    // GNU property notes (PT_NOTE and PT_GNU_PROPERTY).
    let mut props = ElfGnuProps::default();
    for p in &phdrs {
        if matches!(p.p_type, 4 | 0x6474_e553)
            && let (Ok(off), Ok(sz)) = (usize::try_from(p.offset), usize::try_from(p.file_size))
            && let Some(slice) = r.slice(off, sz)
        {
            parse_gnu_property_notes(slice, is64, le, &mut props);
        }
    }
    if props.truncated {
        warnings.push("one or more ELF GNU note records ended early; property verdict may be incomplete".into());
    }

    let is_x86 = matches!(e_machine, 3 | 62);
    let is_arm64 = e_machine == 183;
    let cet_shadow_stack = if is_x86 {
        match props.x86_shstk {
            Some(true) => MitigationVerdict::new(MitigationStatus::Enabled, Some("shstk".into()), "GNU_PROPERTY_X86_FEATURE_1_AND SHSTK bit set"),
            Some(false) => MitigationVerdict::new(MitigationStatus::Disabled, None, "GNU_PROPERTY_X86_FEATURE_1_AND present without SHSTK bit"),
            None => MitigationVerdict::unknown("no x86 GNU property note declaring SHSTK"),
        }
    } else {
        MitigationVerdict::na("x86 CET Shadow Stack applies only to x86/x86_64")
    };

    let indirect_branch_tracking = if is_x86 {
        match props.x86_ibt {
            Some(true) => MitigationVerdict::new(MitigationStatus::Enabled, Some("ibt".into()), "GNU_PROPERTY_X86_FEATURE_1_AND IBT bit set"),
            Some(false) => MitigationVerdict::new(MitigationStatus::Disabled, None, "GNU_PROPERTY_X86_FEATURE_1_AND present without IBT bit"),
            None => MitigationVerdict::unknown("no x86 GNU property note declaring IBT"),
        }
    } else {
        MitigationVerdict::na("x86 IBT applies only to x86/x86_64")
    };

    let arm_pac_bti = if is_arm64 {
        match (props.aarch64_pac, props.aarch64_bti) {
            (Some(true), Some(true)) => MitigationVerdict::new(MitigationStatus::Enabled, Some("pac+bti".into()), "AArch64 GNU property PAC and BTI bits set"),
            (Some(true), _) => MitigationVerdict::new(MitigationStatus::Partial, Some("pac".into()), "AArch64 GNU property PAC bit set without BTI"),
            (_, Some(true)) => MitigationVerdict::new(MitigationStatus::Partial, Some("bti".into()), "AArch64 GNU property BTI bit set without PAC"),
            (Some(false), Some(false)) => MitigationVerdict::new(MitigationStatus::Disabled, None, "AArch64 GNU property present without PAC/BTI"),
            _ => MitigationVerdict::unknown("no AArch64 GNU property note declaring PAC/BTI"),
        }
    } else {
        MitigationVerdict::na("ARM PAC/BTI applies only to AArch64")
    };

    let arch = parsed.as_ref().map(|b| b.arch_name.clone()).unwrap_or_else(|| elf_machine_name(e_machine).into());
    let image_kind = match e_type {
        1 => "relocatable",
        2 => "executable",
        3 if df_1_pie || has_interp => "pie_executable",
        3 => "shared_library",
        4 => "core",
        _ => "unknown",
    }
    .into();

    Ok(SliceHardening {
        format: Format::Elf,
        architecture: arch,
        bits: if is64 { 64 } else { 32 },
        little_endian: le,
        image_kind,
        slice_offset: 0,
        slice_size: data.len() as u64,
        mitigations: MitigationSet {
            pie_aslr,
            high_entropy_aslr: MitigationVerdict::na("PE32+-specific flag"),
            nx_dep,
            relro,
            stack_canary,
            fortify_source,
            control_flow_guard: MitigationVerdict::na("PE-specific mitigation"),
            cet_shadow_stack,
            indirect_branch_tracking,
            arm_pac_bti,
            safe_seh: MitigationVerdict::na("PE32-specific mitigation"),
            code_signing: MitigationVerdict::na("ELF has no standard embedded code-signing header"),
        },
        stripped,
        rwx_regions,
        runpath_risks,
        pe_load_config: None,
        macho_signing: None,
        warnings,
    })
}

fn check_elf_symbol(name: &str, canary_hit: &mut Option<String>, fortify_hits: &mut usize) {
    let clean = name.split('@').next().unwrap_or(name);
    if canary_hit.is_none() && matches!(clean, "__stack_chk_fail" | "__stack_chk_guard" | "__stack_smash_handler" | "___stack_chk_fail" | "___stack_chk_guard")
    {
        *canary_hit = Some(clean.to_string());
    } else if clean.starts_with("__") && clean.ends_with("_chk") && !clean.contains("stack_chk") {
        *fortify_hits += 1;
    }
}

fn elf_machine_name(m: u16) -> &'static str {
    match m {
        3 => "x86",
        40 => "arm",
        62 => "x86_64",
        183 => "aarch64",
        243 => "riscv",
        _ => "unknown",
    }
}

// ---------------------------------------------------------------------------------------------
// PE

const GUARD_FLAG_TABLE: &[(u32, &str)] = &[
    (0x0000_0100, "CF_INSTRUMENTED"),
    (0x0000_0200, "CFW_INSTRUMENTED"),
    (0x0000_0400, "CF_FUNCTION_TABLE_PRESENT"),
    (0x0000_0800, "SECURITY_COOKIE_UNUSED"),
    (0x0000_1000, "PROTECT_DELAYLOAD_IAT"),
    (0x0000_2000, "DELAYLOAD_IAT_IN_ITS_OWN_SECTION"),
    (0x0000_4000, "CF_EXPORT_SUPPRESSION_INFO_PRESENT"),
    (0x0000_8000, "ENABLE_EXPORT_SUPPRESSION"),
    (0x0001_0000, "CF_LONGJUMP_TABLE_PRESENT"),
    (0x0002_0000, "RF_INSTRUMENTED"),
    (0x0004_0000, "RF_ENABLE"),
    (0x0008_0000, "RF_STRICT"),
    (0x0010_0000, "RETPOLINE_PRESENT"),
    (0x0040_0000, "EH_CONTINUATION_TABLE_PRESENT"),
    (0x0080_0000, "XFG_ENABLED"),
];

fn pe_section_for_rva(h: &pe::PeHeaders, rva: u32) -> Option<&str> {
    h.sections.iter().find(|s| rva >= s.rva && rva - s.rva < s.virtual_size.max(s.raw_size)).map(|s| s.name.as_str())
}

fn decode_pe_tls(data: &[u8], h: &pe::PeHeaders, max_callbacks: usize, warnings: &mut Vec<String>) -> Option<PeTlsReport> {
    let &(rva, size) = h.data_dirs.get(9)?;
    if rva == 0 || size == 0 {
        return None;
    }
    let off = h.rva_to_offset(rva)?;
    let r = Reader::new(data);
    let min_size = if h.pe32_plus { 40usize } else { 24usize };
    if (size as usize) < min_size || off.checked_add(min_size).is_none_or(|e| e > data.len()) {
        warnings.push("TLS directory is truncated or shorter than minimum size".into());
        return None;
    }
    let (start_va, end_va, index_va, callbacks_va) = if h.pe32_plus {
        (r.u64_le(off)?, r.u64_le(off + 8)?, r.u64_le(off + 16)?, r.u64_le(off + 24)?)
    } else {
        (u64::from(r.u32_le(off)?), u64::from(r.u32_le(off + 4)?), u64::from(r.u32_le(off + 8)?), u64::from(r.u32_le(off + 12)?))
    };
    let mut callbacks = Vec::new();
    let mut truncated = false;
    if callbacks_va >= h.image_base {
        let ptr_size = if h.pe32_plus { 8usize } else { 4usize };
        if let Ok(arr_rva) = u32::try_from(callbacks_va - h.image_base)
            && let Some(mut arr_off) = h.rva_to_offset(arr_rva)
        {
            for _ in 0..max_callbacks {
                let Some(cb_va) = (if h.pe32_plus { r.u64_le(arr_off) } else { r.u32_le(arr_off).map(u64::from) }) else {
                    truncated = true;
                    break;
                };
                if cb_va == 0 {
                    break;
                }
                let cb_rva = cb_va.saturating_sub(h.image_base);
                let cb_rva32 = u32::try_from(cb_rva).ok();
                let file_offset = cb_rva32.and_then(|v| h.rva_to_offset(v)).map(|v| v as u64);
                let section = cb_rva32.and_then(|v| pe_section_for_rva(h, v)).map(str::to_string);
                callbacks.push(TlsCallback { va: cb_va, rva: cb_rva, file_offset, section });
                arr_off = match arr_off.checked_add(ptr_size) {
                    Some(v) => v,
                    None => {
                        truncated = true;
                        break;
                    }
                };
            }
            if callbacks.len() == max_callbacks {
                truncated = true;
            }
        }
    }
    Some(PeTlsReport {
        start_address_of_raw_data: start_va,
        end_address_of_raw_data: end_va,
        address_of_index: index_va,
        address_of_callbacks: callbacks_va,
        callbacks,
        callbacks_truncated: truncated,
    })
}

fn decode_pe_load_config(data: &[u8], h: &pe::PeHeaders, warnings: &mut Vec<String>) -> Option<PeLoadConfigFields> {
    let &(rva, dir_size) = h.data_dirs.get(10)?;
    if rva == 0 || dir_size == 0 {
        return None;
    }
    let off = h.rva_to_offset(rva)?;
    let r = Reader::new(data);
    let declared_size = r.u32_le(off)?;
    if declared_size < 4 {
        warnings.push("PE load_config Size field is smaller than 4 bytes".into());
        return None;
    }
    let avail = usize::try_from(declared_size).ok()?.min(data.len().saturating_sub(off));
    let lc = Reader::new(r.slice(off, avail)?);

    // Field offsets per PE/COFF specification (IMAGE_LOAD_CONFIG_DIRECTORY32 / 64).
    let (security_cookie, se_handler_table, se_handler_count, cf_check, cf_dispatch, cf_table, cf_count, guard_flags, eh_table, eh_count, xfg_check) =
        if h.pe32_plus {
            (
                lc.u64_le(88),
                None,
                None,
                lc.u64_le(112),
                lc.u64_le(120),
                lc.u64_le(128),
                lc.u64_le(136),
                lc.u32_le(144),
                lc.u64_le(264),
                lc.u64_le(272),
                lc.u64_le(280),
            )
        } else {
            (
                lc.u32_le(60).map(u64::from),
                lc.u32_le(64).map(u64::from),
                lc.u32_le(68).map(u64::from),
                lc.u32_le(72).map(u64::from),
                lc.u32_le(76).map(u64::from),
                lc.u32_le(80).map(u64::from),
                lc.u32_le(84).map(u64::from),
                lc.u32_le(88),
                lc.u32_le(164).map(u64::from),
                lc.u32_le(168).map(u64::from),
                lc.u32_le(172).map(u64::from),
            )
        };

    let guard_flag_names =
        guard_flags.map(|gf| GUARD_FLAG_TABLE.iter().filter(|(bit, _)| (gf & bit) != 0).map(|(_, name)| *name).collect()).unwrap_or_default();

    Some(PeLoadConfigFields {
        declared_size,
        security_cookie,
        se_handler_table,
        se_handler_count,
        guard_cf_check_function_pointer: cf_check,
        guard_cf_dispatch_function_pointer: cf_dispatch,
        guard_cf_function_table: cf_table,
        guard_cf_function_count: cf_count,
        guard_flags,
        guard_flag_names,
        eh_continuation_table: eh_table,
        eh_continuation_count: eh_count,
        xfg_check_function_pointer: xfg_check,
    })
}

fn decode_pe_cet_compat(data: &[u8], h: &pe::PeHeaders) -> Option<bool> {
    let &(dbg_rva, dbg_size) = h.data_dirs.get(6)?;
    if dbg_rva == 0 || dbg_size < 28 {
        return None;
    }
    let off = h.rva_to_offset(dbg_rva)?;
    let r = Reader::new(data);
    let count = (dbg_size as usize / 28).min(64);
    for i in 0..count {
        let entry_off = off.checked_add(i.checked_mul(28)?)?;
        let dtype = r.u32_le(entry_off + 12)?;
        let size = r.u32_le(entry_off + 16)? as usize;
        let ptr_raw = r.u32_le(entry_off + 24)? as usize;
        // IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS == 20
        if dtype == 20 && size >= 4 {
            let bits = r.u32_le(ptr_raw)?;
            return Some((bits & 0x0001) != 0);
        }
    }
    None
}

fn inspect_pe(data: &[u8], limits: &HardeningLimits) -> Result<SliceHardening, FormatError> {
    let h = pe::headers(data)?;
    let mut warnings = Vec::new();
    let max_callbacks = limits.max_table_entries.min(DEFAULT_MAX_CALLBACKS);
    let tls = decode_pe_tls(data, &h, max_callbacks, &mut warnings);
    let load_config = decode_pe_load_config(data, &h, &mut warnings);
    let cet_compat_debug_dir = decode_pe_cet_compat(data, &h);

    let dc = h.dll_characteristics;
    let relocs_stripped = (h.characteristics & 0x0001) != 0;
    let dynamic_base = (dc & 0x0040) != 0;
    let pie_aslr = if dynamic_base && !relocs_stripped {
        MitigationVerdict::new(MitigationStatus::Enabled, Some("aslr".into()), "IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE set and relocations retained")
    } else if dynamic_base {
        MitigationVerdict::new(MitigationStatus::Partial, Some("relocs_stripped".into()), "DYNAMIC_BASE set, but COFF RELOCS_STRIPPED is also set")
    } else {
        MitigationVerdict::new(MitigationStatus::Disabled, None, "IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE not set")
    };

    let high_entropy_aslr = if h.pe32_plus {
        if dynamic_base && (dc & 0x0020) != 0 {
            MitigationVerdict::new(MitigationStatus::Enabled, Some("high_entropy_va".into()), "DYNAMIC_BASE and HIGH_ENTROPY_VA set")
        } else {
            MitigationVerdict::new(MitigationStatus::Disabled, None, "HIGH_ENTROPY_VA or DYNAMIC_BASE not set")
        }
    } else {
        MitigationVerdict::na("HIGH_ENTROPY_VA applies only to PE32+ (64-bit)")
    };

    let nx_dep = if (dc & 0x0100) != 0 {
        MitigationVerdict::new(MitigationStatus::Enabled, Some("nx_compat".into()), "IMAGE_DLLCHARACTERISTICS_NX_COMPAT set")
    } else {
        MitigationVerdict::new(MitigationStatus::Disabled, None, "IMAGE_DLLCHARACTERISTICS_NX_COMPAT not set")
    };

    let stack_canary = match load_config.as_ref().and_then(|lc| lc.security_cookie) {
        Some(cookie) if cookie != 0 => {
            MitigationVerdict::new(MitigationStatus::Enabled, Some(format!("{cookie:#x}")), "PE LoadConfig security_cookie is non-zero")
        }
        Some(_) => MitigationVerdict::new(MitigationStatus::Disabled, None, "PE LoadConfig present with security_cookie == 0"),
        None => MitigationVerdict::unknown("no PE LoadConfig security_cookie field present"),
    };

    let control_flow_guard = if (dc & 0x4000) != 0 {
        let basis = match load_config.as_ref().and_then(|lc| lc.guard_flags) {
            Some(gf) => format!("GUARD_CF set (LoadConfig guard_flags={gf:#x}; inferred from headers)"),
            None => "IMAGE_DLLCHARACTERISTICS_GUARD_CF set (inferred from headers)".into(),
        };
        MitigationVerdict::new(MitigationStatus::Enabled, Some("guard_cf".into()), basis)
    } else {
        MitigationVerdict::new(MitigationStatus::Disabled, None, "IMAGE_DLLCHARACTERISTICS_GUARD_CF not set")
    };

    let cet_shadow_stack = match cet_compat_debug_dir {
        Some(true) => MitigationVerdict::new(MitigationStatus::Enabled, Some("cet_compat".into()), "IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS CET_COMPAT set"),
        Some(false) => MitigationVerdict::new(MitigationStatus::Disabled, None, "IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS present without CET_COMPAT"),
        None => MitigationVerdict::unknown("no EX_DLLCHARACTERISTICS debug directory entry declaring CET_COMPAT"),
    };

    let safe_seh = if !h.pe32_plus && h.machine == 0x014c {
        if (dc & 0x0400) != 0 {
            MitigationVerdict::new(MitigationStatus::Enabled, Some("no_seh".into()), "IMAGE_DLLCHARACTERISTICS_NO_SEH set")
        } else if load_config.as_ref().and_then(|lc| lc.se_handler_table).is_some_and(|t| t != 0) {
            MitigationVerdict::new(MitigationStatus::Enabled, Some("safeseh_table".into()), "PE32 LoadConfig SEHandlerTable is non-zero")
        } else {
            MitigationVerdict::new(MitigationStatus::Disabled, None, "neither NO_SEH nor SEHandlerTable present")
        }
    } else {
        MitigationVerdict::na("SafeSEH applies only to PE32 (32-bit x86)")
    };

    let has_sig = h.data_dirs.get(4).is_some_and(|&(off, sz)| off != 0 && sz != 0);
    let force_integrity = (dc & 0x0080) != 0;
    let code_signing = if has_sig {
        let val = if force_integrity { "authenticode_present+force_integrity" } else { "authenticode_present" };
        MitigationVerdict::new(
            MitigationStatus::Enabled,
            Some(val.into()),
            "PE security directory is non-empty (presence does not verify trust or cryptographic validity)",
        )
    } else if force_integrity {
        MitigationVerdict::new(MitigationStatus::Partial, Some("force_integrity_no_sig".into()), "FORCE_INTEGRITY set but security directory is empty")
    } else {
        MitigationVerdict::new(MitigationStatus::Disabled, None, "PE security directory is empty")
    };

    let rwx_regions: Vec<String> = h
        .sections
        .iter()
        .filter(|s| (s.characteristics & 0x8000_0000) != 0 && (s.characteristics & 0x2000_0000) != 0)
        .map(|s| format!("section {} @ rva {:#x} (RWX)", s.name, s.rva))
        .collect();

    let arch = pe_machine_name(h.machine).into();
    let image_kind = if (h.characteristics & 0x2000) != 0 { "shared_library" } else { "executable" }.into();
    let stripped = parse_binary(data).map(|b| b.mitigations.stripped).unwrap_or(true);

    Ok(SliceHardening {
        format: Format::Pe,
        architecture: arch,
        bits: if h.pe32_plus { 64 } else { 32 },
        little_endian: true,
        image_kind,
        slice_offset: 0,
        slice_size: data.len() as u64,
        mitigations: MitigationSet {
            pie_aslr,
            high_entropy_aslr,
            nx_dep,
            relro: MitigationVerdict::na("ELF-specific mitigation"),
            stack_canary,
            fortify_source: MitigationVerdict::na("ELF/Mach-O libc mitigation"),
            control_flow_guard,
            cet_shadow_stack,
            indirect_branch_tracking: MitigationVerdict::na("ELF GNU property note"),
            arm_pac_bti: MitigationVerdict::na("not declared in PE COFF headers"),
            safe_seh,
            code_signing,
        },
        stripped,
        rwx_regions,
        runpath_risks: Vec::new(),
        pe_load_config: Some(PeLoadConfigReport { tls, load_config, cet_compat_debug_dir, warnings: Vec::new() }),
        macho_signing: None,
        warnings,
    })
}

fn pe_machine_name(m: u16) -> &'static str {
    match m {
        0x014c => "x86",
        0x8664 => "x86_64",
        0x01c0 | 0x01c4 => "arm",
        0xaa64 => "aarch64",
        _ => "unknown",
    }
}

// ---------------------------------------------------------------------------------------------
// Mach-O

fn inspect_macho_slice(data: &[u8], slice_offset: u64, limits: &HardeningLimits) -> Result<SliceHardening, FormatError> {
    let r = Reader::new(data);
    let magic_be = r.u32_be(0).ok_or_else(|| FormatError::Truncated("Mach-O magic".into()))?;
    let (is64, le) = match magic_be {
        0xcffa_edfe => (true, true),
        0xcefa_edfe => (false, true),
        0xfeed_facf => (true, false),
        0xfeed_face => (false, false),
        _ => return Err(FormatError::Malformed(format!("not a thin Mach-O magic {magic_be:#x}"))),
    };
    let cputype = read_u32_end(r, 4, le).ok_or_else(|| FormatError::Truncated("Mach-O cputype".into()))?;
    let cpusubtype = read_u32_end(r, 8, le).ok_or_else(|| FormatError::Truncated("Mach-O cpusubtype".into()))?;
    let filetype = read_u32_end(r, 12, le).ok_or_else(|| FormatError::Truncated("Mach-O filetype".into()))?;
    let ncmds = read_u32_end(r, 16, le).ok_or_else(|| FormatError::Truncated("Mach-O ncmds".into()))? as usize;
    let sizeofcmds = read_u32_end(r, 20, le).ok_or_else(|| FormatError::Truncated("Mach-O sizeofcmds".into()))? as usize;
    let flags = read_u32_end(r, 24, le).ok_or_else(|| FormatError::Truncated("Mach-O flags".into()))?;

    let mut pos = if is64 { 32usize } else { 28usize };
    let limit = pos.saturating_add(sizeofcmds).min(data.len());
    let mut has_restrict_seg = false;
    let mut encrypted = false;
    let mut sig_range: Option<(usize, usize)> = None;
    let mut rwx_regions = Vec::new();
    let mut runpath_risks = Vec::new();
    let mut warnings = Vec::new();

    for _ in 0..ncmds.min(MAX_LOAD_CMDS) {
        let (Some(cmd), Some(cmdsize)) = (read_u32_end(r, pos, le), read_u32_end(r, pos + 4, le)) else {
            warnings.push("load command header truncated".into());
            break;
        };
        let cmdsize = cmdsize as usize;
        if cmdsize < 8 || pos.checked_add(cmdsize).is_none_or(|e| e > limit) {
            warnings.push("load command extends past sizeofcmds".into());
            break;
        }
        match cmd {
            // LC_SEGMENT / LC_SEGMENT_64
            0x1 | 0x19 => {
                if let Some(name_bytes) = r.slice(pos + 8, 16) {
                    let end = name_bytes.iter().position(|&b| b == 0).unwrap_or(name_bytes.len());
                    let segname = String::from_utf8_lossy(name_bytes.get(..end).unwrap_or(&[])).into_owned();
                    if segname == "__RESTRICT" {
                        has_restrict_seg = true;
                    }
                    let initprot_off = if cmd == 0x19 { pos + 60 } else { pos + 44 };
                    if let Some(initprot) = read_u32_end(r, initprot_off, le)
                        && (initprot & 0x2) != 0
                        && (initprot & 0x4) != 0
                    {
                        rwx_regions.push(format!("segment {segname} (RWX initprot={initprot:#x})"));
                    }
                }
            }
            // LC_CODE_SIGNATURE
            0x1d => {
                if let (Some(off), Some(sz)) = (read_u32_end(r, pos + 8, le), read_u32_end(r, pos + 12, le)) {
                    sig_range = Some((off as usize, sz as usize));
                }
            }
            // LC_ENCRYPTION_INFO / LC_ENCRYPTION_INFO_64
            0x21 | 0x2c => {
                if let Some(cryptid) = read_u32_end(r, pos + 16, le)
                    && cryptid != 0
                {
                    encrypted = true;
                }
            }
            // LC_RPATH
            0x8000_001c => {
                if let Some(str_off) = read_u32_end(r, pos + 8, le).map(|v| v as usize)
                    && str_off >= 12
                    && str_off < cmdsize
                    && let Some(path) = r.cstr(pos + str_off, cmdsize - str_off)
                    && is_risky_runpath(&path)
                {
                    runpath_risks.push(format!("LC_RPATH: {path}"));
                }
            }
            _ => {}
        }
        pos += cmdsize;
    }

    let pie_aslr = match filetype {
        2 if (flags & 0x0020_0000) != 0 => MitigationVerdict::new(MitigationStatus::Enabled, Some("mh_pie".into()), "MH_EXECUTE with MH_PIE flag set"),
        2 => MitigationVerdict::new(MitigationStatus::Disabled, None, "MH_EXECUTE without MH_PIE flag"),
        6..=8 => MitigationVerdict::new(MitigationStatus::Enabled, Some("pic_image".into()), "Mach-O dynamic library/bundle/linker image"),
        1 => MitigationVerdict::na("MH_OBJECT relocatable object"),
        _ => MitigationVerdict::unknown(format!("Mach-O filetype {filetype:#x}")),
    };

    let nx_dep = if (flags & 0x0002_0000) != 0 {
        MitigationVerdict::new(MitigationStatus::Disabled, Some("allow_stack_execution".into()), "MH_ALLOW_STACK_EXECUTION flag set")
    } else if (flags & 0x0100_0000) != 0 {
        MitigationVerdict::new(MitigationStatus::Enabled, Some("no_heap_execution".into()), "MH_NO_HEAP_EXECUTION set and stack not executable")
    } else {
        MitigationVerdict::new(MitigationStatus::Enabled, Some("non_exec_stack".into()), "MH_ALLOW_STACK_EXECUTION not set")
    };

    let mut canary_hit = None;
    let mut fortify_hits = 0usize;
    let mut stripped = true;
    if let Ok(b) = parse_binary(data) {
        let cap = limits.max_table_entries;
        for sym in b.symbols.iter().take(cap) {
            check_elf_symbol(&sym.name, &mut canary_hit, &mut fortify_hits);
        }
        for imp in b.imports.iter().take(cap) {
            check_elf_symbol(&imp.name, &mut canary_hit, &mut fortify_hits);
        }
        stripped = b.mitigations.stripped;
    }

    let stack_canary = match canary_hit {
        Some(sym) => MitigationVerdict::new(MitigationStatus::Enabled, Some(sym), "stack-protector symbol/import observed"),
        None => MitigationVerdict::unknown("no ___stack_chk_* symbol observed"),
    };

    let fortify_source = if fortify_hits > 0 {
        MitigationVerdict::new(MitigationStatus::Enabled, Some(format!("{fortify_hits} symbol(s)")), "checked __*_chk symbols observed")
    } else {
        MitigationVerdict::unknown("no __*_chk fortified symbols observed")
    };

    let arm_pac_bti = if cputype == 0x0100_000c {
        if (cpusubtype & 0x00ff_ffff) == 2 {
            MitigationVerdict::new(MitigationStatus::Enabled, Some("arm64e".into()), "Mach-O arm64e slice uses pointer authentication ABI")
        } else {
            MitigationVerdict::unknown("arm64 slice does not declare arm64e pointer authentication subtype")
        }
    } else {
        MitigationVerdict::na("ARM PAC applies only to ARM64 slices")
    };

    let macho_signing = if let Some((off, sz)) = sig_range
        && let Some(sig_bytes) = r.slice(off, sz)
    {
        match codesign::parse(sig_bytes) {
            Ok(sig) => {
                let cd_flags: Vec<&'static str> = sig.code_directories.first().map(|cd| cd.flag_names.clone()).unwrap_or_default();
                let hardened = cd_flags.contains(&"runtime");
                let lib_val = cd_flags.contains(&"library-validation");
                let restrict = has_restrict_seg || cd_flags.contains(&"restrict");
                MachoSigningSummary {
                    present: true,
                    ad_hoc: Some(sig.ad_hoc),
                    hardened_runtime: Some(hardened),
                    library_validation: Some(lib_val),
                    restrict: Some(restrict),
                    encrypted,
                    code_directory_flags: cd_flags,
                }
            }
            Err(e) => {
                warnings.push(format!("code signature superblob could not be parsed: {e}"));
                MachoSigningSummary {
                    present: true,
                    ad_hoc: None,
                    hardened_runtime: None,
                    library_validation: None,
                    restrict: has_restrict_seg.then_some(true),
                    encrypted,
                    code_directory_flags: Vec::new(),
                }
            }
        }
    } else {
        MachoSigningSummary {
            present: false,
            ad_hoc: None,
            hardened_runtime: None,
            library_validation: None,
            restrict: has_restrict_seg.then_some(true),
            encrypted,
            code_directory_flags: Vec::new(),
        }
    };

    let code_signing = if macho_signing.present {
        let label = match (macho_signing.ad_hoc, macho_signing.hardened_runtime) {
            (Some(true), _) => "ad_hoc",
            (_, Some(true)) => "signed+hardened_runtime",
            _ => "signed",
        };
        MitigationVerdict::new(
            MitigationStatus::Enabled,
            Some(label.into()),
            "LC_CODE_SIGNATURE present (presence does not verify cryptographic trust or validity)",
        )
    } else {
        MitigationVerdict::new(MitigationStatus::Disabled, None, "no LC_CODE_SIGNATURE load command")
    };

    let image_kind = match filetype {
        1 => "relocatable",
        2 => "executable",
        6 => "shared_library",
        7 => "dylinker",
        8 => "bundle",
        _ => "unknown",
    }
    .into();

    Ok(SliceHardening {
        format: Format::MachO,
        architecture: macho::cpu_name(cputype, cpusubtype),
        bits: if is64 { 64 } else { 32 },
        little_endian: le,
        image_kind,
        slice_offset,
        slice_size: data.len() as u64,
        mitigations: MitigationSet {
            pie_aslr,
            high_entropy_aslr: MitigationVerdict::na("PE32+-specific flag"),
            nx_dep,
            relro: MitigationVerdict::na("ELF-specific mitigation"),
            stack_canary,
            fortify_source,
            control_flow_guard: MitigationVerdict::na("PE-specific mitigation"),
            cet_shadow_stack: MitigationVerdict::na("not declared in Mach-O headers"),
            indirect_branch_tracking: MitigationVerdict::na("not declared in Mach-O headers"),
            arm_pac_bti,
            safe_seh: MitigationVerdict::na("PE32-specific mitigation"),
            code_signing,
        },
        stripped,
        rwx_regions,
        runpath_risks,
        pe_load_config: None,
        macho_signing: Some(macho_signing),
        warnings,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use breakitdown_testkit::{Buf, ElfArch, elf64};

    fn synthetic_elf64_hardened() -> Vec<u8> {
        let mut b = Buf::with_len(0x400);
        b.put(0, b"\x7fELF\x02\x01\x01");
        b.u16(16, 3); // ET_DYN
        b.u16(18, 62); // EM_X86_64
        b.u32(20, 1); // EV_CURRENT
        b.u64(32, 64); // e_phoff
        b.u16(52, 64); // e_ehsize
        b.u16(54, 56); // e_phentsize
        b.u16(56, 4); // e_phnum: LOAD, GNU_STACK, GNU_RELRO, NOTE

        // phdr 0: PT_LOAD
        let p0 = 64;
        b.u32(p0, 1);
        b.u32(p0 + 4, 5); // PF_R | PF_X
        b.u64(p0 + 8, 0);
        b.u64(p0 + 16, 0x400000);
        b.u64(p0 + 24, 0x400000);
        b.u64(p0 + 32, 0x400);
        b.u64(p0 + 40, 0x400);
        b.u64(p0 + 48, 0x1000);

        // phdr 1: PT_GNU_STACK (RW, no X)
        let p1 = p0 + 56;
        b.u32(p1, 0x6474_e551);
        b.u32(p1 + 4, 6); // PF_R | PF_W

        // phdr 2: PT_GNU_RELRO
        let p2 = p1 + 56;
        b.u32(p2, 0x6474_e552);
        b.u32(p2 + 4, 4);

        // phdr 3: PT_NOTE with GNU_PROPERTY_X86_FEATURE_1_AND = IBT | SHSTK (3)
        let note_off = 0x200usize;
        b.u32(note_off, 4); // namesz "GNU\0"
        b.u32(note_off + 4, 16); // descsz (type + datasz + u32 + 4B pad)
        b.u32(note_off + 8, 5); // NT_GNU_PROPERTY_TYPE_0
        b.put(note_off + 12, b"GNU\0");
        b.u32(note_off + 16, 0xc000_0002); // X86_FEATURE_1_AND
        b.u32(note_off + 20, 4); // datasz
        b.u32(note_off + 24, 0x3); // IBT | SHSTK

        let p3 = p2 + 56;
        b.u32(p3, 4); // PT_NOTE
        b.u32(p3 + 4, 4);
        b.u64(p3 + 8, note_off as u64);
        b.u64(p3 + 32, 32);
        b.u64(p3 + 40, 32);
        b.into_vec()
    }

    #[test]
    fn elf64_hardening_detects_pie_nx_relro_and_cet_notes() {
        let data = synthetic_elf64_hardened();
        let rep = inspect(&data, &HardeningLimits::default()).unwrap();
        assert_eq!(rep.container, "elf");
        let s = &rep.slices[0];
        assert_eq!(s.mitigations.pie_aslr.status, MitigationStatus::Enabled);
        assert_eq!(s.mitigations.nx_dep.status, MitigationStatus::Enabled);
        assert_eq!(s.mitigations.relro.status, MitigationStatus::Partial);
        assert_eq!(s.mitigations.indirect_branch_tracking.status, MitigationStatus::Enabled);
        assert_eq!(s.mitigations.cet_shadow_stack.status, MitigationStatus::Enabled);

        let (sample, _) = elf64(ElfArch::X86_64, true);
        let rep2 = inspect(&sample, &HardeningLimits::default()).unwrap();
        assert_eq!(rep2.container, "elf");
        assert_eq!(rep2.slices[0].bits, 64);
    }

    #[test]
    fn pe64_hardening_decodes_load_config_tls_and_cet() {
        let mut b = Buf::with_len(0x600);
        b.put(0, b"MZ");
        b.u32(0x3c, 0x80);
        b.put(0x80, b"PE\0\0");
        b.u16(0x84, 0x8664); // AMD64
        b.u16(0x86, 1); // 1 section
        b.u16(0x94, 0xf0); // SizeOfOptionalHeader
        b.u16(0x96, 0x0022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

        let opt = 0x98;
        b.u16(opt, 0x20b); // PE32+
        b.u64(opt + 24, 0x1_4000_0000); // ImageBase
        b.u32(opt + 60, 0x200); // SizeOfHeaders
        // DYNAMIC_BASE | HIGH_ENTROPY_VA | NX_COMPAT | GUARD_CF
        b.u16(opt + 70, 0x0040 | 0x0020 | 0x0100 | 0x4000);
        b.u32(opt + 108, 16); // NumberOfRvaAndSizes
        // DataDirectory[6] debug
        b.u32(opt + 112 + 6 * 8, 0x1300);
        b.u32(opt + 112 + 6 * 8 + 4, 28);
        // DataDirectory[9] TLS
        b.u32(opt + 112 + 9 * 8, 0x1200);
        b.u32(opt + 112 + 9 * 8 + 4, 40);
        // DataDirectory[10] LoadConfig
        b.u32(opt + 112 + 10 * 8, 0x1000);
        b.u32(opt + 112 + 10 * 8 + 4, 0x140);

        // Section .rdata: rva 0x1000, raw 0x200, size 0x400
        let sec = opt + 0xf0;
        b.put(sec, b".rdata\0\0");
        b.u32(sec + 8, 0x400);
        b.u32(sec + 12, 0x1000);
        b.u32(sec + 16, 0x400);
        b.u32(sec + 20, 0x200);
        b.u32(sec + 36, 0x4000_0040);

        // LoadConfig at 0x200
        let lc = 0x200;
        b.u32(lc, 0x140);
        b.u64(lc + 88, 0x1_4000_1100); // security_cookie
        b.u64(lc + 112, 0x1_4000_1080); // GuardCFCheckFunctionPointer
        b.u32(lc + 144, 0x0000_0500); // CF_INSTRUMENTED | CF_FUNCTION_TABLE_PRESENT

        // TLS at 0x400 (rva 0x1200)
        let tls = 0x400;
        b.u64(tls + 24, 0x1_4000_1280); // AddressOfCallBacks -> rva 0x1280 -> file 0x480
        b.u64(0x480, 0x1_4000_1010); // callback 0
        b.u64(0x488, 0);

        // Debug directory at 0x500 (rva 0x1300)
        b.u32(0x500 + 12, 20); // IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS
        b.u32(0x500 + 16, 4);
        b.u32(0x500 + 24, 0x540);
        b.u32(0x540, 1); // CET_COMPAT

        let rep = inspect(&b.into_vec(), &HardeningLimits::default()).unwrap();
        assert_eq!(rep.container, "pe");
        let s = &rep.slices[0];
        assert_eq!(s.mitigations.pie_aslr.status, MitigationStatus::Enabled);
        assert_eq!(s.mitigations.high_entropy_aslr.status, MitigationStatus::Enabled);
        assert_eq!(s.mitigations.nx_dep.status, MitigationStatus::Enabled);
        assert_eq!(s.mitigations.control_flow_guard.status, MitigationStatus::Enabled);
        assert_eq!(s.mitigations.stack_canary.status, MitigationStatus::Enabled);
        assert_eq!(s.mitigations.cet_shadow_stack.status, MitigationStatus::Enabled);
        let plc = s.pe_load_config.as_ref().unwrap();
        assert_eq!(plc.tls.as_ref().unwrap().callbacks.len(), 1);
        assert_eq!(plc.load_config.as_ref().unwrap().security_cookie, Some(0x1_4000_1100));
    }

    #[test]
    fn universal_macho_inspects_every_slice() {
        let mut s1 = Buf::with_len(0x40);
        s1.u32(0, 0xfeed_facf); // MH_MAGIC_64 LE
        s1.u32(4, 0x0100_0007); // x86_64
        s1.u32(12, 2); // MH_EXECUTE
        s1.u32(24, 0x0020_0000); // MH_PIE

        let mut s2 = Buf::with_len(0x40);
        s2.u32(0, 0xfeed_facf);
        s2.u32(4, 0x0100_000c); // arm64
        s2.u32(8, 2); // arm64e
        s2.u32(12, 2); // MH_EXECUTE
        s2.u32(24, 0x0020_0000);

        let mut fat = Buf::with_len(0x100);
        fat.u32be(0, 0xcafe_babe);
        fat.u32be(4, 2);
        // slice 0
        fat.u32be(8, 0x0100_0007);
        fat.u32be(16, 0x40);
        fat.u32be(20, 0x40);
        // slice 1
        fat.u32be(28, 0x0100_000c);
        fat.u32be(32, 2);
        fat.u32be(36, 0x80);
        fat.u32be(40, 0x40);
        fat.put(0x40, &s1.into_vec());
        fat.put(0x80, &s2.into_vec());

        let rep = inspect(&fat.into_vec(), &HardeningLimits::default()).unwrap();
        assert_eq!(rep.container, "macho-universal");
        assert_eq!(rep.slice_count, 2);
        assert_eq!(rep.slices[0].architecture, "x86_64");
        assert_eq!(rep.slices[1].architecture, "arm64e");
        assert_eq!(rep.slices[1].mitigations.arm_pac_bti.status, MitigationStatus::Enabled);
    }

    #[test]
    fn hostile_inputs_never_panic() {
        for len in 0..256usize {
            let junk: Vec<u8> = (0..len).map(|i| ((i * 53 + 17) % 251) as u8).collect();
            let _ = inspect(&junk, &HardeningLimits::default());
        }
        assert!(matches!(inspect(b"hello world", &HardeningLimits::default()), Err(FormatError::Unsupported(_))));
    }
}
