//! Pure-Rust strip-resilient unwind and debug metadata analyzer:
//! - PE32+ `.pdata` `RUNTIME_FUNCTION` ranges (with `UNWIND_FLAG_CHAININFO` parent/primary resolution)
//! - ELF `.eh_frame` / `.eh_frame_hdr` CIE + FDE function ranges
//! - Mach-O `LC_FUNCTION_STARTS` (ULEB128 deltas) & `LC_DATA_IN_CODE`
//! - DWARF v2–v5 compile-unit headers + root CU DIE summary (including `SHF_COMPRESSED` zlib/zstd
//!   and DWARF v5 `DW_FORM_implicit_const`)
//! - Separate debug linkage (ELF `.gnu_debuglink` / `.gnu_debugaltlink` / `NT_GNU_BUILD_ID` /
//!   `.gnu_debugdata`, PE CodeView RSDS + Repro, Mach-O `LC_UUID`) with IEEE CRC-32 candidate verification
//! - Go (`.gopclntab`) and Rust (`.dep-v0` / toolchain) strip-resilient summaries
//!
//! Zero `unsafe`, `wasm32-unknown-unknown`-safe.

use crate::binary::parse_binary;
use crate::bytes::Reader;
use crate::{FormatError, elf, go, hex_addr, macho, pe, rust_bin};
use object::{Object, ObjectSection};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub const DEFAULT_MAX_ENTRIES: usize = 262_144;
pub const DEFAULT_MAX_DECOMPRESSED_BYTES: usize = 256 << 20;
const MAX_LOAD_CMDS: usize = 4096;
const MAX_CHAIN_DEPTH: usize = 16;

#[derive(Debug, Clone)]
pub struct UnwindDebugOptions {
    pub architecture: Option<String>,
    pub max_entries: usize,
    pub max_decompressed_bytes: usize,
    pub offset: usize,
    pub limit: usize,
}

impl Default for UnwindDebugOptions {
    fn default() -> Self {
        Self { architecture: None, max_entries: DEFAULT_MAX_ENTRIES, max_decompressed_bytes: DEFAULT_MAX_DECOMPRESSED_BYTES, offset: 0, limit: 64 }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeUnwindEntry {
    pub index: usize,
    #[serde(with = "hex_addr")]
    pub begin_rva: u64,
    #[serde(with = "hex_addr")]
    pub end_rva: u64,
    #[serde(with = "hex_addr")]
    pub va_start: u64,
    #[serde(with = "hex_addr")]
    pub va_end: u64,
    pub code_size: u64,
    #[serde(with = "hex_addr")]
    pub unwind_info_rva: u64,
    pub is_chained: bool,
    #[serde(with = "hex_addr::opt", skip_serializing_if = "Option::is_none")]
    pub parent_begin_rva: Option<u64>,
    #[serde(with = "hex_addr::opt", skip_serializing_if = "Option::is_none")]
    pub primary_begin_rva: Option<u64>,
    pub has_exception_handler: bool,
    pub has_termination_handler: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeUnwindReport {
    pub present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsupported_machine: Option<String>,
    pub total_entries: usize,
    pub primary_count: usize,
    pub chained_count: usize,
    pub malformed_or_unsorted_count: usize,
    pub offset: usize,
    pub limit: usize,
    pub entries: Vec<PeUnwindEntry>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ElfFdeRange {
    pub index: usize,
    #[serde(with = "hex_addr")]
    pub start_va: u64,
    #[serde(with = "hex_addr")]
    pub end_va: u64,
    pub size: u64,
    #[serde(with = "hex_addr::opt", skip_serializing_if = "Option::is_none")]
    pub lsda_va: Option<u64>,
    pub signal_frame: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ElfUnwindReport {
    pub eh_frame_present: bool,
    pub eh_frame_size: u64,
    pub eh_frame_hdr_present: bool,
    pub eh_frame_hdr_size: u64,
    pub cie_count: usize,
    pub fde_count: usize,
    pub offset: usize,
    pub limit: usize,
    pub ranges: Vec<ElfFdeRange>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DataInCodeEntry {
    pub offset: u32,
    pub length: u16,
    pub kind: &'static str,
    #[serde(with = "hex_addr::opt", skip_serializing_if = "Option::is_none")]
    pub owning_function_va: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MachoUnwindReport {
    pub function_starts_present: bool,
    pub function_start_count: usize,
    pub data_in_code_present: bool,
    pub data_in_code_count: usize,
    pub offset: usize,
    pub limit: usize,
    #[serde(with = "hex_addr::vec")]
    pub function_starts: Vec<u64>,
    pub data_in_code: Vec<DataInCodeEntry>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DwarfUnit {
    pub file_offset: u64,
    pub version: u16,
    pub is_dwarf64: bool,
    pub address_size: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit_type: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comp_dir: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub producer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dwo_name: Option<String>,
    pub partial_attributes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DwarfSummaryReport {
    pub present: bool,
    pub unit_count: usize,
    pub producers: Vec<String>,
    pub languages: Vec<String>,
    pub offset: usize,
    pub limit: usize,
    pub units: Vec<DwarfUnit>,
    pub partial_coverage: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ElfDebugLink {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debuglink_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debuglink_crc32: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debugaltlink_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debugaltlink_build_id: Option<String>,
    pub debugdata_present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debugdata_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debugdata_size: Option<u64>,
    pub lookup_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DebugCandidateCheck {
    pub verdict: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_crc32: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidate_build_id: Option<String>,
    pub details: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeDebugInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub codeview_guid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub codeview_age: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pdb_path: Option<String>,
    pub repro_deterministic: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GoRuntimeSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub go_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub main_module: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pclntab_layout: Option<String>,
    pub function_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RustRuntimeSummary {
    pub strength: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rustc_version: Option<String>,
    pub crate_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auditable_package_count: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnwindDebugReport {
    pub container: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub architecture: Option<String>,
    pub slice_offset: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pe_unwind: Option<PeUnwindReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elf_unwind: Option<ElfUnwindReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub macho_unwind: Option<MachoUnwindReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dwarf: Option<DwarfSummaryReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elf_debug_link: Option<ElfDebugLink>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pe_debug_info: Option<PeDebugInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub macho_uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub go_summary: Option<GoRuntimeSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rust_summary: Option<RustRuntimeSummary>,
}

/// Pure-Rust IEEE 802.3 CRC-32 (`0xedb8_8320`).
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 0xf)] as char);
    }
    out
}

fn read_u16_end(r: Reader<'_>, off: usize, le: bool) -> Option<u16> {
    if le { r.u16_le(off) } else { r.u16_be(off) }
}

fn read_u32_end(r: Reader<'_>, off: usize, le: bool) -> Option<u32> {
    if le { r.u32_le(off) } else { r.u32_be(off) }
}

fn read_u64_end(r: Reader<'_>, off: usize, le: bool) -> Option<u64> {
    if le { r.u64_le(off) } else { r.u64_be(off) }
}

/// Verify a caller-supplied separate debug file against an image's `.gnu_debuglink` CRC32
/// and/or `NT_GNU_BUILD_ID`.
pub fn verify_debug_candidate(link: &ElfDebugLink, candidate: &[u8]) -> DebugCandidateCheck {
    let cand_crc = format!("{:08x}", crc32_ieee(candidate));
    let cand_bid = extract_elf_build_id(candidate);

    let mut checks = 0u32;
    let mut mismatches = Vec::new();
    let mut matches = Vec::new();

    if let Some(expected_crc) = &link.debuglink_crc32 {
        checks += 1;
        if expected_crc.eq_ignore_ascii_case(&cand_crc) {
            matches.push(format!("CRC32 matches ({cand_crc})"));
        } else {
            mismatches.push(format!("CRC32 mismatch: expected {expected_crc}, got {cand_crc}"));
        }
    }
    if let Some(expected_bid) = &link.build_id
        && let Some(actual_bid) = &cand_bid
    {
        checks += 1;
        if expected_bid.eq_ignore_ascii_case(actual_bid) {
            matches.push(format!("build-id matches ({actual_bid})"));
        } else {
            mismatches.push(format!("build-id mismatch: expected {expected_bid}, got {actual_bid}"));
        }
    }

    if !mismatches.is_empty() {
        DebugCandidateCheck { verdict: "does_not_match", candidate_crc32: Some(cand_crc), candidate_build_id: cand_bid, details: mismatches.join("; ") }
    } else if checks > 0 {
        DebugCandidateCheck { verdict: "matches", candidate_crc32: Some(cand_crc), candidate_build_id: cand_bid, details: matches.join("; ") }
    } else {
        DebugCandidateCheck {
            verdict: "cannot_verify",
            candidate_crc32: Some(cand_crc),
            candidate_build_id: cand_bid,
            details: "target has no .gnu_debuglink CRC32 or comparable GNU build-id".into(),
        }
    }
}

pub fn inspect(data: &[u8], opts: &UnwindDebugOptions) -> Result<UnwindDebugReport, FormatError> {
    let r = Reader::new(data);
    let be32 = r.u32_be(0);
    let (slice, slice_offset, arch_label): (&[u8], u64, Option<String>) = if matches!(be32, Some(0xcafe_babe | 0xcafe_babf))
        && let Ok(fat) = macho::fat_slices(data)
    {
        let chosen = if let Some(wanted) = opts.architecture.as_deref() {
            fat.iter().find(|s| s.arch.eq_ignore_ascii_case(wanted)).ok_or_else(|| {
                let avail = fat.iter().map(|s| s.arch.as_str()).collect::<Vec<_>>().join(", ");
                FormatError::Unsupported(format!("architecture {wanted:?} not in universal Mach-O (available: {avail})"))
            })?
        } else if fat.len() == 1 {
            fat.first().ok_or_else(|| FormatError::Malformed("empty universal Mach-O".into()))?
        } else {
            let avail = fat.iter().map(|s| s.arch.as_str()).collect::<Vec<_>>().join(", ");
            return Err(FormatError::Unsupported(format!("universal Mach-O requires architecture parameter (available: {avail})")));
        };
        let st = usize::try_from(chosen.offset).map_err(|_| FormatError::Malformed("slice offset overflow".into()))?;
        let sz = usize::try_from(chosen.size).map_err(|_| FormatError::Malformed("slice size overflow".into()))?;
        (r.slice(st, sz).ok_or_else(|| FormatError::Truncated("universal Mach-O slice".into()))?, chosen.offset, Some(chosen.arch.clone()))
    } else {
        (data, 0, opts.architecture.clone())
    };

    let limit = opts.limit.clamp(1, 5000);
    let is_elf = slice.starts_with(b"\x7fELF");
    let is_pe = craft_pe::has_pe_header(slice);
    let is_macho = matches!(Reader::new(slice).u32_be(0), Some(0xfeed_face | 0xfeed_facf | 0xcefa_edfe | 0xcffa_edfe));
    if !is_elf && !is_pe && !is_macho {
        return Err(FormatError::Unsupported("expected an ELF, PE, or Mach-O file".into()));
    }

    let container = if is_elf {
        "elf"
    } else if is_pe {
        "pe"
    } else {
        "macho"
    }
    .to_string();

    let pe_unwind = is_pe.then(|| inspect_pe_unwind(slice, opts.max_entries, opts.offset, limit));
    let elf_unwind = is_elf.then(|| inspect_elf_unwind(slice, opts.max_entries, opts.offset, limit));
    let macho_unwind = is_macho.then(|| inspect_macho_unwind(slice, opts.max_entries, opts.offset, limit));
    let dwarf = Some(inspect_dwarf_units(slice, is_elf, opts.max_decompressed_bytes, opts.offset, limit));
    let elf_debug_link = is_elf.then(|| inspect_elf_debug_link(slice));
    let pe_debug_info = is_pe.then(|| inspect_pe_debug_info(slice)).flatten();
    let macho_uuid = is_macho.then(|| inspect_macho_uuid(slice)).flatten();

    let go_summary = go::inspect(slice, None).ok().filter(|g| g.is_go).map(|g| GoRuntimeSummary {
        go_version: g.buildinfo.as_ref().and_then(|b| b.go_version.clone()),
        main_module: g.buildinfo.as_ref().and_then(|b| b.main.as_ref().map(|m| m.path.clone())),
        pclntab_layout: g.pclntab.as_ref().map(|t| t.layout.to_string()),
        function_count: g.pclntab.as_ref().map(|t| t.functions.len()).unwrap_or(0),
    });

    let parsed = parse_binary(slice).ok();
    let rust_r = rust_bin::inspect(slice, parsed.as_ref());
    let rust_summary = rust_r.is_rust.then(|| RustRuntimeSummary {
        strength: rust_r.strength,
        rustc_version: rust_r.rustc_versions.first().map(|v| v.value.clone()),
        crate_count: rust_r.crates.len(),
        auditable_package_count: rust_r.auditable.as_ref().map(|a| a.packages.len()),
    });

    Ok(UnwindDebugReport {
        container,
        architecture: arch_label.or_else(|| parsed.as_ref().map(|b| b.arch_name.clone())),
        slice_offset,
        pe_unwind,
        elf_unwind,
        macho_unwind,
        dwarf,
        elf_debug_link,
        pe_debug_info,
        macho_uuid,
        go_summary,
        rust_summary,
    })
}

// ---------------------------------------------------------------------------------------------
// PE .pdata unwind ranges

fn read_unwind_chain(data: &[u8], h: &pe::PeHeaders, unwind_rva: u32) -> (bool, Option<u64>, Option<u64>, bool, bool) {
    let r = Reader::new(data);
    let Some(off) = h.rva_to_offset(unwind_rva & !1) else {
        return (false, None, None, false, false);
    };
    let Some(b0) = r.u8(off) else {
        return (false, None, None, false, false);
    };
    let flags = b0 >> 3;
    let has_eh = (flags & 0x1) != 0;
    let has_th = (flags & 0x2) != 0;
    if (flags & 0x4) == 0 {
        return (false, None, None, has_eh, has_th);
    }

    let mut parent_begin = None;
    let mut primary_begin = None;
    let mut cur_rva = unwind_rva & !1;
    let mut seen = BTreeSet::new();
    for depth in 0..MAX_CHAIN_DEPTH {
        if !seen.insert(cur_rva) {
            break;
        }
        let Some(cur_off) = h.rva_to_offset(cur_rva) else { break };
        let (Some(cb0), Some(count_codes)) = (r.u8(cur_off), r.u8(cur_off + 2)) else { break };
        let cflags = cb0 >> 3;
        if (cflags & 0x4) == 0 {
            break;
        }
        let aligned_codes = (usize::from(count_codes) + 1) & !1;
        let Some(chain_off) = cur_off.checked_add(4 + aligned_codes * 2) else { break };
        let (Some(pb), Some(pu)) = (r.u32_le(chain_off), r.u32_le(chain_off + 8)) else { break };
        let pb64 = u64::from(pb);
        if depth == 0 {
            parent_begin = Some(pb64);
        }
        primary_begin = Some(pb64);
        cur_rva = pu & !1;
    }
    (true, parent_begin, primary_begin, has_eh, has_th)
}

fn inspect_pe_unwind(data: &[u8], max_entries: usize, offset: usize, limit: usize) -> PeUnwindReport {
    let mut warnings = Vec::new();
    let Ok(h) = pe::headers(data) else {
        return PeUnwindReport {
            present: false,
            unsupported_machine: None,
            total_entries: 0,
            primary_count: 0,
            chained_count: 0,
            malformed_or_unsorted_count: 0,
            offset,
            limit,
            entries: Vec::new(),
            warnings: vec!["could not parse PE headers".into()],
        };
    };
    if h.machine != 0x8664 {
        return PeUnwindReport {
            present: false,
            unsupported_machine: Some(format!("{:#x}", h.machine)),
            total_entries: 0,
            primary_count: 0,
            chained_count: 0,
            malformed_or_unsorted_count: 0,
            offset,
            limit,
            entries: Vec::new(),
            warnings: vec!["PE .pdata RUNTIME_FUNCTION decoding applies to x64 (0x8664)".into()],
        };
    }
    let Some(&(dir_rva, dir_size)) = h.data_dirs.get(3) else {
        return PeUnwindReport {
            present: false,
            unsupported_machine: None,
            total_entries: 0,
            primary_count: 0,
            chained_count: 0,
            malformed_or_unsorted_count: 0,
            offset,
            limit,
            entries: Vec::new(),
            warnings,
        };
    };
    if dir_rva == 0 || dir_size == 0 {
        return PeUnwindReport {
            present: false,
            unsupported_machine: None,
            total_entries: 0,
            primary_count: 0,
            chained_count: 0,
            malformed_or_unsorted_count: 0,
            offset,
            limit,
            entries: Vec::new(),
            warnings,
        };
    }
    if dir_size % 12 != 0 {
        warnings.push(format!("exception directory size ({dir_size}) is not a multiple of 12 bytes"));
    }
    let Some(base_off) = h.rva_to_offset(dir_rva) else {
        warnings.push("exception directory RVA could not be mapped to a file offset".into());
        return PeUnwindReport {
            present: true,
            unsupported_machine: None,
            total_entries: 0,
            primary_count: 0,
            chained_count: 0,
            malformed_or_unsorted_count: 0,
            offset,
            limit,
            entries: Vec::new(),
            warnings,
        };
    };
    let total_raw = (dir_size as usize) / 12;
    let total_entries = total_raw.min(max_entries);
    if total_raw > max_entries {
        warnings.push(format!("exception directory has {total_raw} entries; capped at {max_entries}"));
    }

    let r = Reader::new(data);
    let mut primary_count = 0usize;
    let mut chained_count = 0usize;
    let mut malformed = 0usize;
    let mut prev_begin = 0u32;
    let mut page = Vec::new();

    for i in 0..total_entries {
        let Some(eo) = base_off.checked_add(i * 12) else {
            malformed += 1;
            break;
        };
        let (Some(begin_rva), Some(end_rva), Some(unwind_rva)) = (r.u32_le(eo), r.u32_le(eo + 4), r.u32_le(eo + 8)) else {
            malformed += 1;
            break;
        };
        if end_rva <= begin_rva || (i > 0 && begin_rva < prev_begin) {
            malformed += 1;
        }
        prev_begin = begin_rva;
        let (is_chained, parent_begin_rva, primary_begin_rva, has_eh, has_th) = read_unwind_chain(data, &h, unwind_rva);
        if is_chained {
            chained_count += 1;
        } else {
            primary_count += 1;
        }
        if i >= offset && page.len() < limit {
            page.push(PeUnwindEntry {
                index: i,
                begin_rva: u64::from(begin_rva),
                end_rva: u64::from(end_rva),
                va_start: h.image_base.saturating_add(u64::from(begin_rva)),
                va_end: h.image_base.saturating_add(u64::from(end_rva)),
                code_size: u64::from(end_rva.saturating_sub(begin_rva)),
                unwind_info_rva: u64::from(unwind_rva),
                is_chained,
                parent_begin_rva,
                primary_begin_rva,
                has_exception_handler: has_eh,
                has_termination_handler: has_th,
            });
        }
    }

    PeUnwindReport {
        present: true,
        unsupported_machine: None,
        total_entries,
        primary_count,
        chained_count,
        malformed_or_unsorted_count: malformed,
        offset,
        limit,
        entries: page,
        warnings,
    }
}

// ---------------------------------------------------------------------------------------------
// ELF .eh_frame unwind ranges

#[derive(Default, Clone, Copy)]
struct CieInfo {
    fde_encoding: u8,
    lsda_encoding: Option<u8>,
    signal_frame: bool,
}

fn decode_eh_ptr(r: Reader<'_>, off: usize, enc: u8, is64: bool, le: bool, pc_base: u64) -> Option<(u64, usize)> {
    if enc == 0xff {
        return Some((0, 0)); // DW_EH_PE_omit
    }
    let fmt = enc & 0x0f;
    let app = enc & 0x70;
    let (raw_signed, consumed): (i128, usize) = match fmt {
        // absptr
        0x00 => {
            if is64 {
                (i128::from(read_u64_end(r, off, le)?), 8)
            } else {
                (i128::from(read_u32_end(r, off, le)?), 4)
            }
        }
        0x01 => {
            let (v, n) = r.uleb128(off)?;
            (i128::from(v), n)
        }
        0x02 => (i128::from(read_u16_end(r, off, le)?), 2),
        0x03 => (i128::from(read_u32_end(r, off, le)?), 4),
        0x04 => (i128::from(read_u64_end(r, off, le)?), 8),
        0x09 => {
            let (v, n) = r.sleb128(off)?;
            (i128::from(v), n)
        }
        0x0a => (i128::from(read_u16_end(r, off, le)? as i16), 2),
        0x0b => (i128::from(read_u32_end(r, off, le)? as i32), 4),
        0x0c => (i128::from(read_u64_end(r, off, le)? as i64), 8),
        _ => return None,
    };
    let val = match app {
        0x00 => raw_signed as u64,
        // DW_EH_PE_pcrel
        0x10 => (i128::from(pc_base).wrapping_add(raw_signed)) as u64,
        _ => raw_signed as u64,
    };
    Some((val, consumed))
}

fn inspect_elf_unwind(data: &[u8], max_entries: usize, offset: usize, limit: usize) -> ElfUnwindReport {
    let mut warnings = Vec::new();
    let r_hdr = Reader::new(data);
    let is64 = r_hdr.u8(4) == Some(2);
    let le = r_hdr.u8(5) == Some(1);
    let Ok(obj) = object::File::parse(data) else {
        return ElfUnwindReport {
            eh_frame_present: false,
            eh_frame_size: 0,
            eh_frame_hdr_present: false,
            eh_frame_hdr_size: 0,
            cie_count: 0,
            fde_count: 0,
            offset,
            limit,
            ranges: Vec::new(),
            warnings: vec!["could not parse ELF sections".into()],
        };
    };

    let hdr_sec = obj.section_by_name(".eh_frame_hdr");
    let eh_frame_hdr_present = hdr_sec.is_some();
    let eh_frame_hdr_size = hdr_sec.map(|s| s.size()).unwrap_or(0);

    let Some(eh_sec) = obj.section_by_name(".eh_frame") else {
        return ElfUnwindReport {
            eh_frame_present: false,
            eh_frame_size: 0,
            eh_frame_hdr_present,
            eh_frame_hdr_size,
            cie_count: 0,
            fde_count: 0,
            offset,
            limit,
            ranges: Vec::new(),
            warnings,
        };
    };
    let sec_va = eh_sec.address();
    let Ok(eh_bytes) = eh_sec.data() else {
        return ElfUnwindReport {
            eh_frame_present: true,
            eh_frame_size: eh_sec.size(),
            eh_frame_hdr_present,
            eh_frame_hdr_size,
            cie_count: 0,
            fde_count: 0,
            offset,
            limit,
            ranges: Vec::new(),
            warnings: vec![".eh_frame bytes could not be read".into()],
        };
    };

    let r = Reader::new(eh_bytes);
    let mut pos = 0usize;
    let mut cies: BTreeMap<usize, CieInfo> = BTreeMap::new();
    let mut cie_count = 0usize;
    let mut fde_count = 0usize;
    let mut page = Vec::new();

    while pos.checked_add(4).is_some_and(|e| e <= eh_bytes.len()) && fde_count < max_entries {
        let rec_start = pos;
        let Some(len32) = read_u32_end(r, pos, le) else { break };
        if len32 == 0 {
            break; // zero terminator
        }
        let (body_off, body_len) = if len32 == 0xffff_ffff {
            let Some(len64) = read_u64_end(r, pos + 4, le).and_then(|v| usize::try_from(v).ok()) else {
                warnings.push("truncated 64-bit .eh_frame length".into());
                break;
            };
            (pos + 12, len64)
        } else {
            (pos + 4, len32 as usize)
        };
        let Some(rec_end) = body_off.checked_add(body_len).filter(|&e| e <= eh_bytes.len()) else {
            warnings.push(".eh_frame record extends past section end".into());
            break;
        };
        if body_len < 4 {
            warnings.push(".eh_frame record shorter than CIE pointer".into());
            break;
        }
        let Some(cie_id) = read_u32_end(r, body_off, le) else { break };
        if cie_id == 0 {
            // CIE
            cie_count += 1;
            if let Some(cie) = parse_cie(r, body_off + 4, rec_end, is64, le, sec_va) {
                cies.insert(rec_start, cie);
            }
        } else if let Some(cie_off) = body_off.checked_sub(cie_id as usize)
            && let Some(cie) = cies.get(&cie_off)
        {
            let fde_pos = body_off + 4;
            let pc_base = sec_va.saturating_add(fde_pos as u64);
            if let Some((start_va, n1)) = decode_eh_ptr(r, fde_pos, cie.fde_encoding, is64, le, pc_base) {
                let len_enc = cie.fde_encoding & 0x0f; // range has no pcrel application
                if let Some((size, n2)) = decode_eh_ptr(r, fde_pos + n1, len_enc, is64, le, 0) {
                    let mut lsda_va = None;
                    if let Some(lsda_enc) = cie.lsda_encoding
                        && fde_pos + n1 + n2 < rec_end
                        && let Some((aug_len, na)) = r.uleb128(fde_pos + n1 + n2)
                    {
                        let lp = fde_pos + n1 + n2 + na;
                        if aug_len > 0 && lp < rec_end {
                            let lpc = sec_va.saturating_add(lp as u64);
                            if let Some((lv, _)) = decode_eh_ptr(r, lp, lsda_enc, is64, le, lpc)
                                && lv != 0
                            {
                                lsda_va = Some(lv);
                            }
                        }
                    }
                    if fde_count >= offset && page.len() < limit {
                        page.push(ElfFdeRange {
                            index: fde_count,
                            start_va,
                            end_va: start_va.saturating_add(size),
                            size,
                            lsda_va,
                            signal_frame: cie.signal_frame,
                        });
                    }
                    fde_count += 1;
                }
            }
        }
        pos = rec_end;
    }

    ElfUnwindReport {
        eh_frame_present: true,
        eh_frame_size: eh_sec.size(),
        eh_frame_hdr_present,
        eh_frame_hdr_size,
        cie_count,
        fde_count,
        offset,
        limit,
        ranges: page,
        warnings,
    }
}

fn parse_cie(r: Reader<'_>, start: usize, end: usize, is64: bool, le: bool, sec_va: u64) -> Option<CieInfo> {
    let version = r.u8(start)?;
    if !matches!(version, 1 | 3 | 4) {
        return None;
    }
    let aug_raw_len = r.cstr_with_raw_len(start + 1, end.saturating_sub(start + 1))?;
    let aug = aug_raw_len.0;
    let mut p = start + 1 + aug_raw_len.1 + 1;
    if p > end {
        return None;
    }
    if aug.starts_with("eh") {
        p = p.checked_add(if is64 { 8 } else { 4 })?;
    }
    // code_alignment_factor (uleb128) & data_alignment_factor (sleb128)
    let (_, n_code) = r.uleb128(p)?;
    p = p.checked_add(n_code)?;
    let (_, n_data) = r.sleb128(p)?;
    p = p.checked_add(n_data)?;
    // return_address_register
    if version == 1 {
        p = p.checked_add(1)?;
    } else {
        let (_, n_ra) = r.uleb128(p)?;
        p = p.checked_add(n_ra)?;
    }

    let mut info = CieInfo { fde_encoding: 0x00, lsda_encoding: None, signal_frame: false };
    if let Some(rest) = aug.strip_prefix('z') {
        let (aug_len, n_al) = r.uleb128(p)?;
        p = p.checked_add(n_al)?;
        let aug_end = p.checked_add(usize::try_from(aug_len).ok()?)?.min(end);
        for ch in rest.chars() {
            if p > aug_end {
                break;
            }
            match ch {
                'L' => {
                    info.lsda_encoding = r.u8(p);
                    p += 1;
                }
                'P' => {
                    let penc = r.u8(p)?;
                    p += 1;
                    let (_, n) = decode_eh_ptr(r, p, penc, is64, le, sec_va.saturating_add(p as u64))?;
                    p += n;
                }
                'R' => {
                    info.fde_encoding = r.u8(p)?;
                    p += 1;
                }
                'S' => {
                    info.signal_frame = true;
                }
                _ => break,
            }
        }
    }
    Some(info)
}

// ---------------------------------------------------------------------------------------------
// Mach-O LC_FUNCTION_STARTS & LC_DATA_IN_CODE

fn dice_kind_name(k: u16) -> &'static str {
    match k {
        1 => "data",
        2 => "jump_table_8",
        3 => "jump_table_16",
        4 => "jump_table_32",
        5 => "abs_jump_table_32",
        _ => "unknown",
    }
}

fn inspect_macho_unwind(data: &[u8], max_entries: usize, offset: usize, limit: usize) -> MachoUnwindReport {
    let r = Reader::new(data);
    let magic_be = r.u32_be(0).unwrap_or(0);
    let (is64, le) = match magic_be {
        0xcffa_edfe => (true, true),
        0xcefa_edfe => (false, true),
        0xfeed_facf => (true, false),
        0xfeed_face => (false, false),
        _ => {
            return MachoUnwindReport {
                function_starts_present: false,
                function_start_count: 0,
                data_in_code_present: false,
                data_in_code_count: 0,
                offset,
                limit,
                function_starts: Vec::new(),
                data_in_code: Vec::new(),
                warnings: vec!["not a valid thin Mach-O header".into()],
            };
        }
    };
    let ncmds = read_u32_end(r, 16, le).unwrap_or(0) as usize;
    let sizeofcmds = read_u32_end(r, 20, le).unwrap_or(0) as usize;
    let mut pos = if is64 { 32usize } else { 28usize };
    let cmd_end = pos.saturating_add(sizeofcmds).min(data.len());
    let mut text_vmaddr = 0u64;
    let mut fstarts_cmd: Option<(usize, usize)> = None;
    let mut dice_cmd: Option<(usize, usize)> = None;
    let mut warnings = Vec::new();

    for _ in 0..ncmds.min(MAX_LOAD_CMDS) {
        let (Some(cmd), Some(cmdsize)) = (read_u32_end(r, pos, le), read_u32_end(r, pos + 4, le)) else { break };
        let cmdsize = cmdsize as usize;
        if cmdsize < 8 || pos.checked_add(cmdsize).is_none_or(|e| e > cmd_end) {
            break;
        }
        match cmd {
            0x1 | 0x19 => {
                if let Some(nb) = r.slice(pos + 8, 16)
                    && nb.starts_with(b"__TEXT\0")
                {
                    text_vmaddr = if cmd == 0x19 { read_u64_end(r, pos + 24, le).unwrap_or(0) } else { u64::from(read_u32_end(r, pos + 24, le).unwrap_or(0)) };
                }
            }
            // LC_FUNCTION_STARTS
            0x26 => {
                if let (Some(off), Some(sz)) = (read_u32_end(r, pos + 8, le), read_u32_end(r, pos + 12, le)) {
                    if fstarts_cmd.is_some() {
                        warnings.push("duplicate LC_FUNCTION_STARTS load command".into());
                    }
                    fstarts_cmd = Some((off as usize, sz as usize));
                }
            }
            // LC_DATA_IN_CODE
            0x29 => {
                if let (Some(off), Some(sz)) = (read_u32_end(r, pos + 8, le), read_u32_end(r, pos + 12, le)) {
                    dice_cmd = Some((off as usize, sz as usize));
                }
            }
            _ => {}
        }
        pos += cmdsize;
    }

    let mut all_starts = Vec::new();
    if let Some((off, sz)) = fstarts_cmd {
        if let Some(bytes) = r.slice(off, sz) {
            let br = Reader::new(bytes);
            let mut p = 0usize;
            let mut addr = text_vmaddr;
            while p < bytes.len() && all_starts.len() < max_entries {
                let Some((delta, n)) = br.uleb128(p) else {
                    warnings.push("truncated ULEB128 in LC_FUNCTION_STARTS".into());
                    break;
                };
                p += n;
                if delta == 0 {
                    break;
                }
                addr = addr.saturating_add(delta);
                all_starts.push(addr);
            }
        } else {
            warnings.push("LC_FUNCTION_STARTS range extends past end of file".into());
        }
    }

    let mut all_dice = Vec::new();
    if let Some((off, sz)) = dice_cmd {
        if let Some(bytes) = r.slice(off, sz) {
            let dr = Reader::new(bytes);
            let count = (bytes.len() / 8).min(max_entries);
            for i in 0..count {
                let eo = i * 8;
                let (Some(doff), Some(dlen), Some(dkind)) = (read_u32_end(dr, eo, le), read_u16_end(dr, eo + 4, le), read_u16_end(dr, eo + 6, le)) else {
                    break;
                };
                let entry_va = text_vmaddr.saturating_add(u64::from(doff));
                let idx = all_starts.partition_point(|&a| a <= entry_va);
                let owning_function_va = (idx > 0).then(|| all_starts.get(idx - 1).copied()).flatten();
                all_dice.push(DataInCodeEntry { offset: doff, length: dlen, kind: dice_kind_name(dkind), owning_function_va });
            }
        } else {
            warnings.push("LC_DATA_IN_CODE range extends past end of file".into());
        }
    }

    let function_start_count = all_starts.len();
    let data_in_code_count = all_dice.len();
    let function_starts = all_starts.into_iter().skip(offset).take(limit).collect();
    let data_in_code = all_dice.into_iter().skip(offset).take(limit).collect();

    MachoUnwindReport {
        function_starts_present: fstarts_cmd.is_some(),
        function_start_count,
        data_in_code_present: dice_cmd.is_some(),
        data_in_code_count,
        offset,
        limit,
        function_starts,
        data_in_code,
        warnings,
    }
}

// ---------------------------------------------------------------------------------------------
// DWARF v2–v5 compile-unit summary

fn dwarf_section_bytes(
    obj: &object::File<'_>,
    name: &str,
    is_elf: bool,
    le: bool,
    is_elf64: bool,
    budget: &mut usize,
    warnings: &mut Vec<String>,
) -> Option<Vec<u8>> {
    let macho_name = name.strip_prefix('.').map(|n| format!("__{n}"));
    let sec = obj.section_by_name(name).or_else(|| {
        macho_name.as_deref().and_then(|mn| {
            let trimmed = mn.get(..mn.len().min(16)).unwrap_or(mn);
            obj.section_by_name(trimmed)
        })
    });
    if let Some(s) = sec {
        let raw = s.data().ok()?;
        // Check ELF SHF_COMPRESSED (0x800) flag.
        if is_elf
            && let object::SectionFlags::Elf { sh_flags } = s.flags()
            && (sh_flags & 0x800) != 0
        {
            return decompress_elf_shf_compressed(raw, le, is_elf64, budget, name, warnings);
        }
        if raw.len() > *budget {
            warnings.push(format!("{name} exceeds remaining decompressed byte budget"));
            return None;
        }
        *budget = budget.saturating_sub(raw.len());
        return Some(raw.to_vec());
    }
    // Check legacy GNU .zdebug_* format.
    let zname = name.strip_prefix('.').map(|n| format!(".z{n}"));
    if let Some(zn) = zname
        && let Some(zs) = obj.section_by_name(&zn)
    {
        let raw = zs.data().ok()?;
        if raw.starts_with(b"ZLIB")
            && let Some(orig_sz) = Reader::new(raw).u64_be(4).and_then(|v| usize::try_from(v).ok())
        {
            let cap = orig_sz.min(*budget);
            let payload = raw.get(12..)?;
            match miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(payload, cap) {
                Ok(dec) => {
                    *budget = budget.saturating_sub(dec.len());
                    return Some(dec);
                }
                Err(_) => {
                    warnings.push(format!("failed to decompress {zn}"));
                    return None;
                }
            }
        }
    }
    None
}

fn decompress_elf_shf_compressed(raw: &[u8], le: bool, is_elf64: bool, budget: &mut usize, name: &str, warnings: &mut Vec<String>) -> Option<Vec<u8>> {
    let r = Reader::new(raw);
    let ch_type = read_u32_end(r, 0, le)?;
    // Use container ELF class (Elf64_Chdr = 24 bytes vs Elf32_Chdr = 12 bytes).
    let (ch_size, payload) = if is_elf64 {
        (usize::try_from(read_u64_end(r, 8, le)?).ok()?, raw.get(24..)?)
    } else {
        (usize::try_from(read_u32_end(r, 4, le)?).ok()?, raw.get(12..)?)
    };
    let cap = ch_size.min(*budget);
    match ch_type {
        // ELFCOMPRESS_ZLIB
        1 => match miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(payload, cap) {
            Ok(dec) => {
                *budget = budget.saturating_sub(dec.len());
                Some(dec)
            }
            Err(_) => {
                warnings.push(format!("zlib decompression failed for {name}"));
                None
            }
        },
        // ELFCOMPRESS_ZSTD
        2 => match crate::decompress::zstd(payload, cap as u64) {
            Ok(dec) => {
                *budget = budget.saturating_sub(dec.len());
                Some(dec)
            }
            Err(_) => {
                warnings.push(format!("zstd decompression failed for {name}"));
                None
            }
        },
        other => {
            warnings.push(format!("unsupported ELF compression type {other} on {name}"));
            None
        }
    }
}

fn dwarf_lang_name(code: u64) -> String {
    match code {
        0x0001 => "C89",
        0x0002 => "C",
        0x0004 => "C++",
        0x000c => "C99",
        0x0013 => "D",
        0x0016 => "Go",
        0x0018 => "Haskell",
        0x001a => "C++11",
        0x001b => "OCaml",
        0x001c => "Rust",
        0x001d => "C11",
        0x001e => "Swift",
        0x0021 => "C++14",
        0x0022 => "Fortran03",
        0x0023 => "Fortran08",
        0x002a => "C++17",
        0x002b => "C++20",
        0x002c => "C17",
        0x002d => "Fortran18",
        0x0037 => "Zig",
        _ => return format!("DW_LANG_{code:#x}"),
    }
    .into()
}

#[derive(Clone, Copy)]
struct AbbrevAttr {
    attr: u64,
    form: u64,
    implicit_const: Option<i64>,
}

fn read_abbrev_table(abbrev: &[u8], table_off: usize, ops_left: &mut usize) -> BTreeMap<u64, Vec<AbbrevAttr>> {
    let mut table = BTreeMap::new();
    let r = Reader::new(abbrev);
    let mut p = table_off;
    for _ in 0..8192 {
        if *ops_left == 0 {
            break;
        }
        let Some((code, nc)) = r.uleb128(p) else { break };
        p += nc;
        if code == 0 {
            break;
        }
        let Some((_tag, nt)) = r.uleb128(p) else { break };
        p += nt;
        if r.u8(p).is_none() {
            break;
        }
        p += 1;
        let mut attrs = Vec::new();
        for _ in 0..512 {
            if *ops_left == 0 {
                break;
            }
            *ops_left -= 1;
            let Some((attr, na)) = r.uleb128(p) else { return table };
            p += na;
            let Some((form, nf)) = r.uleb128(p) else { return table };
            p += nf;
            if attr == 0 && form == 0 {
                break;
            }
            // CRITICAL (DWARF v5): DW_FORM_implicit_const (0x21) carries its sleb128 value in .debug_abbrev!
            let implicit_const = if form == 0x21 {
                let Some((v, nv)) = r.sleb128(p) else { return table };
                p += nv;
                Some(v)
            } else {
                None
            };
            attrs.push(AbbrevAttr { attr, form, implicit_const });
        }
        table.insert(code, attrs);
    }
    table
}

enum RawAttrVal {
    Str(String),
    Strp(usize),
    LineStrp(usize),
    Strx(usize),
    Uint(u64),
}

fn skip_and_read_form(r: Reader<'_>, pos: usize, attr: AbbrevAttr, is64: bool, addr_size: u8, le: bool, end: usize) -> Option<(Option<RawAttrVal>, usize)> {
    let form = attr.form;
    let implicit_const = attr.implicit_const;
    let off_sz = if is64 { 8usize } else { 4usize };
    let read_off = |p: usize| -> Option<usize> {
        if is64 { read_u64_end(r, p, le).and_then(|v| usize::try_from(v).ok()) } else { read_u32_end(r, p, le).map(|v| v as usize) }
    };
    let res = match form {
        0x01 => (None, usize::from(addr_size)),                                        // addr
        0x03 => (read_u16_end(r, pos, le).map(|n| RawAttrVal::Uint(u64::from(n))), 2), // block2 (skip below)
        0x05 => (None, 2),                                                             // data2
        0x06 => (None, 4),                                                             // data4
        0x07 => (None, 8),                                                             // data8
        0x08 => {
            let (s, raw_len) = r.cstr_with_raw_len(pos, end.saturating_sub(pos))?;
            let n = raw_len + 1;
            return Some((Some(RawAttrVal::Str(s)), n));
        }
        0x09 => {
            let (len, n) = r.uleb128(pos)?;
            return Some((None, n.checked_add(usize::try_from(len).ok()?)?));
        }
        0x0a => {
            let len = usize::from(r.u8(pos)?);
            return Some((None, 1 + len));
        }
        0x0b => (Some(RawAttrVal::Uint(u64::from(r.u8(pos)?))), 1), // data1
        0x0c => (Some(RawAttrVal::Uint(u64::from(r.u8(pos)?))), 1), // flag
        0x0d => {
            let (v, n) = r.sleb128(pos)?;
            return Some((Some(RawAttrVal::Uint(v as u64)), n));
        }
        0x0e => (Some(RawAttrVal::Strp(read_off(pos)?)), off_sz), // strp
        0x0f => {
            let (v, n) = r.uleb128(pos)?;
            return Some((Some(RawAttrVal::Uint(v)), n));
        }
        0x10 => (None, off_sz), // ref_addr
        0x11 => (None, 1),      // ref1
        0x12 => (None, 2),      // ref2
        0x13 => (None, 4),      // ref4
        0x14 => (None, 8),      // ref8
        0x15 => {
            let (_, n) = r.uleb128(pos)?;
            return Some((None, n));
        }
        0x17 => (Some(RawAttrVal::Uint(read_off(pos)? as u64)), off_sz), // sec_offset
        0x18 => {
            let (len, n) = r.uleb128(pos)?;
            return Some((None, n.checked_add(usize::try_from(len).ok()?)?));
        }
        0x19 => (Some(RawAttrVal::Uint(1)), 0),                                          // flag_present
        0x1a => (Some(RawAttrVal::Strx(r.uleb128(pos)?.0 as usize)), r.uleb128(pos)?.1), // strx
        0x1b => {
            let (_, n) = r.uleb128(pos)?;
            return Some((None, n));
        }
        0x1f => (Some(RawAttrVal::LineStrp(read_off(pos)?)), off_sz),    // line_strp
        0x21 => (implicit_const.map(|v| RawAttrVal::Uint(v as u64)), 0), // implicit_const
        0x22 => {
            let (_, n) = r.uleb128(pos)?;
            return Some((None, n));
        }
        0x23 => (Some(RawAttrVal::Uint(read_off(pos)? as u64)), off_sz), // rnglistx/str_offsets_base
        0x25 => (Some(RawAttrVal::Strx(usize::from(r.u8(pos)?))), 1),    // strx1
        0x26 => (Some(RawAttrVal::Strx(usize::from(read_u16_end(r, pos, le)?))), 2), // strx2
        0x27 => {
            let b0 = usize::from(r.u8(pos)?);
            let b1 = usize::from(r.u8(pos + 1)?);
            let b2 = usize::from(r.u8(pos + 2)?);
            let val = if le { b0 | (b1 << 8) | (b2 << 16) } else { (b0 << 16) | (b1 << 8) | b2 };
            (Some(RawAttrVal::Strx(val)), 3)
        } // strx3
        0x28 => (Some(RawAttrVal::Strx(usize::try_from(read_u32_end(r, pos, le)?).ok()?)), 4), // strx4
        _ => return None,
    };
    if form == 0x03 {
        let len = usize::from(read_u16_end(r, pos, le)?);
        return Some((None, 2 + len));
    }
    if form == 0x05 {
        return Some((Some(RawAttrVal::Uint(u64::from(read_u16_end(r, pos, le)?))), 2));
    }
    if form == 0x06 {
        return Some((Some(RawAttrVal::Uint(u64::from(read_u32_end(r, pos, le)?))), 4));
    }
    if form == 0x07 {
        return Some((Some(RawAttrVal::Uint(read_u64_end(r, pos, le)?)), 8));
    }
    Some(res)
}

fn inspect_dwarf_units(data: &[u8], is_elf: bool, max_decompressed: usize, offset: usize, limit: usize) -> DwarfSummaryReport {
    let mut warnings = Vec::new();
    let Ok(obj) = object::File::parse(data) else {
        return DwarfSummaryReport {
            present: false,
            unit_count: 0,
            producers: Vec::new(),
            languages: Vec::new(),
            offset,
            limit,
            units: Vec::new(),
            partial_coverage: false,
            warnings: vec!["could not parse object sections for DWARF".into()],
        };
    };
    let le = obj.is_little_endian();
    let is_elf64 = obj.is_64();

    let mut budget = max_decompressed;
    let Some(debug_info) = dwarf_section_bytes(&obj, ".debug_info", is_elf, le, is_elf64, &mut budget, &mut warnings) else {
        return DwarfSummaryReport {
            present: false,
            unit_count: 0,
            producers: Vec::new(),
            languages: Vec::new(),
            offset,
            limit,
            units: Vec::new(),
            partial_coverage: false,
            warnings,
        };
    };
    let debug_abbrev = dwarf_section_bytes(&obj, ".debug_abbrev", is_elf, le, is_elf64, &mut budget, &mut warnings).unwrap_or_default();
    let debug_str = dwarf_section_bytes(&obj, ".debug_str", is_elf, le, is_elf64, &mut budget, &mut warnings).unwrap_or_default();
    let debug_line_str = dwarf_section_bytes(&obj, ".debug_line_str", is_elf, le, is_elf64, &mut budget, &mut warnings).unwrap_or_default();
    let debug_str_offsets = dwarf_section_bytes(&obj, ".debug_str_offsets", is_elf, le, is_elf64, &mut budget, &mut warnings).unwrap_or_default();
    let mut abbrev_cache: BTreeMap<usize, BTreeMap<u64, Vec<AbbrevAttr>>> = BTreeMap::new();
    let mut abbrev_ops_left: usize = 2_000_000;

    let ir = Reader::new(&debug_info);
    let mut pos = 0usize;
    let mut unit_count = 0usize;
    let mut partial_coverage = false;
    let mut producers = BTreeSet::new();
    let mut languages = BTreeSet::new();
    let mut page = Vec::new();

    while pos.checked_add(4).is_some_and(|e| e <= debug_info.len()) && unit_count < 100_000 {
        let unit_off = pos;
        let Some(len32) = read_u32_end(ir, pos, le) else {
            partial_coverage = true;
            break;
        };
        let (is_dwarf64, hdr_pos, unit_len) = if len32 == 0xffff_ffff {
            let Some(l64) = read_u64_end(ir, pos + 4, le).and_then(|v| usize::try_from(v).ok()) else {
                partial_coverage = true;
                break;
            };
            (true, pos + 12, l64)
        } else {
            (false, pos + 4, len32 as usize)
        };
        let Some(unit_end) = hdr_pos.checked_add(unit_len).filter(|&e| e <= debug_info.len()) else {
            partial_coverage = true;
            warnings.push("DWARF compile unit extends past .debug_info".into());
            break;
        };
        if unit_len < 2 {
            partial_coverage = true;
            warnings.push(format!("invalid DWARF unit length {unit_len} at offset {unit_off:#x}"));
            break;
        }
        let Some(version) = read_u16_end(ir, hdr_pos, le) else {
            partial_coverage = true;
            break;
        };
        if !matches!(version, 2..=5) {
            unit_count += 1;
            partial_coverage = true;
            warnings.push(format!("unsupported DWARF unit version {version} at offset {unit_off:#x}"));
            pos = unit_end;
            continue;
        }
        let off_sz = if is_dwarf64 { 8usize } else { 4usize };
        let (unit_type, address_size, abbrev_off, die_pos) = if version == 5 {
            let Some(ut) = ir.u8(hdr_pos + 2) else { break };
            let Some(asz) = ir.u8(hdr_pos + 3) else { break };
            let Some(ao) = (if is_dwarf64 {
                read_u64_end(ir, hdr_pos + 4, le).and_then(|v| usize::try_from(v).ok())
            } else {
                read_u32_end(ir, hdr_pos + 4, le).map(|v| v as usize)
            }) else {
                break;
            };
            let extra = match ut {
                0x04 | 0x05 => 8,
                0x02 | 0x06 => 8 + off_sz,
                _ => 0,
            };
            (Some(ut), asz, ao, hdr_pos + 4 + off_sz + extra)
        } else {
            let Some(ao) = (if is_dwarf64 {
                read_u64_end(ir, hdr_pos + 2, le).and_then(|v| usize::try_from(v).ok())
            } else {
                read_u32_end(ir, hdr_pos + 2, le).map(|v| v as usize)
            }) else {
                break;
            };
            let Some(asz) = ir.u8(hdr_pos + 2 + off_sz) else { break };
            (None, asz, ao, hdr_pos + 2 + off_sz + 1)
        };

        let mut name = None;
        let mut comp_dir = None;
        let mut producer = None;
        let mut language = None;
        let mut dwo_name = None;
        let mut partial_attributes = false;
        let mut str_offsets_base: Option<usize> = None;
        let mut captured: Vec<(u64, RawAttrVal)> = Vec::new();

        if die_pos < unit_end
            && let Some((code, nc)) = ir.uleb128(die_pos)
            && code != 0
            && let Some(attrs) = abbrev_cache.entry(abbrev_off).or_insert_with(|| read_abbrev_table(&debug_abbrev, abbrev_off, &mut abbrev_ops_left)).get(&code)
        {
            let mut dp = die_pos + nc;
            for a in attrs {
                let Some((val, consumed)) = skip_and_read_form(ir, dp, *a, is_dwarf64, address_size, le, unit_end) else {
                    partial_attributes = true;
                    break;
                };
                if dp.checked_add(consumed).is_none_or(|e| e > unit_end) {
                    partial_attributes = true;
                    break;
                }
                dp += consumed;
                if let Some(v) = val {
                    if a.attr == 0x72
                        && let RawAttrVal::Uint(b) = v
                    {
                        str_offsets_base = usize::try_from(b).ok();
                    } else if matches!(a.attr, 0x03 | 0x13 | 0x1b | 0x25 | 0x76 | 0x2130) {
                        captured.push((a.attr, v));
                    }
                }
            }
        } else if !debug_abbrev.is_empty() {
            partial_attributes = true;
        }

        let resolve_str = |v: RawAttrVal| -> Option<String> {
            match v {
                RawAttrVal::Str(s) => Some(s),
                RawAttrVal::Strp(off) => Reader::new(&debug_str).cstr(off, 4096),
                RawAttrVal::LineStrp(off) => Reader::new(&debug_line_str).cstr(off, 4096),
                RawAttrVal::Strx(idx) => {
                    let base = str_offsets_base.unwrap_or(if is_dwarf64 { 16 } else { 8 });
                    let entry_off = base.checked_add(idx.checked_mul(off_sz)?)?;
                    let so_r = Reader::new(&debug_str_offsets);
                    let str_off = if is_dwarf64 {
                        read_u64_end(so_r, entry_off, le).and_then(|v| usize::try_from(v).ok())?
                    } else {
                        read_u32_end(so_r, entry_off, le).map(|v| v as usize)?
                    };
                    Reader::new(&debug_str).cstr(str_off, 4096)
                }
                RawAttrVal::Uint(_) => None,
            }
        };

        for (attr, v) in captured {
            match attr {
                0x03 => name = resolve_str(v),
                0x1b => comp_dir = resolve_str(v),
                0x25 => producer = resolve_str(v),
                0x76 | 0x2130 => dwo_name = resolve_str(v),
                0x13 => {
                    if let RawAttrVal::Uint(code) = v {
                        language = Some(dwarf_lang_name(code));
                    }
                }
                _ => {}
            }
        }

        if let Some(ref pr) = producer {
            producers.insert(pr.clone());
        }
        if let Some(ref lg) = language {
            languages.insert(lg.clone());
        }
        if partial_attributes {
            partial_coverage = true;
        }
        if unit_count >= offset && page.len() < limit {
            page.push(DwarfUnit {
                file_offset: unit_off as u64,
                version,
                is_dwarf64,
                address_size,
                unit_type,
                name,
                comp_dir,
                producer,
                language,
                dwo_name,
                partial_attributes,
            });
        }
        unit_count += 1;
        pos = unit_end;
    }

    DwarfSummaryReport {
        present: true,
        unit_count,
        producers: producers.into_iter().collect(),
        languages: languages.into_iter().collect(),
        offset,
        limit,
        units: page,
        partial_coverage,
        warnings,
    }
}

// ---------------------------------------------------------------------------------------------
// Separate debug linkage & runtime identifiers

fn extract_elf_build_id(data: &[u8]) -> Option<String> {
    if !data.starts_with(b"\x7fELF") {
        return None;
    }
    let r = Reader::new(data);
    let le = r.u8(5)? == 1;
    let phdrs = elf::program_headers(data).ok()?;
    for p in phdrs.iter().filter(|p| p.p_type == 4) {
        let (Ok(off), Ok(sz)) = (usize::try_from(p.offset), usize::try_from(p.file_size)) else { continue };
        if let Some(bid) = find_build_id_in_notes(r.slice(off, sz).unwrap_or(&[]), le) {
            return Some(bid);
        }
    }
    let obj = object::File::parse(data).ok()?;
    let sec = obj.section_by_name(".note.gnu.build-id")?;
    find_build_id_in_notes(sec.data().ok()?, le)
}

fn find_build_id_in_notes(bytes: &[u8], le: bool) -> Option<String> {
    let r = Reader::new(bytes);
    let mut off = 0usize;
    for _ in 0..256 {
        let (namesz, descsz, ntype) = (read_u32_end(r, off, le)?, read_u32_end(r, off + 4, le)?, read_u32_end(r, off + 8, le)?);
        let name_off = off.checked_add(12)?;
        let desc_off = name_off.checked_add((namesz as usize).checked_add(3)? & !3)?;
        let next_off = desc_off.checked_add((descsz as usize).checked_add(3)? & !3)?;
        let name = r.slice(name_off, namesz as usize)?;
        if (name == b"GNU\0" || name == b"GNU") && ntype == 3 {
            return Some(hex_lower(r.slice(desc_off, descsz as usize)?));
        }
        off = next_off;
    }
    None
}

fn inspect_elf_debug_link(data: &[u8]) -> ElfDebugLink {
    let le = Reader::new(data).u8(5) == Some(1);
    let build_id = extract_elf_build_id(data);
    let mut debuglink_file = None;
    let mut debuglink_crc32 = None;
    let mut debugaltlink_file = None;
    let mut debugaltlink_build_id = None;
    let mut debugdata_present = false;
    let mut debugdata_offset = None;
    let mut debugdata_size = None;
    let mut lookup_paths = Vec::new();

    if let Some(ref bid) = build_id
        && bid.len() >= 4
        && let (Some(prefix), Some(rest)) = (bid.get(..2), bid.get(2..))
    {
        lookup_paths.push(format!("/usr/lib/debug/.build-id/{prefix}/{rest}.debug"));
    }

    if let Ok(obj) = object::File::parse(data) {
        if let Some(sec) = obj.section_by_name(".gnu_debuglink")
            && let Ok(bytes) = sec.data()
            && let Some((name, raw_len)) = Reader::new(bytes).cstr_with_raw_len(0, 4096)
        {
            let crc_off = (raw_len + 1 + 3) & !3;
            debuglink_crc32 = read_u32_end(Reader::new(bytes), crc_off, le).map(|c| format!("{c:08x}"));
            lookup_paths.push(format!("/usr/lib/debug/{name}"));
            debuglink_file = Some(name);
        }
        if let Some(sec) = obj.section_by_name(".gnu_debugaltlink")
            && let Ok(bytes) = sec.data()
            && let Some((name, raw_len)) = Reader::new(bytes).cstr_with_raw_len(0, 4096)
        {
            let id_off = raw_len + 1;
            if let Some(tail) = bytes.get(id_off..)
                && !tail.is_empty()
            {
                debugaltlink_build_id = Some(hex_lower(tail));
            }
            debugaltlink_file = Some(name);
        }
        if let Some(sec) = obj.section_by_name(".gnu_debugdata") {
            debugdata_present = true;
            debugdata_offset = sec.file_range().map(|(o, _)| o);
            debugdata_size = Some(sec.size());
        }
    }

    ElfDebugLink {
        build_id,
        debuglink_file,
        debuglink_crc32,
        debugaltlink_file,
        debugaltlink_build_id,
        debugdata_present,
        debugdata_offset,
        debugdata_size,
        lookup_paths,
    }
}

fn inspect_pe_debug_info(data: &[u8]) -> Option<PeDebugInfo> {
    let h = pe::headers(data).ok()?;
    let &(dbg_rva, dbg_size) = h.data_dirs.get(6)?;
    if dbg_rva == 0 || dbg_size < 28 {
        return None;
    }
    let off = h.rva_to_offset(dbg_rva)?;
    let r = Reader::new(data);
    let mut codeview_guid = None;
    let mut codeview_age = None;
    let mut pdb_path = None;
    let mut repro_deterministic = false;

    for i in 0..(dbg_size as usize / 28).min(64) {
        let eo = off.checked_add(i * 28)?;
        let dtype = r.u32_le(eo + 12)?;
        let size = r.u32_le(eo + 16)? as usize;
        let ptr_raw = r.u32_le(eo + 24)? as usize;
        if dtype == 2
            && size >= 24
            && let Some(cv) = r.slice(ptr_raw, size)
            && cv.starts_with(b"RSDS")
        {
            let cvr = Reader::new(cv);
            if let (Some(d1), Some(d2), Some(d3), Some(d4), Some(age)) = (cvr.u32_le(4), cvr.u16_le(8), cvr.u16_le(10), cvr.slice(12, 8), cvr.u32_le(20)) {
                codeview_guid = Some(format!("{d1:08x}-{d2:04x}-{d3:04x}-{}-{}", hex_lower(d4.get(..2).unwrap_or(&[])), hex_lower(d4.get(2..).unwrap_or(&[]))));
                codeview_age = Some(age);
                pdb_path = cvr.cstr(24, size.saturating_sub(24));
            }
        } else if dtype == 16 {
            repro_deterministic = true;
        }
    }

    (codeview_guid.is_some() || repro_deterministic).then_some(PeDebugInfo { codeview_guid, codeview_age, pdb_path, repro_deterministic })
}

fn inspect_macho_uuid(data: &[u8]) -> Option<String> {
    let r = Reader::new(data);
    let (is64, le) = match r.u32_be(0)? {
        0xcffa_edfe => (true, true),
        0xcefa_edfe => (false, true),
        0xfeed_facf => (true, false),
        0xfeed_face => (false, false),
        _ => return None,
    };
    let ncmds = read_u32_end(r, 16, le)? as usize;
    let mut pos = if is64 { 32usize } else { 28usize };
    for _ in 0..ncmds.min(MAX_LOAD_CMDS) {
        let (cmd, cmdsize) = (read_u32_end(r, pos, le)?, read_u32_end(r, pos + 4, le)? as usize);
        if cmdsize < 8 {
            break;
        }
        // LC_UUID
        if cmd == 0x1b && cmdsize >= 24 {
            let u = r.slice(pos + 8, 16)?;
            return Some(format!(
                "{}-{}-{}-{}-{}",
                hex_lower(u.get(0..4)?),
                hex_lower(u.get(4..6)?),
                hex_lower(u.get(6..8)?),
                hex_lower(u.get(8..10)?),
                hex_lower(u.get(10..16)?)
            ));
        }
        pos = pos.checked_add(cmdsize)?;
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use breakitdown_testkit::Buf;

    #[test]
    fn crc32_matches_ieee_test_vector_and_verifies_candidate() {
        assert_eq!(crc32_ieee(b"123456789"), 0xcbf4_3926);
        let cand = b"123456789";
        let link = ElfDebugLink {
            build_id: None,
            debuglink_file: Some("app.debug".into()),
            debuglink_crc32: Some("cbf43926".into()),
            debugaltlink_file: None,
            debugaltlink_build_id: None,
            debugdata_present: false,
            debugdata_offset: None,
            debugdata_size: None,
            lookup_paths: Vec::new(),
        };
        assert_eq!(verify_debug_candidate(&link, cand).verdict, "matches");
        assert_eq!(verify_debug_candidate(&link, b"tampered").verdict, "does_not_match");
    }

    #[test]
    fn pe64_pdata_resolves_primary_and_chained_entries() {
        let mut b = Buf::with_len(0x500);
        b.put(0, b"MZ");
        b.u32(0x3c, 0x80);
        b.put(0x80, b"PE\0\0");
        b.u16(0x84, 0x8664); // x64
        b.u16(0x86, 1);
        b.u16(0x94, 0xf0);
        let opt = 0x98;
        b.u16(opt, 0x20b);
        b.u64(opt + 24, 0x1_4000_0000);
        b.u32(opt + 60, 0x200);
        b.u32(opt + 108, 16);
        // DataDirectory[3] exception table: rva 0x1000, size 24 (2 entries)
        b.u32(opt + 112 + 3 * 8, 0x1000);
        b.u32(opt + 112 + 3 * 8 + 4, 24);
        let sec = opt + 0xf0;
        b.put(sec, b".pdata\0\0");
        b.u32(sec + 8, 0x300);
        b.u32(sec + 12, 0x1000);
        b.u32(sec + 16, 0x300);
        b.u32(sec + 20, 0x200);

        // Entry 0 (primary): begin 0x100, end 0x140, unwind_info rva 0x1100 (file 0x300)
        b.u32(0x200, 0x100);
        b.u32(0x204, 0x140);
        b.u32(0x208, 0x1100);
        // Entry 1 (chained to 0x100): begin 0x140, end 0x160, unwind_info rva 0x1110 (file 0x310)
        b.u32(0x20c, 0x140);
        b.u32(0x210, 0x160);
        b.u32(0x214, 0x1110);

        // UNWIND_INFO 0 (primary, flags=0)
        b.u8(0x300, 1);
        // UNWIND_INFO 1 (chained, flags=4 -> byte 0 = (4<<3)|1 = 0x21, count_codes=0)
        b.u8(0x310, 0x21);
        b.u32(0x314, 0x100); // parent begin
        b.u32(0x318, 0x140); // parent end
        b.u32(0x31c, 0x1100); // parent unwind rva

        let rep = inspect(&b.into_vec(), &UnwindDebugOptions::default()).unwrap();
        let pu = rep.pe_unwind.unwrap();
        assert!(pu.present);
        assert_eq!(pu.total_entries, 2);
        assert_eq!(pu.primary_count, 1);
        assert_eq!(pu.chained_count, 1);
        assert_eq!(pu.entries[1].primary_begin_rva, Some(0x100));
    }

    #[test]
    fn macho_function_starts_and_data_in_code() {
        let mut b = Buf::with_len(0x100);
        b.u32(0, 0xfeed_facf); // 64-bit LE
        b.u32(4, 0x0100_000c);
        b.u32(12, 2);
        b.u32(16, 3); // __TEXT, LC_FUNCTION_STARTS, LC_DATA_IN_CODE
        b.u32(20, 72 + 16 + 16);

        // __TEXT (72 bytes)
        let c0 = 32;
        b.u32(c0, 0x19);
        b.u32(c0 + 4, 72);
        b.put(c0 + 8, b"__TEXT\0");
        b.u64(c0 + 24, 0x1_0000_0000);

        // LC_FUNCTION_STARTS at file 0xc0 (deltas: 0x40, 0x20, 0)
        let c1 = c0 + 72;
        b.u32(c1, 0x26);
        b.u32(c1 + 4, 16);
        b.u32(c1 + 8, 0xc0);
        b.u32(c1 + 12, 3);
        b.put(0xc0, &[0x40, 0x20, 0x00]);

        // LC_DATA_IN_CODE at file 0xd0 (1 entry at offset 0x48, len 4, kind 2)
        let c2 = c1 + 16;
        b.u32(c2, 0x29);
        b.u32(c2 + 4, 16);
        b.u32(c2 + 8, 0xd0);
        b.u32(c2 + 12, 8);
        b.u32(0xd0, 0x48);
        b.u16(0xd4, 4);
        b.u16(0xd6, 2);

        let rep = inspect(&b.into_vec(), &UnwindDebugOptions::default()).unwrap();
        let mu = rep.macho_unwind.unwrap();
        assert_eq!(mu.function_start_count, 2);
        assert_eq!(mu.function_starts, vec![0x1_0000_0040, 0x1_0000_0060]);
        assert_eq!(mu.data_in_code.len(), 1);
        assert_eq!(mu.data_in_code[0].kind, "jump_table_8");
        assert_eq!(mu.data_in_code[0].owning_function_va, Some(0x1_0000_0040));
    }

    #[test]
    fn dwarf_v5_implicit_const_in_elf_section_decodes_unit_die() {
        // Minimal ELF64 with .debug_info (v5 CU) and .debug_abbrev using DW_FORM_implicit_const (0x21).
        let abbrev = vec![
            1,    // abbrev code 1
            0x11, // DW_TAG_compile_unit
            0,    // no children
            0x03, 0x08, // DW_AT_name, DW_FORM_string
            0x13, 0x21, 0x1c, // DW_AT_language, DW_FORM_implicit_const, sleb128(0x1c = Rust)
            0x25, 0x08, // DW_AT_producer, DW_FORM_string
            0, 0, // end of attrs
            0, // end of abbrev table
        ];
        let mut info = Vec::new();
        // unit header (after length): version=5 (u16), unit_type=DW_UT_compile (1), addr_size=8, abbrev_off=0 (u32)
        let mut body = vec![5, 0, 1, 8, 0, 0, 0, 0];
        body.push(1); // abbrev code 1
        body.extend_from_slice(b"main.rs\0");
        body.extend_from_slice(b"rustc 1.97\0");
        info.extend_from_slice(&(body.len() as u32).to_le_bytes());
        info.extend_from_slice(&body);

        // Build ELF64 with 4 sections: NULL, .shstrtab, .debug_info, .debug_abbrev
        let shstr = b"\0.shstrtab\0.debug_info\0.debug_abbrev\0";
        let mut b = Buf::with_len(0x300);
        b.put(0, b"\x7fELF\x02\x01\x01");
        b.u16(16, 2); // ET_EXEC
        b.u16(18, 62); // x86_64
        b.u32(20, 1);
        b.u64(40, 0x100); // e_shoff
        b.u16(52, 64);
        b.u16(58, 64); // e_shentsize
        b.u16(60, 4); // e_shnum
        b.u16(62, 1); // e_shstrndx

        b.put(0x200, shstr);
        b.put(0x240, &info);
        b.put(0x280, &abbrev);

        // shdr 1: .shstrtab
        let s1 = 0x100 + 64;
        b.u32(s1, 1);
        b.u32(s1 + 4, 3); // SHT_STRTAB
        b.u64(s1 + 24, 0x200);
        b.u64(s1 + 32, shstr.len() as u64);
        // shdr 2: .debug_info
        let s2 = s1 + 64;
        b.u32(s2, 11);
        b.u32(s2 + 4, 1); // SHT_PROGBITS
        b.u64(s2 + 24, 0x240);
        b.u64(s2 + 32, info.len() as u64);
        // shdr 3: .debug_abbrev
        let s3 = s2 + 64;
        b.u32(s3, 23);
        b.u32(s3 + 4, 1);
        b.u64(s3 + 24, 0x280);
        b.u64(s3 + 32, abbrev.len() as u64);

        let rep = inspect(&b.into_vec(), &UnwindDebugOptions::default()).unwrap();
        let dw = rep.dwarf.unwrap();
        assert!(dw.present);
        assert_eq!(dw.unit_count, 1);
        assert_eq!(dw.units[0].version, 5);
        assert_eq!(dw.units[0].name.as_deref(), Some("main.rs"));
        assert_eq!(dw.units[0].language.as_deref(), Some("Rust"));
        assert_eq!(dw.units[0].producer.as_deref(), Some("rustc 1.97"));
    }

    #[test]
    fn hostile_inputs_never_panic() {
        for len in 0..256usize {
            let junk: Vec<u8> = (0..len).map(|i| (i * 41 % 251) as u8).collect();
            let _ = inspect(&junk, &UnwindDebugOptions::default());
        }
    }
}
