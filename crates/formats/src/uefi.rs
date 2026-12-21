//! Pure-Rust UEFI PI Firmware Volume (`_FVH`), FFSv2/FFSv3 file & section chain parser,
//! extraction collector, AMD PSP directory candidate scanner, and EDK2 / AMI NVAR NVRAM
//! variable store mapper. Bounded, zero-`unsafe`, zero-panic, and `wasm32-unknown-unknown`-safe.

use crate::bytes::Reader;
use crate::common::FormatError;
use crate::decompress;
use crate::devicetree::sha256_lower;
use crate::firmware::inflate;
use serde::Serialize;
use std::collections::BTreeMap;

pub const DEFAULT_MAX_DEPTH: usize = 3;
pub const DEFAULT_MAX_VOLUMES: usize = 512;
pub const DEFAULT_MAX_FILES: usize = 20_000;
pub const DEFAULT_MAX_DECODED_BYTES: usize = 256 << 20;
pub const DEFAULT_MAX_STORES: usize = 64;

const GUID_FFS2: &str = "8c8ce578-8a3d-4f1c-9935-896185c32dd3";
const GUID_FFS3: &str = "5473c07a-3dc4-4dca-80f1-e027807e26be";
const GUID_LZMA_CUSTOM: &str = "ee4e5898-3914-4259-9d6e-dc7bd79403cf";
const GUID_LZMAF86_CUSTOM: &str = "d42ae6bd-1352-4bfb-909a-ca72a6eae889";
const GUID_CRC32_SECTION: &str = "fc1bcdb0-7d31-49aa-936a-a4600d9dd083";
const GUID_EFI_VARIABLE: &str = "ddcf3616-3275-4164-98b6-fe85707ffe7d";
const GUID_EFI_AUTH_VARIABLE: &str = "aaf32c78-947b-439a-a180-2e144ec37792";

/// Options controlling UEFI volume/NVRAM inspection and extraction.
#[derive(Debug, Clone)]
pub struct UefiOptions {
    pub max_depth: usize,
    pub max_volumes: usize,
    pub max_files: usize,
    pub max_decoded_bytes: usize,
    pub include_compressed: bool,
    pub max_stores: usize,
}

impl Default for UefiOptions {
    fn default() -> Self {
        Self {
            max_depth: DEFAULT_MAX_DEPTH,
            max_volumes: DEFAULT_MAX_VOLUMES,
            max_files: DEFAULT_MAX_FILES,
            max_decoded_bytes: DEFAULT_MAX_DECODED_BYTES,
            include_compressed: true,
            max_stores: DEFAULT_MAX_STORES,
        }
    }
}

/// Format a 16-byte mixed-endian UEFI GUID as canonical lowercase hyphenated text.
pub fn fmt_efi_guid(b: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let d2 = u16::from_le_bytes([b[4], b[5]]);
    let d3 = u16::from_le_bytes([b[6], b[7]]);
    format!("{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}", b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

fn read_guid(r: Reader<'_>, off: usize) -> Option<String> {
    let arr: [u8; 16] = r.slice(off, 16)?.try_into().ok()?;
    Some(fmt_efi_guid(&arr))
}

/// Human-readable name for standard UEFI PI / EDK2 GUIDs.
pub fn well_known_guid_name(guid: &str) -> Option<&'static str> {
    match guid {
        GUID_FFS2 => Some("EFI_FIRMWARE_FILE_SYSTEM2_GUID"),
        GUID_FFS3 => Some("EFI_FIRMWARE_FILE_SYSTEM3_GUID"),
        "fff12b8d-7696-4c8b-a985-2747075b4f50" => Some("EFI_SYSTEM_NV_DATA_FV_GUID"),
        GUID_LZMA_CUSTOM => Some("LZMA_CUSTOM_DECOMPRESS_GUID"),
        GUID_LZMAF86_CUSTOM => Some("LZMAF86_CUSTOM_DECOMPRESS_GUID"),
        GUID_CRC32_SECTION => Some("EFI_CRC32_GUIDED_SECTION_EXTRACTION_GUID"),
        "a31280ad-481e-41b6-95e8-127f4c984779" => Some("TIANO_CUSTOM_DECOMPRESS_GUID"),
        GUID_EFI_VARIABLE => Some("EFI_VARIABLE_GUID"),
        GUID_EFI_AUTH_VARIABLE => Some("EFI_AUTHENTICATED_VARIABLE_GUID"),
        "8be4df61-93ca-11d2-aa0d-00e098032b8c" => Some("EFI_GLOBAL_VARIABLE_GUID"),
        "d719b2cb-3d3a-4596-a3bc-dad00e67656f" => Some("EFI_IMAGE_SECURITY_DATABASE_GUID"),
        "1ba0062e-c779-4582-8566-336ae8f78f09" => Some("EFI_FFS_VOLUME_TOP_FILE_GUID"),
        "05ca020b-0fc1-11dc-9011-00173153eba8" => Some("EFI_FV_FILETYPE_SMM_CORE"),
        _ => None,
    }
}

fn ffs_type_name(t: u8) -> &'static str {
    match t {
        0x01 => "raw",
        0x02 => "freeform",
        0x03 => "security-core",
        0x04 => "pei-core",
        0x05 => "dxe-core",
        0x06 => "peim",
        0x07 => "driver",
        0x08 => "combined-peim-driver",
        0x09 => "application",
        0x0a => "mm",
        0x0b => "firmware-volume-image",
        0x0c => "combined-mm-dxe",
        0x0d => "mm-core",
        0x0e => "mm-standalone",
        0x0f => "mm-core-standalone",
        0xf0 => "ffs-pad",
        _ => "unknown",
    }
}

fn section_type_name(t: u8) -> &'static str {
    match t {
        0x01 => "compression",
        0x02 => "guid-defined",
        0x03 => "disposable",
        0x10 => "pe32",
        0x11 => "pic",
        0x12 => "te",
        0x13 => "dxe-depex",
        0x14 => "version",
        0x15 => "user-interface",
        0x16 => "compatibility16",
        0x17 => "firmware-volume-image",
        0x18 => "freeform-subtype-guid",
        0x19 => "raw",
        0x1b => "pei-depex",
        0x1c => "mm-depex",
        _ => "unknown",
    }
}

fn align4(n: usize) -> Option<usize> {
    n.checked_add(3).map(|v| v & !3)
}

fn align8(n: usize) -> Option<usize> {
    n.checked_add(7).map(|v| v & !7)
}

fn decode_utf16le_z(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).take_while(|&u| u != 0).collect();
    String::from_utf16_lossy(&units)
}

fn disassemble_depex(payload: &[u8]) -> Vec<String> {
    let r = Reader::new(payload);
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < payload.len() && out.len() < 256 {
        let Some(op) = r.u8(pos) else { break };
        pos += 1;
        match op {
            0x00..=0x02 => {
                let mnem = match op {
                    0x00 => "BEFORE",
                    0x01 => "AFTER",
                    _ => "PUSH",
                };
                if let Some(g) = read_guid(r, pos) {
                    if let Some(name) = well_known_guid_name(&g) {
                        out.push(format!("{mnem} {g} ({name})"));
                    } else {
                        out.push(format!("{mnem} {g}"));
                    }
                    pos += 16;
                } else {
                    out.push(format!("{mnem} <truncated-guid>"));
                    break;
                }
            }
            0x03 => out.push("AND".into()),
            0x04 => out.push("OR".into()),
            0x05 => out.push("NOT".into()),
            0x06 => out.push("TRUE".into()),
            0x07 => out.push("FALSE".into()),
            0x08 => {
                out.push("END".into());
                break;
            }
            0x09 => out.push("SOR".into()),
            other => {
                out.push(format!("OP_{other:#04x}"));
                break;
            }
        }
    }
    out
}

/// Decoded Terse Executable (`VZ`) header summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TeHeaderInfo {
    pub machine: u16,
    pub number_of_sections: u8,
    pub subsystem: u8,
    pub stripped_size: u16,
    pub entry_point_rva: u32,
    pub base_of_code: u32,
    pub image_base: u64,
}

fn parse_te_header(payload: &[u8]) -> Option<TeHeaderInfo> {
    if payload.len() < 40 || payload.get(..2) != Some(b"VZ") {
        return None;
    }
    let r = Reader::new(payload);
    Some(TeHeaderInfo {
        machine: r.u16_le(2)?,
        number_of_sections: r.u8(4)?,
        subsystem: r.u8(5)?,
        stripped_size: r.u16_le(6)?,
        entry_point_rva: r.u32_le(8)?,
        base_of_code: r.u32_le(12)?,
        image_base: r.u64_le(16)?,
    })
}

fn parse_pe_machine(payload: &[u8]) -> Option<u16> {
    let r = Reader::new(payload);
    if r.slice(0, 2) != Some(b"MZ") {
        return None;
    }
    let pe_off = usize::try_from(r.u32_le(0x3c)?).ok()?;
    if r.slice(pe_off, 4) != Some(b"PE\0\0") {
        return None;
    }
    r.u16_le(pe_off.checked_add(4)?)
}

/// Reverse x86 BCJ (`0xE8`/`0xE9`) relative-address filter used by LZMAF86 UEFI sections.
fn decode_x86_bcj(buf: &mut [u8]) {
    let len = buf.len();
    if len < 5 {
        return;
    }
    let mut i = 0usize;
    while i + 5 <= len {
        let op = buf[i];
        if op == 0xe8 || op == 0xe9 {
            let b0 = buf[i + 1];
            let b1 = buf[i + 2];
            let b2 = buf[i + 3];
            let b3 = buf[i + 4];
            if b3 == 0x00 || b3 == 0xff {
                let src = u32::from_le_bytes([b0, b1, b2, b3]);
                let dst = src.wrapping_sub((i as u32).wrapping_add(5));
                let out = dst.to_le_bytes();
                buf[i + 1] = out[0];
                buf[i + 2] = out[1];
                buf[i + 3] = out[2];
                buf[i + 4] = out[3];
            }
            i += 5;
        } else {
            i += 1;
        }
    }
}

/// Block-map entry in a PI Firmware Volume header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FvBlockMapEntry {
    pub num_blocks: u32,
    pub length: u32,
}

/// One FFS section record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UefiSection {
    pub logical_path: String,
    pub parent_logical_path: String,
    pub source_stream: Option<String>,
    pub offset: usize,
    pub header_length: usize,
    pub length: usize,
    pub declared_length: usize,
    pub type_code: u8,
    pub type_name: &'static str,
    pub sha256: String,
    pub truncated: bool,
    pub malformed: bool,
    pub guid: Option<String>,
    pub guid_name: Option<&'static str>,
    pub text: Option<String>,
    pub version_build: Option<u16>,
    pub te_header: Option<TeHeaderInfo>,
    pub pe_machine: Option<u16>,
    pub depex: Option<Vec<String>>,
    pub compression_type: Option<u8>,
    pub uncompressed_length: Option<u32>,
}

/// One FFS file record inside a Firmware Volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UefiFfsFile {
    pub logical_path: String,
    pub source_stream: Option<String>,
    pub volume_offset: usize,
    pub offset: usize,
    pub header_length: usize,
    pub length: usize,
    pub declared_length: usize,
    pub guid: String,
    pub guid_name: Option<&'static str>,
    pub type_code: u8,
    pub type_name: &'static str,
    pub attributes: u8,
    pub state: u8,
    pub state_flags: Vec<&'static str>,
    pub header_checksum_valid: bool,
    pub checksum: &'static str,
    pub ui_string: Option<String>,
    pub sha256: String,
    pub section_count: usize,
    pub sections: Vec<UefiSection>,
}

/// One PI Firmware Volume (`_FVH`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UefiVolume {
    pub logical_path: String,
    pub parent_logical_path: Option<String>,
    pub source_stream: Option<String>,
    pub offset: usize,
    pub parent_offset: Option<usize>,
    pub depth: usize,
    pub length: usize,
    pub declared_length: u64,
    pub header_length: usize,
    pub ext_header_offset: Option<usize>,
    pub fv_name_guid: Option<String>,
    pub file_system_guid: String,
    pub file_system_name: Option<&'static str>,
    pub signature: &'static str,
    pub attributes: u32,
    pub revision: u8,
    pub header_checksum_valid: bool,
    pub sha256: String,
    pub block_map: Vec<FvBlockMapEntry>,
    pub ffs_files: Vec<UefiFfsFile>,
}

/// Candidate AMD PSP / BHD directory table found in flash image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PspCandidate {
    pub offset: usize,
    pub signature: String,
    pub total_entries: u32,
}

/// Uncovered non-erased flash byte range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FlashSpan {
    pub offset: usize,
    pub length: usize,
}

/// One EDK2 `VARIABLE_STORE_HEADER` variable record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Edk2Variable {
    pub offset: usize,
    pub name: String,
    pub state: &'static str,
    pub state_raw: u8,
    pub attributes: u32,
    pub vendor_guid: String,
    pub vendor_guid_name: Option<&'static str>,
    pub data_offset: usize,
    pub data_length: usize,
    pub data_sha256: String,
}

/// One EDK2 / OVMF NVRAM variable store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Edk2VarStore {
    pub offset: usize,
    pub store_guid: String,
    pub size: u32,
    pub store_format: u8,
    pub store_state: u8,
    pub authenticated: bool,
    pub variables: Vec<Edk2Variable>,
}

/// One AMI `NVAR` entry record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AmiNvarEntry {
    pub offset: usize,
    pub total_size: u16,
    pub next_offset: Option<u32>,
    pub attributes: u8,
    pub valid: bool,
    pub name: Option<String>,
    pub guid_index: Option<u8>,
    pub guid: Option<String>,
    pub data_offset: usize,
    pub data_length: usize,
    pub data_sha256: String,
}

/// One contiguous AMI `NVAR` variable store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AmiNvarStore {
    pub offset: usize,
    pub length: usize,
    pub entries: Vec<AmiNvarEntry>,
}

/// Integrity/coverage finding produced while mapping UEFI structures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UefiIntegrityNote {
    pub code: &'static str,
    pub logical_path: String,
    pub message: String,
}

/// Summary counts for a UEFI inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UefiCounts {
    pub volume_count: usize,
    pub ffs_file_count: usize,
    pub section_count: usize,
    pub edk2_store_count: usize,
    pub edk2_variable_count: usize,
    pub ami_nvar_store_count: usize,
    pub ami_nvar_entry_count: usize,
    pub psp_candidate_count: usize,
    pub unknown_region_count: usize,
}

/// Complete UEFI firmware & NVRAM inspection report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UefiReport {
    pub image_sha256: String,
    pub input_size: usize,
    pub entry_basis: &'static str,
    pub counts: UefiCounts,
    pub firmware_volumes: Vec<UefiVolume>,
    pub psp_candidates: Vec<PspCandidate>,
    pub edk2_stores: Vec<Edk2VarStore>,
    pub stores: Vec<AmiNvarStore>,
    pub unknown_regions: Vec<FlashSpan>,
    pub integrity: Vec<UefiIntegrityNote>,
    pub truncated: bool,
}

/// One extracted FFS payload or section produced when `collect_payloads == true`.
#[derive(Debug, Clone)]
pub struct UefiExtractItem {
    pub relative_path: String,
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub original_file_range: Option<(u64, u64)>,
    pub source_stream: Option<String>,
    pub source_kind: &'static str,
    pub ffs_guid: String,
    pub ffs_ui_string: Option<String>,
    pub ffs_type_name: &'static str,
    pub ffs_logical_path: String,
}

struct WalkCtx<'a> {
    opts: &'a UefiOptions,
    volumes: Vec<UefiVolume>,
    integrity: Vec<UefiIntegrityNote>,
    extractions: Vec<UefiExtractItem>,
    collect_payloads: bool,
    total_files: usize,
    total_sections: usize,
    decoded_budget: usize,
    truncated: bool,
}

impl<'a> WalkCtx<'a> {
    fn note(&mut self, code: &'static str, logical_path: impl Into<String>, message: impl Into<String>) {
        if self.integrity.len() < 1024 {
            self.integrity.push(UefiIntegrityNote { code, logical_path: logical_path.into(), message: message.into() });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_stream(
        &mut self,
        stream: &[u8],
        depth: usize,
        align: usize,
        parent_logical: Option<&str>,
        source_stream: Option<&str>,
        parent_offset: Option<usize>,
    ) -> Vec<(usize, usize)> {
        let mut covered = Vec::new();
        let r = Reader::new(stream);
        let mut off = 0usize;
        let step = align.max(4);
        while off.checked_add(0x48).is_some_and(|e| e <= stream.len()) {
            if self.volumes.len() >= self.opts.max_volumes {
                self.truncated = true;
                break;
            }
            if r.slice(off + 40, 4) == Some(b"_FVH")
                && let Some(vol_len) = self.try_parse_fv(stream, off, depth, parent_logical, source_stream, parent_offset)
            {
                covered.push((off, vol_len));
                let next = align8(off.saturating_add(vol_len)).unwrap_or(stream.len());
                off = next.max(off + step);
                continue;
            }
            off += step;
        }
        covered
    }

    fn try_parse_fv(
        &mut self,
        stream: &[u8],
        fv_off: usize,
        depth: usize,
        parent_logical: Option<&str>,
        source_stream: Option<&str>,
        parent_offset: Option<usize>,
    ) -> Option<usize> {
        let r = Reader::new(stream);
        let declared_len = r.u64_le(fv_off + 32)?;
        let attributes = r.u32_le(fv_off + 44)?;
        let header_length = usize::from(r.u16_le(fv_off + 48)?);
        let ext_header_off_raw = r.u16_le(fv_off + 52)?;
        let revision = r.u8(fv_off + 55)?;
        if header_length < 0x38 || !header_length.is_multiple_of(2) || declared_len < header_length as u64 {
            return None;
        }
        if fv_off.checked_add(header_length).is_none_or(|e| e > stream.len()) {
            return None;
        }
        let hdr_bytes = r.slice(fv_off, header_length)?;
        let sum16 = hdr_bytes.as_chunks::<2>().0.iter().fold(0u16, |acc, &c| acc.wrapping_add(u16::from_le_bytes(c)));
        if sum16 != 0 {
            return None;
        }
        let fs_guid = read_guid(r, fv_off + 16)?;
        let fs_name = well_known_guid_name(&fs_guid);
        let avail = stream.len() - fv_off;
        let len_usize = usize::try_from(declared_len).unwrap_or(avail).min(avail);
        let prefix = parent_logical.unwrap_or("flash");
        let logical_path = format!("{prefix}/FV@{fv_off:#x}");
        if declared_len > avail as u64 {
            self.note("truncated_fv", logical_path.clone(), format!("FV declares {declared_len} bytes, only {avail} available"));
        }

        // Block map entries.
        let mut block_map = Vec::new();
        let mut bm_off = fv_off + 56;
        while bm_off.checked_add(8).is_some_and(|e| e <= fv_off + header_length) {
            let num_blocks = r.u32_le(bm_off).unwrap_or(0);
            let length = r.u32_le(bm_off + 4).unwrap_or(0);
            if num_blocks == 0 && length == 0 {
                break;
            }
            block_map.push(FvBlockMapEntry { num_blocks, length });
            bm_off += 8;
        }

        let mut ext_header_offset = None;
        let mut fv_name_guid = None;
        let mut data_start = fv_off + header_length;
        if ext_header_off_raw != 0 {
            let ext_abs = fv_off.checked_add(usize::from(ext_header_off_raw))?;
            if let Some(ext_sz) = r.u32_le(ext_abs + 16).and_then(|s| usize::try_from(s).ok())
                && ext_sz >= 20
                && ext_abs.checked_add(ext_sz).is_some_and(|e| e <= fv_off + len_usize)
            {
                ext_header_offset = Some(usize::from(ext_header_off_raw));
                fv_name_guid = read_guid(r, ext_abs);
                data_start = align8(ext_abs + ext_sz)?;
            }
        } else {
            data_start = align8(data_start)?;
        }

        let fv_slice = stream.get(fv_off..fv_off + len_usize).unwrap_or(&[]);
        let fv_sha = sha256_lower(fv_slice);
        let erase_byte = if attributes & 0x0800 != 0 { 0xffu8 } else { 0x00u8 };
        let erase_polarity_one = erase_byte == 0xff;
        let vol_idx = self.volumes.len();
        self.volumes.push(UefiVolume {
            logical_path: logical_path.clone(),
            parent_logical_path: parent_logical.map(String::from),
            source_stream: source_stream.map(String::from),
            offset: fv_off,
            parent_offset,
            depth,
            length: len_usize,
            declared_length: declared_len,
            header_length,
            ext_header_offset,
            fv_name_guid,
            file_system_guid: fs_guid.clone(),
            file_system_name: fs_name,
            signature: "_FVH",
            attributes,
            revision,
            header_checksum_valid: true,
            sha256: fv_sha,
            block_map,
            ffs_files: Vec::new(),
        });

        // Walk FFSv2 / FFSv3 files.
        if fs_guid == GUID_FFS2 || fs_guid == GUID_FFS3 {
            let mut f_off = data_start;
            let fv_end = fv_off + len_usize;
            while f_off.checked_add(24).is_some_and(|e| e <= fv_end) {
                if self.total_files >= self.opts.max_files {
                    self.truncated = true;
                    break;
                }
                let Some(probe24) = r.slice(f_off, 24) else { break };
                if probe24.iter().all(|&b| b == erase_byte) {
                    break;
                }
                let guid = read_guid(r, f_off).unwrap_or_default();
                let type_code = r.u8(f_off + 18).unwrap_or(0);
                let ffs_attrs = r.u8(f_off + 19).unwrap_or(0);
                let s0 = usize::from(r.u8(f_off + 20).unwrap_or(0));
                let s1 = usize::from(r.u8(f_off + 21).unwrap_or(0));
                let s2 = usize::from(r.u8(f_off + 22).unwrap_or(0));
                let size24 = s0 | (s1 << 8) | (s2 << 16);
                let raw_state = r.u8(f_off + 23).unwrap_or(0);

                let (hdr_len, declared_ffs_len) = if (ffs_attrs & 0x01) != 0 && fs_guid == GUID_FFS3 && size24 == 0 {
                    let Some(ext_len) = r.u64_le(f_off + 24).and_then(|v| usize::try_from(v).ok()) else { break };
                    (32usize, ext_len)
                } else {
                    (24usize, size24)
                };
                if declared_ffs_len < hdr_len || f_off.checked_add(hdr_len).is_none_or(|e| e > fv_end) {
                    self.note("bad_ffs_size", logical_path.clone(), format!("FFS @ {f_off:#x} has invalid size {declared_ffs_len}"));
                    break;
                }
                let actual_ffs_len = declared_ffs_len.min(fv_end - f_off);
                let hdr = r.slice(f_off, hdr_len).unwrap_or(&[]);
                let hdr_sum = hdr.iter().enumerate().filter(|(idx, _)| *idx != 17 && *idx != 23).fold(0u8, |acc, (_, &b)| acc.wrapping_add(b));
                let header_checksum_valid = hdr_sum == 0;
                if !header_checksum_valid {
                    self.note("ffs_header_checksum", format!("{logical_path}/FFS:{guid}@{f_off:#x}"), "FFS header checksum mismatch");
                }
                let body = stream.get(f_off + hdr_len..f_off + actual_ffs_len).unwrap_or(&[]);
                let checksum = if (ffs_attrs & 0x40) != 0 {
                    let file_csum = r.u8(f_off + 17).unwrap_or(0);
                    let sum = body.iter().fold(file_csum, |acc, &b| acc.wrapping_add(b));
                    if sum == 0 { "valid" } else { "invalid" }
                } else {
                    "unchecked"
                };

                let eff = if erase_polarity_one { !raw_state } else { raw_state };
                let mut state_flags = Vec::new();
                for (bit, label) in [
                    (0x01u8, "header-construction"),
                    (0x02, "header-valid"),
                    (0x04, "data-valid"),
                    (0x08, "marked-for-update"),
                    (0x10, "deleted"),
                    (0x20, "header-invalid"),
                ] {
                    if eff & bit != 0 {
                        state_flags.push(label);
                    }
                }

                let file_logical = format!("{logical_path}/FFS:{guid}@{f_off:#x}");
                let file_sha = sha256_lower(stream.get(f_off..f_off + actual_ffs_len).unwrap_or(&[]));
                let mut sections = Vec::new();
                let mut ui_string = None;

                if matches!(type_code, 0x02..=0x0f) {
                    self.walk_sections(
                        stream,
                        f_off + hdr_len,
                        body.len(),
                        depth,
                        &file_logical,
                        source_stream,
                        &guid,
                        ffs_type_name(type_code),
                        &mut sections,
                        &mut ui_string,
                    );
                } else if type_code == 0x01 && self.collect_payloads && !body.is_empty() {
                    let rel = format!("{}/body.bin", file_logical.replace(':', "-"));
                    self.extractions.push(UefiExtractItem {
                        relative_path: rel,
                        bytes: body.to_vec(),
                        sha256: sha256_lower(body),
                        original_file_range: if source_stream.is_none() { Some(((f_off + hdr_len) as u64, body.len() as u64)) } else { None },
                        source_stream: source_stream.map(String::from),
                        source_kind: "raw-ffs",
                        ffs_guid: guid.clone(),
                        ffs_ui_string: None,
                        ffs_type_name: ffs_type_name(type_code),
                        ffs_logical_path: file_logical.clone(),
                    });
                }

                let section_count = sections.len();
                if let Some(vol) = self.volumes.get_mut(vol_idx) {
                    vol.ffs_files.push(UefiFfsFile {
                        logical_path: file_logical,
                        source_stream: source_stream.map(String::from),
                        volume_offset: fv_off,
                        offset: f_off,
                        header_length: hdr_len,
                        length: actual_ffs_len,
                        declared_length: declared_ffs_len,
                        guid_name: well_known_guid_name(&guid),
                        guid,
                        type_code,
                        type_name: ffs_type_name(type_code),
                        attributes: ffs_attrs,
                        state: raw_state,
                        state_flags,
                        header_checksum_valid,
                        checksum,
                        ui_string,
                        sha256: file_sha,
                        section_count,
                        sections,
                    });
                }
                self.total_files += 1;

                let Some(next) = align8(f_off.saturating_add(actual_ffs_len)) else { break };
                if next <= f_off {
                    break;
                }
                f_off = next;
            }
        }

        Some(len_usize)
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_sections(
        &mut self,
        stream: &[u8],
        start: usize,
        len: usize,
        depth: usize,
        parent_logical: &str,
        source_stream: Option<&str>,
        ffs_guid: &str,
        ffs_type: &'static str,
        out: &mut Vec<UefiSection>,
        ui_string: &mut Option<String>,
    ) {
        let r = Reader::new(stream);
        let end = start.saturating_add(len).min(stream.len());
        let mut pos = start;
        let mut idx = 0usize;
        while pos.checked_add(4).is_some_and(|e| e <= end) && out.len() < 4096 {
            let s0 = usize::from(r.u8(pos).unwrap_or(0));
            let s1 = usize::from(r.u8(pos + 1).unwrap_or(0));
            let s2 = usize::from(r.u8(pos + 2).unwrap_or(0));
            let size24 = s0 | (s1 << 8) | (s2 << 16);
            let type_code = r.u8(pos + 3).unwrap_or(0);
            let (hdr_len, declared_len) = if size24 == 0xff_ffff {
                if pos.checked_add(8).is_none_or(|e| e > end) {
                    break;
                }
                let ext = usize::try_from(r.u32_le(pos + 4).unwrap_or(0)).unwrap_or(0);
                (8usize, ext)
            } else {
                (4usize, size24)
            };
            if declared_len < hdr_len {
                if declared_len == 0 {
                    break;
                }
                self.note("malformed_section", parent_logical, format!("section[{idx}] declared length {declared_len} < header {hdr_len}"));
                break;
            }
            let truncated = pos.checked_add(declared_len).is_none_or(|e| e > end);
            let actual_len = declared_len.min(end - pos);
            let sec_logical = format!("{parent_logical}/section[{idx}]");
            let payload_off = pos + hdr_len;
            let payload = stream.get(payload_off..pos + actual_len).unwrap_or(&[]);
            let sec_sha = sha256_lower(stream.get(pos..pos + actual_len).unwrap_or(&[]));

            let mut sec = UefiSection {
                logical_path: sec_logical.clone(),
                parent_logical_path: parent_logical.to_string(),
                source_stream: source_stream.map(String::from),
                offset: pos,
                header_length: hdr_len,
                length: actual_len,
                declared_length: declared_len,
                type_code,
                type_name: section_type_name(type_code),
                sha256: sec_sha,
                truncated,
                malformed: false,
                guid: None,
                guid_name: None,
                text: None,
                version_build: None,
                te_header: None,
                pe_machine: None,
                depex: None,
                compression_type: None,
                uncompressed_length: None,
            };

            let mut skip_raw_extract = false;
            match type_code {
                0x15 => {
                    let s = decode_utf16le_z(payload);
                    if !s.is_empty() && ui_string.is_none() {
                        *ui_string = Some(s.clone());
                    }
                    sec.text = Some(s);
                }
                0x14 => {
                    if payload.len() >= 2 {
                        sec.version_build = Reader::new(payload).u16_le(0);
                        sec.text = Some(decode_utf16le_z(payload.get(2..).unwrap_or(&[])));
                    } else {
                        sec.malformed = true;
                    }
                }
                0x10 | 0x11 => {
                    sec.pe_machine = parse_pe_machine(payload);
                }
                0x12 => {
                    sec.te_header = parse_te_header(payload);
                }
                0x13 | 0x1b | 0x1c => {
                    sec.depex = Some(disassemble_depex(payload));
                }
                0x18 => {
                    if payload.len() >= 16 {
                        let g = read_guid(Reader::new(payload), 0);
                        sec.guid_name = g.as_deref().and_then(well_known_guid_name);
                        sec.guid = g;
                    } else {
                        sec.malformed = true;
                    }
                }
                0x17 => {
                    if depth < self.opts.max_depth && !payload.is_empty() {
                        self.scan_stream(payload, depth + 1, 4, Some(&sec_logical), source_stream, Some(payload_off));
                    }
                }
                0x01 => {
                    if payload.len() >= 5 {
                        let pr = Reader::new(payload);
                        let uncomp_len = pr.u32_le(0);
                        let ctype = pr.u8(4).unwrap_or(0xff);
                        sec.uncompressed_length = uncomp_len;
                        sec.compression_type = Some(ctype);
                        let inner = payload.get(5..).unwrap_or(&[]);
                        if ctype == 0 {
                            if depth < self.opts.max_depth && out.len() < 4096 {
                                self.walk_sections(
                                    stream,
                                    payload_off + 5,
                                    inner.len(),
                                    depth + 1,
                                    &sec_logical,
                                    source_stream,
                                    ffs_guid,
                                    ffs_type,
                                    out,
                                    ui_string,
                                );
                            } else {
                                sec.malformed = true;
                                self.truncated = true;
                            }
                            skip_raw_extract = true;
                        } else {
                            self.note(
                                "efi_standard_compression_not_decoded",
                                sec_logical.clone(),
                                format!("compression type {ctype} is recorded without decoding"),
                            );
                        }
                    } else {
                        sec.malformed = true;
                    }
                }
                0x02 => {
                    if payload.len() >= 20 {
                        let pr = Reader::new(payload);
                        let g = read_guid(pr, 0);
                        let data_offset = usize::from(pr.u16_le(16).unwrap_or(24));
                        let inner_rel = data_offset.saturating_sub(hdr_len);
                        let inner = payload.get(inner_rel.min(payload.len())..).unwrap_or(&[]);
                        sec.guid_name = g.as_deref().and_then(well_known_guid_name);
                        sec.guid = g.clone();

                        if depth < self.opts.max_depth && self.opts.include_compressed {
                            let decoded = match g.as_deref() {
                                Some(GUID_LZMA_CUSTOM) => {
                                    let cap = self.decoded_budget.min(64 << 20);
                                    match decompress::lzma(inner, cap as u64) {
                                        Ok(buf) => {
                                            self.decoded_budget = self.decoded_budget.saturating_sub(buf.len());
                                            Some(buf)
                                        }
                                        Err(e) => {
                                            self.note("lzma_decode_failed", sec_logical.clone(), format!("LZMA decode failed: {e}"));
                                            None
                                        }
                                    }
                                }
                                Some(GUID_LZMAF86_CUSTOM) => {
                                    let cap = self.decoded_budget.min(64 << 20);
                                    match decompress::lzma(inner, cap as u64) {
                                        Ok(mut buf) => {
                                            decode_x86_bcj(&mut buf);
                                            self.decoded_budget = self.decoded_budget.saturating_sub(buf.len());
                                            Some(buf)
                                        }
                                        Err(e) => {
                                            self.note("lzmaf86_decode_failed", sec_logical.clone(), format!("LZMAF86 decode failed: {e}"));
                                            None
                                        }
                                    }
                                }
                                Some(GUID_CRC32_SECTION) => {
                                    if inner.len() >= 4 {
                                        let expected = Reader::new(inner).u32_le(0).unwrap_or(0);
                                        let body = inner.get(4..).unwrap_or(&[]);
                                        if crate::firmware::crc32(body) != expected {
                                            self.note("crc32_section_mismatch", sec_logical.clone(), "CRC32 guided section checksum mismatch");
                                        }
                                        Some(body.to_vec())
                                    } else {
                                        None
                                    }
                                }
                                _ if inner.len() >= 6 && inner[0] == 0x78 && matches!(inner[1], 0x01 | 0x5e | 0x9c | 0xda) => {
                                    let cap = self.decoded_budget.min(64 << 20);
                                    inflate(inner, true, cap as u64, true).ok().and_then(|inf| {
                                        let data = inf.data?;
                                        self.decoded_budget = self.decoded_budget.saturating_sub(data.len());
                                        Some(data)
                                    })
                                }
                                _ => None,
                            };

                            if let Some(buf) = decoded {
                                skip_raw_extract = true;
                                let stream_id = sec_logical.clone();
                                let found = self.scan_stream(&buf, depth + 1, 4, Some(&sec_logical), Some(&stream_id), Some(payload_off));
                                if found.is_empty() {
                                    self.walk_sections(&buf, 0, buf.len(), depth + 1, &sec_logical, Some(&stream_id), ffs_guid, ffs_type, out, ui_string);
                                }
                            }
                        }
                    } else {
                        sec.malformed = true;
                    }
                }
                _ => {}
            }

            if self.collect_payloads && !skip_raw_extract && !payload.is_empty() {
                let ext = match type_code {
                    0x10 => "pe32",
                    0x12 => "te",
                    0x15 => "ui.bin",
                    0x13 | 0x1b | 0x1c => "depex",
                    _ => "payload.bin",
                };
                let rel = format!("{}/section-{idx}.{ext}", parent_logical.replace(':', "-"));
                self.extractions.push(UefiExtractItem {
                    relative_path: rel,
                    bytes: payload.to_vec(),
                    sha256: sha256_lower(payload),
                    original_file_range: if source_stream.is_none() { Some((payload_off as u64, payload.len() as u64)) } else { None },
                    source_stream: source_stream.map(String::from),
                    source_kind: match type_code {
                        0x10 => "pe32-section",
                        0x12 => "te-section",
                        _ => "raw-section",
                    },
                    ffs_guid: ffs_guid.to_string(),
                    ffs_ui_string: ui_string.clone(),
                    ffs_type_name: ffs_type,
                    ffs_logical_path: parent_logical.to_string(),
                });
            }

            out.push(sec);
            self.total_sections += 1;
            let Some(next) = align4(pos.saturating_add(actual_len)) else { break };
            if next <= pos {
                break;
            }
            pos = next;
            idx += 1;
        }
    }
}

fn scan_psp_candidates(data: &[u8]) -> Vec<PspCandidate> {
    let r = Reader::new(data);
    let mut out = Vec::new();
    let mut off = 0usize;
    while off.checked_add(16).is_some_and(|e| e <= data.len()) && out.len() < 64 {
        if let Some(sig) = r.slice(off, 4)
            && matches!(sig, b"$PSP" | b"$PL2" | b"$BHD" | b"$BL2")
        {
            let total_entries = r.u32_le(off + 8).unwrap_or(0);
            if (1..=256).contains(&total_entries) {
                out.push(PspCandidate { offset: off, signature: String::from_utf8_lossy(sig).into_owned(), total_entries });
            }
        }
        off += 256;
    }
    out
}

fn scan_edk2_stores(data: &[u8], max_stores: usize) -> (Vec<Edk2VarStore>, Vec<(usize, usize)>) {
    let r = Reader::new(data);
    let mut stores = Vec::new();
    let mut covered = Vec::new();
    let mut off = 0usize;
    while off.checked_add(28).is_some_and(|e| e <= data.len()) && stores.len() < max_stores {
        let Some(g) = read_guid(r, off) else { break };
        if g == GUID_EFI_VARIABLE || g == GUID_EFI_AUTH_VARIABLE {
            let authenticated = g == GUID_EFI_AUTH_VARIABLE;
            let size = r.u32_le(off + 16).unwrap_or(0);
            let fmt = r.u8(off + 20).unwrap_or(0);
            let state = r.u8(off + 21).unwrap_or(0);
            if size >= 28 && fmt == 0x5a && matches!(state, 0xfe | 0xfc) {
                let store_end = off.saturating_add(usize::try_from(size).unwrap_or(0)).min(data.len());
                let hdr_sz = if authenticated { 60usize } else { 32usize };
                let mut vars = Vec::new();
                let mut vp = off + 28;
                while vp.checked_add(hdr_sz).is_some_and(|e| e <= store_end) && vars.len() < 4096 {
                    if r.u16_le(vp) != Some(0x55aa) {
                        break;
                    }
                    let state_raw = r.u8(vp + 2).unwrap_or(0);
                    let attributes = r.u32_le(vp + 4).unwrap_or(0);
                    let (name_size, data_size, vendor_off) = if authenticated {
                        (usize::try_from(r.u32_le(vp + 36).unwrap_or(0)).unwrap_or(0), usize::try_from(r.u32_le(vp + 40).unwrap_or(0)).unwrap_or(0), vp + 44)
                    } else {
                        (usize::try_from(r.u32_le(vp + 8).unwrap_or(0)).unwrap_or(0), usize::try_from(r.u32_le(vp + 12).unwrap_or(0)).unwrap_or(0), vp + 16)
                    };
                    let Some(name_end) = vp.checked_add(hdr_len_checked(hdr_sz, name_size)) else { break };
                    let Some(data_end) = name_end.checked_add(data_size) else { break };
                    if data_end > store_end || name_size == 0 || name_size > 4096 {
                        break;
                    }
                    let name = decode_utf16le_z(data.get(vp + hdr_sz..name_end).unwrap_or(&[]));
                    let payload = data.get(name_end..data_end).unwrap_or(&[]);
                    let vguid = read_guid(r, vendor_off).unwrap_or_default();
                    let vstate = match state_raw {
                        0x3f => "added",
                        0x3e => "in_deleted_transition",
                        0x3c | 0x3d => "deleted",
                        0x7f => "header_valid_only",
                        _ => "other",
                    };
                    vars.push(Edk2Variable {
                        offset: vp,
                        name,
                        state: vstate,
                        state_raw,
                        attributes,
                        vendor_guid_name: well_known_guid_name(&vguid),
                        vendor_guid: vguid,
                        data_offset: name_end,
                        data_length: data_size,
                        data_sha256: sha256_lower(payload),
                    });
                    let Some(next) = align4(data_end) else { break };
                    if next <= vp {
                        break;
                    }
                    vp = next;
                }
                covered.push((off, store_end - off));
                stores.push(Edk2VarStore { offset: off, store_guid: g, size, store_format: fmt, store_state: state, authenticated, variables: vars });
                off = align4(store_end).unwrap_or(data.len()).max(off + 4);
                continue;
            }
        }
        off += 4;
    }
    (stores, covered)
}

fn hdr_len_checked(a: usize, b: usize) -> usize {
    a.saturating_add(b)
}

fn scan_ami_nvar_stores(data: &[u8], max_stores: usize) -> (Vec<AmiNvarStore>, Vec<(usize, usize)>) {
    let r = Reader::new(data);
    let mut stores = Vec::new();
    let mut covered = Vec::new();
    let mut off = 0usize;
    while off.checked_add(11).is_some_and(|e| e <= data.len()) && stores.len() < max_stores {
        if r.slice(off, 4) != Some(b"NVAR") {
            off += 4;
            continue;
        }
        let store_start = off;
        let mut entries = Vec::new();
        let mut pos = off;
        while pos.checked_add(10).is_some_and(|e| e <= data.len()) && r.slice(pos, 4) == Some(b"NVAR") && entries.len() < 4096 {
            let total_size = r.u16_le(pos + 4).unwrap_or(0);
            if usize::from(total_size) < 11 || pos.checked_add(usize::from(total_size)).is_none_or(|e| e > data.len()) {
                break;
            }
            let n0 = u32::from(r.u8(pos + 6).unwrap_or(0xff));
            let n1 = u32::from(r.u8(pos + 7).unwrap_or(0xff));
            let n2 = u32::from(r.u8(pos + 8).unwrap_or(0xff));
            let next_raw = n0 | (n1 << 8) | (n2 << 16);
            let next_offset = (next_raw != 0xff_ffff).then_some(next_raw);
            let attrs = r.u8(pos + 9).unwrap_or(0);
            let valid = (attrs & 0x80) != 0;
            let data_only = (attrs & 0x08) != 0;
            let has_guid = (attrs & 0x04) != 0;
            let ascii_name = (attrs & 0x02) != 0;

            let end = pos + usize::from(total_size);
            let mut cur = pos + 10;
            let mut guid = None;
            let mut guid_index = None;
            let mut name = None;
            if !data_only {
                if has_guid && cur.checked_add(16).is_some_and(|e| e <= end) {
                    guid = read_guid(r, cur);
                    cur += 16;
                } else if cur < end {
                    guid_index = r.u8(cur);
                    cur += 1;
                }
                if cur < end {
                    if ascii_name {
                        let rest = data.get(cur..end).unwrap_or(&[]);
                        if let Some(nul) = rest.iter().position(|&b| b == 0) {
                            name = Some(String::from_utf8_lossy(rest.get(..nul).unwrap_or(&[])).into_owned());
                            cur += nul + 1;
                        }
                    } else {
                        let rest = data.get(cur..end).unwrap_or(&[]);
                        if let Some(nul_pair) = rest.as_chunks::<2>().0.iter().position(|&c| c == [0, 0]) {
                            let nlen = nul_pair * 2;
                            name = Some(decode_utf16le_z(rest.get(..nlen).unwrap_or(&[])));
                            cur += nlen + 2;
                        }
                    }
                }
            }
            let payload = data.get(cur..end).unwrap_or(&[]);
            entries.push(AmiNvarEntry {
                offset: pos,
                total_size,
                next_offset,
                attributes: attrs,
                valid,
                name,
                guid_index,
                guid,
                data_offset: cur,
                data_length: payload.len(),
                data_sha256: sha256_lower(payload),
            });
            pos = end;
        }
        if !entries.is_empty() {
            let store_len = pos - store_start;
            covered.push((store_start, store_len));
            stores.push(AmiNvarStore { offset: store_start, length: store_len, entries });
            off = align4(pos).unwrap_or(data.len()).max(store_start + 4);
        } else {
            off += 4;
        }
    }
    (stores, covered)
}

fn compute_unknown_regions(data: &[u8], mut covered: Vec<(usize, usize)>) -> Vec<FlashSpan> {
    covered.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (s, len) in covered {
        let e = s.saturating_add(len).min(data.len());
        match merged.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => merged.push((s, e)),
        }
    }
    let mut out = Vec::new();
    let mut cur = 0usize;
    for (s, e) in merged.into_iter().chain(std::iter::once((data.len(), data.len()))) {
        if s > cur {
            let gap = data.get(cur..s).unwrap_or(&[]);
            let erased = gap.iter().all(|&b| b == 0xff) || gap.iter().all(|&b| b == 0x00);
            if !erased && out.len() < 256 {
                out.push(FlashSpan { offset: cur, length: s - cur });
            }
        }
        cur = cur.max(e);
    }
    out
}

/// Inspect UEFI firmware volumes, FFS files, section chains, AMD PSP candidates, and EDK2/AMI
/// NVRAM stores. When `collect_payloads` is `true`, extracted file/section payloads are returned.
pub fn inspect_with_extractions(data: &[u8], opts: &UefiOptions, collect_payloads: bool) -> Result<(UefiReport, Vec<UefiExtractItem>), FormatError> {
    if data.is_empty() {
        return Err(FormatError::Truncated("empty UEFI image".into()));
    }
    let image_sha256 = sha256_lower(data);
    let mut ctx = WalkCtx {
        opts,
        volumes: Vec::new(),
        integrity: Vec::new(),
        extractions: Vec::new(),
        collect_payloads,
        total_files: 0,
        total_sections: 0,
        decoded_budget: opts.max_decoded_bytes,
        truncated: false,
    };

    let mut covered = ctx.scan_stream(data, 0, 8, None, None, None);
    let psp_candidates = scan_psp_candidates(data);
    let (edk2_stores, edk2_cov) = scan_edk2_stores(data, opts.max_stores);
    let (stores, ami_cov) = scan_ami_nvar_stores(data, opts.max_stores);
    covered.extend(edk2_cov);
    covered.extend(ami_cov);

    let unknown_regions = compute_unknown_regions(data, covered);
    let entry_basis = if ctx.volumes.first().is_some_and(|v| v.offset == 0) {
        "fv-at-zero"
    } else if !ctx.volumes.is_empty() {
        "fv-scan"
    } else if !edk2_stores.is_empty() || !stores.is_empty() {
        "nvram-only"
    } else {
        "none"
    };

    let edk2_var_count: usize = edk2_stores.iter().map(|s| s.variables.len()).sum();
    let ami_entry_count: usize = stores.iter().map(|s| s.entries.len()).sum();
    let counts = UefiCounts {
        volume_count: ctx.volumes.len(),
        ffs_file_count: ctx.total_files,
        section_count: ctx.total_sections,
        edk2_store_count: edk2_stores.len(),
        edk2_variable_count: edk2_var_count,
        ami_nvar_store_count: stores.len(),
        ami_nvar_entry_count: ami_entry_count,
        psp_candidate_count: psp_candidates.len(),
        unknown_region_count: unknown_regions.len(),
    };

    // Map summary by volume GUID counts (useful sanity check kept deterministic).
    let _by_fs: BTreeMap<&str, usize> = BTreeMap::new();

    Ok((
        UefiReport {
            image_sha256,
            input_size: data.len(),
            entry_basis,
            counts,
            firmware_volumes: ctx.volumes,
            psp_candidates,
            edk2_stores,
            stores,
            unknown_regions,
            integrity: ctx.integrity,
            truncated: ctx.truncated,
        },
        ctx.extractions,
    ))
}

/// Inspect without cloning extraction payloads.
pub fn inspect(data: &[u8], opts: &UefiOptions) -> Result<UefiReport, FormatError> {
    inspect_with_extractions(data, opts, false).map(|(r, _)| r)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() / 2);
        let bytes = s.as_bytes();
        let mut i = 0;
        while i + 1 < bytes.len() {
            let chunk = std::str::from_utf8(&bytes[i..i + 2]).unwrap();
            out.push(u8::from_str_radix(chunk, 16).unwrap());
            i += 2;
        }
        out
    }

    fn build_sample_uefi_and_nvram() -> Vec<u8> {
        let ffs2 = hex_decode("78e58c8c3d8a1c4f9935896185c32dd3");
        // USER_INTERFACE section
        let mut ui_bytes = Vec::new();
        for u in "SampleDxe\0".encode_utf16() {
            ui_bytes.extend_from_slice(&u.to_le_bytes());
        }
        let mut sec_ui = (((0x15u32) << 24) | (4 + ui_bytes.len() as u32)).to_le_bytes().to_vec();
        sec_ui.extend_from_slice(&ui_bytes);
        while !sec_ui.len().is_multiple_of(4) {
            sec_ui.push(0);
        }
        // DXE_DEPEX section: TRUE END
        let sec_depex = {
            let mut v = (((0x13u32) << 24) | 6u32).to_le_bytes().to_vec();
            v.extend_from_slice(&[0x06, 0x08, 0x00, 0x00]);
            v
        };
        // TE section ("VZ" header)
        let mut te = vec![0u8; 40];
        te[0..2].copy_from_slice(b"VZ");
        te[2..4].copy_from_slice(&0x8664u16.to_le_bytes());
        te[4] = 2;
        let mut sec_te = (((0x12u32) << 24) | (4 + te.len() as u32)).to_le_bytes().to_vec();
        sec_te.extend_from_slice(&te);
        // RAW section
        let raw_payload = b"HELLO_UEFI_PAYLOAD";
        let mut sec_raw = (((0x19u32) << 24) | (4 + raw_payload.len() as u32)).to_le_bytes().to_vec();
        sec_raw.extend_from_slice(raw_payload);

        let mut body = Vec::new();
        body.extend_from_slice(&sec_ui);
        body.extend_from_slice(&sec_depex);
        body.extend_from_slice(&sec_te);
        body.extend_from_slice(&sec_raw);

        let file_guid = hex_decode("112233445566778899aabbccddeeff00");
        let total_ffs_len = 24 + body.len();
        let mut hdr = Vec::with_capacity(24);
        hdr.extend_from_slice(&file_guid);
        hdr.push(0);
        hdr.push(0);
        hdr.push(0x07); // DRIVER
        hdr.push(0x00);
        hdr.push((total_ffs_len & 0xff) as u8);
        hdr.push(((total_ffs_len >> 8) & 0xff) as u8);
        hdr.push(((total_ffs_len >> 16) & 0xff) as u8);
        let h_sum = (0u8).wrapping_sub(hdr.iter().fold(0u8, |a, &b| a.wrapping_add(b)));
        hdr[16] = h_sum;
        hdr[17] = 0xaa;
        hdr.push(0xf8);

        let mut img = vec![0xffu8; 0x1000];
        img[..0x48].fill(0);
        img[16..32].copy_from_slice(&ffs2);
        img[32..40].copy_from_slice(&0x1000u64.to_le_bytes());
        img[40..44].copy_from_slice(b"_FVH");
        img[44..48].copy_from_slice(&0x0000_0800u32.to_le_bytes());
        img[48..50].copy_from_slice(&0x48u16.to_le_bytes());
        img[55] = 2;
        img[56..60].copy_from_slice(&1u32.to_le_bytes());
        img[60..64].copy_from_slice(&0x1000u32.to_le_bytes());
        let sum16 = img[..0x48].as_chunks::<2>().0.iter().fold(0u16, |a, &c| a.wrapping_add(u16::from_le_bytes(c)));
        img[50..52].copy_from_slice(&0u16.wrapping_sub(sum16).to_le_bytes());
        img[0x48..0x48 + hdr.len()].copy_from_slice(&hdr);
        img[0x48 + hdr.len()..0x48 + hdr.len() + body.len()].copy_from_slice(&body);

        // Append EDK2 VARIABLE_STORE_HEADER
        let store_guid = hex_decode("1636cfdd7532644198b6fe85707ffe7d");
        let vendor_guid = hex_decode("61dfbe841193d211aa0d00e098032b8c");
        let mut vname = Vec::new();
        for u in "BootOrder\0".encode_utf16() {
            vname.extend_from_slice(&u.to_le_bytes());
        }
        let vdata = [1u8, 0, 2, 0];
        let mut entry = Vec::new();
        entry.extend_from_slice(&0x55aau16.to_le_bytes());
        entry.push(0x3f);
        entry.push(0);
        entry.extend_from_slice(&7u32.to_le_bytes());
        entry.extend_from_slice(&(vname.len() as u32).to_le_bytes());
        entry.extend_from_slice(&(vdata.len() as u32).to_le_bytes());
        entry.extend_from_slice(&vendor_guid);
        entry.extend_from_slice(&vname);
        entry.extend_from_slice(&vdata);
        while !entry.len().is_multiple_of(4) {
            entry.push(0xff);
        }
        let store_size = 28 + entry.len() + 32;
        let mut store = vec![0xffu8; store_size];
        store[0..16].copy_from_slice(&store_guid);
        store[16..20].copy_from_slice(&(store_size as u32).to_le_bytes());
        store[20] = 0x5a;
        store[21] = 0xfe;
        store[22..24].copy_from_slice(&0u16.to_le_bytes());
        store[24..28].copy_from_slice(&0u32.to_le_bytes());
        store[28..28 + entry.len()].copy_from_slice(&entry);
        img.extend_from_slice(&store);

        // Append AMI NVAR entry
        let nvar_name = b"AmiVar\0";
        let nvar_val = b"\x01\x02";
        let nvar_sz = (10 + 1 + nvar_name.len() + nvar_val.len()) as u16;
        img.extend_from_slice(b"NVAR");
        img.extend_from_slice(&nvar_sz.to_le_bytes());
        img.extend_from_slice(&[0xff, 0xff, 0xff]);
        img.push(0x82); // VALID | ASCII_NAME
        img.push(0x01); // guid index
        img.extend_from_slice(nvar_name);
        img.extend_from_slice(nvar_val);
        img
    }

    #[test]
    fn maps_fv_ffs_sections_extractions_and_nvram() {
        let img = build_sample_uefi_and_nvram();
        let (rep, items) = inspect_with_extractions(&img, &UefiOptions::default(), true).expect("valid UEFI image");
        assert_eq!(rep.entry_basis, "fv-at-zero");
        assert_eq!(rep.counts.volume_count, 1);
        assert_eq!(rep.counts.ffs_file_count, 1);
        assert_eq!(rep.counts.section_count, 4);
        let ffs = &rep.firmware_volumes[0].ffs_files[0];
        assert_eq!(ffs.guid, "44332211-6655-8877-99aa-bbccddeeff00");
        assert_eq!(ffs.ui_string.as_deref(), Some("SampleDxe"));
        assert!(ffs.header_checksum_valid);
        assert_eq!(ffs.sections[1].depex, Some(vec!["TRUE".into(), "END".into()]));
        assert_eq!(ffs.sections[2].te_header.as_ref().map(|t| t.machine), Some(0x8664));
        assert_eq!(items.len(), 4);
        assert_eq!(rep.edk2_stores.len(), 1);
        assert_eq!(rep.edk2_stores[0].variables[0].name, "BootOrder");
        assert_eq!(rep.stores.len(), 1);
        assert_eq!(rep.stores[0].entries[0].name.as_deref(), Some("AmiVar"));
    }

    #[test]
    fn hostile_uefi_mutations_do_not_panic() {
        let img = build_sample_uefi_and_nvram();
        for m in breakitdown_testkit::mutations(&img).into_iter().step_by(8) {
            let _ = inspect_with_extractions(&m, &UefiOptions::default(), false);
        }
    }

    #[test]
    fn deeply_nested_uncompressed_section_stops_at_max_depth() {
        // Nest 64 uncompressed encapsulation sections (type 0x01, ctype 0).
        let mut inner = vec![0x04, 0x00, 0x00, 0x10]; // minimal 4-byte leaf section
        for _ in 0..64 {
            let total = 4 + 5 + inner.len();
            let mut sec = vec![(total & 0xff) as u8, ((total >> 8) & 0xff) as u8, ((total >> 16) & 0xff) as u8, 0x01];
            sec.extend_from_slice(&(inner.len() as u32).to_le_bytes());
            sec.push(0); // ctype = 0 (uncompressed recursion)
            sec.extend_from_slice(&inner);
            inner = sec;
        }
        let opts = UefiOptions { max_depth: 6, ..Default::default() };
        let mut w = WalkCtx {
            opts: &opts,
            volumes: Vec::new(),
            integrity: Vec::new(),
            extractions: Vec::new(),
            collect_payloads: false,
            total_files: 0,
            total_sections: 0,
            decoded_budget: 1024 * 1024,
            truncated: false,
        };
        let mut out = Vec::new();
        let mut ui = None;
        w.walk_sections(&inner, 0, inner.len(), 0, "fv0/ffs0", None, "fv0", "driver", &mut out, &mut ui);
        assert!(w.truncated, "deep ctype=0 encapsulation must stop at max_depth and mark truncated");
    }
}
