//! Pure-Rust Flattened DeviceTree Blob (`.dtb`, FDT v16/v17+ backwards-compatible with v17)
//! parser. Bounded, zero-`unsafe`, zero-panic, and `wasm32-unknown-unknown`-safe.

use crate::bytes::Reader;
use crate::common::FormatError;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const FDT_MAGIC: u32 = 0xd00d_feed;
pub const FDT_BEGIN_NODE: u32 = 1;
pub const FDT_END_NODE: u32 = 2;
pub const FDT_PROP: u32 = 3;
pub const FDT_NOP: u32 = 4;
pub const FDT_END: u32 = 9;

pub const DEFAULT_MAX_NODES: usize = 8_192;
pub const DEFAULT_MAX_PROPERTIES: usize = 32_768;
pub const DEFAULT_MAX_DEPTH: usize = 64;
pub const DEFAULT_MAX_DECODED_BYTES: usize = 32 << 20;
pub const MAX_PROP_HEX_PREVIEW_BYTES: usize = 256;

/// Resource limits for [`inspect`].
#[derive(Debug, Clone, Copy)]
pub struct FdtLimits {
    pub max_nodes: usize,
    pub max_properties: usize,
    pub max_depth: usize,
    pub max_decoded_bytes: usize,
}

impl Default for FdtLimits {
    fn default() -> Self {
        Self {
            max_nodes: DEFAULT_MAX_NODES,
            max_properties: DEFAULT_MAX_PROPERTIES,
            max_depth: DEFAULT_MAX_DEPTH,
            max_decoded_bytes: DEFAULT_MAX_DECODED_BYTES,
        }
    }
}

/// Validated 40-byte big-endian FDT header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FdtHeader {
    pub magic: u32,
    pub totalsize: u32,
    pub off_dt_struct: u32,
    pub off_dt_strings: u32,
    pub off_mem_rsvmap: u32,
    pub version: u32,
    pub last_comp_version: u32,
    pub boot_cpuid_phys: u32,
    pub size_dt_strings: u32,
    pub size_dt_struct: u32,
}

/// One memory reservation entry (`off_mem_rsvmap`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FdtReservation {
    pub offset: usize,
    pub address: String,
    pub size: String,
}

/// One decoded `reg` `(address, optional size)` tuple using parent `#address-cells`/`#size-cells`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FdtRegEntry {
    pub address: String,
    pub size: Option<String>,
}

/// Derived interpretation of a property value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FdtDerived {
    pub confidence: &'static str,
    pub strings: Option<Vec<String>>,
    pub cells: Option<Vec<u32>>,
    pub reg: Option<Vec<FdtRegEntry>>,
}

/// One devicetree node property.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FdtProperty {
    pub name: String,
    pub offset: usize,
    pub bytes: usize,
    pub hex: String,
    pub truncated: bool,
    pub derived: FdtDerived,
}

/// One devicetree node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FdtNode {
    pub path: String,
    pub parent: Option<String>,
    pub offset: usize,
    pub properties: Vec<FdtProperty>,
}

/// One selected single-cell phandle cross-reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FdtPhandleRef {
    pub from_path: String,
    pub property: String,
    pub phandle: u32,
    pub target_path: Option<String>,
    pub resolved: bool,
}

/// Selected summary of `/chosen`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FdtChosen {
    pub bootargs: Option<String>,
    pub stdout_path: Option<String>,
    pub properties_count: usize,
}

/// Summary statistics for an inspected devicetree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FdtSummary {
    pub node_count: usize,
    pub property_count: usize,
    pub reservation_count: usize,
    pub phandle_count: usize,
    pub reference_count: usize,
    pub unresolved_phandle_count: usize,
    pub duplicate_phandles: Vec<u32>,
    pub root_compatible: Vec<String>,
}

/// Complete FDT inspection report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FdtReport {
    pub sha256: String,
    pub blob_bytes: usize,
    pub header: FdtHeader,
    pub reservations: Vec<FdtReservation>,
    pub aliases: BTreeMap<String, String>,
    pub chosen: Option<FdtChosen>,
    pub nodes: Vec<FdtNode>,
    pub references: Vec<FdtPhandleRef>,
    pub summary: FdtSummary,
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 0x0f)] as char);
    }
    out
}

pub(crate) fn sha256_lower(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex_lower(&h.finalize())
}

fn align4(n: usize) -> Result<usize, FormatError> {
    n.checked_add(3).map(|v| v & !3).ok_or_else(|| FormatError::Malformed("offset overflow aligning to 4 bytes".into()))
}

fn is_known_string_prop(name: &str, in_aliases: bool) -> bool {
    in_aliases
        || matches!(
            name,
            "compatible"
                | "model"
                | "status"
                | "device_type"
                | "label"
                | "stdout-path"
                | "stdin-path"
                | "bootargs"
                | "clock-names"
                | "reg-names"
                | "interrupt-names"
                | "pinctrl-names"
                | "dma-names"
                | "reset-names"
                | "phy-names"
                | "phy-mode"
                | "clock-output-names"
                | "description"
                | "type"
                | "arch"
                | "os"
                | "compression"
                | "algo"
                | "default"
                | "kernel"
                | "ramdisk"
                | "fdt"
                | "loadables"
        )
}

fn is_known_cell_prop(name: &str) -> bool {
    name.starts_with('#')
        || matches!(
            name,
            "phandle"
                | "linux,phandle"
                | "interrupts"
                | "interrupt-parent"
                | "reg"
                | "virtual-reg"
                | "clocks"
                | "ranges"
                | "dma-ranges"
                | "load"
                | "entry"
                | "data-offset"
                | "data-position"
                | "data-size"
        )
}

fn is_single_cell_phandle_ref(name: &str) -> bool {
    matches!(name, "interrupt-parent" | "msi-parent" | "phy-handle" | "phy" | "memory-region" | "power-domains" | "clocks") || name.ends_with("-supply")
}

fn decode_string_list(raw: &[u8], force_check: bool) -> Option<Vec<String>> {
    if raw.is_empty() || raw.last() != Some(&0) {
        return None;
    }
    if raw == [0] {
        return if force_check { Some(vec![String::new()]) } else { None };
    }
    let body = raw.get(..raw.len() - 1)?;
    let mut out = Vec::new();
    for seg in body.split(|&b| b == 0) {
        if seg.is_empty() {
            return None;
        }
        if !seg.iter().all(|&b| (0x20..=0x7e).contains(&b) || b == b'\t' || b == b'\n') {
            return None;
        }
        let s = std::str::from_utf8(seg).ok()?;
        out.push(s.to_string());
    }
    (!out.is_empty()).then_some(out)
}

fn decode_u32_cells(raw: &[u8]) -> Option<Vec<u32>> {
    if raw.is_empty() || !raw.len().is_multiple_of(4) || raw.len() > MAX_PROP_HEX_PREVIEW_BYTES {
        return None;
    }
    let mut cells = Vec::with_capacity(raw.len() / 4);
    for &arr in raw.as_chunks::<4>().0 {
        cells.push(u32::from_be_bytes(arr));
    }
    Some(cells)
}

fn read_cells_u128(slice: &[u8], count: u32) -> Option<u128> {
    let mut v = 0u128;
    for i in 0..usize::try_from(count).ok()? {
        let chunk = slice.get(i * 4..i * 4 + 4)?;
        let arr: [u8; 4] = chunk.try_into().ok()?;
        v = (v << 32) | u128::from(u32::from_be_bytes(arr));
    }
    Some(v)
}

fn decode_reg_tuples(raw: &[u8], addr_cells: u32, size_cells: u32) -> Option<Vec<FdtRegEntry>> {
    if addr_cells > 4 || size_cells > 4 {
        return None;
    }
    let tuple_cells = addr_cells.checked_add(size_cells)?;
    if tuple_cells == 0 {
        return None;
    }
    let tuple_bytes = usize::try_from(tuple_cells).ok()?.checked_mul(4)?;
    let addr_bytes = usize::try_from(addr_cells).ok()?.checked_mul(4)?;
    if raw.is_empty() || !raw.len().is_multiple_of(tuple_bytes) {
        return None;
    }
    let mut entries = Vec::with_capacity(raw.len() / tuple_bytes);
    for chunk in raw.chunks_exact(tuple_bytes) {
        let addr_slice = chunk.get(..addr_bytes)?;
        let addr = read_cells_u128(addr_slice, addr_cells)?;
        let size = if size_cells > 0 {
            let size_slice = chunk.get(addr_bytes..)?;
            Some(format!("{:#x}", read_cells_u128(size_slice, size_cells)?))
        } else {
            None
        };
        entries.push(FdtRegEntry { address: format!("{addr:#x}"), size });
    }
    Some(entries)
}

fn read_fdt_string(strings_block: &[u8], nameoff: usize) -> Result<String, FormatError> {
    let rest = strings_block
        .get(nameoff..)
        .ok_or_else(|| FormatError::Malformed(format!("FDT property name offset {nameoff:#x} exceeds strings block ({})", strings_block.len())))?;
    let end = rest.iter().position(|&b| b == 0).ok_or_else(|| FormatError::Malformed("unterminated FDT property name string".into()))?;
    let bytes = rest.get(..end).ok_or_else(|| FormatError::Malformed("invalid FDT string slice".into()))?;
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

struct OpenNode {
    index: usize,
    path: String,
    own_address_cells: Option<u32>,
    own_size_cells: Option<u32>,
}

/// Inspect a Flattened DeviceTree Blob (`.dtb`, FDT v16/v17+).
pub fn inspect(data: &[u8], limits: &FdtLimits) -> Result<FdtReport, FormatError> {
    if data.len() < 40 {
        return Err(FormatError::Truncated("FDT header requires 40 bytes".into()));
    }
    let r = Reader::new(data);
    let magic = r.u32_be(0).ok_or_else(|| FormatError::Truncated("missing FDT magic".into()))?;
    if magic != FDT_MAGIC {
        return Err(FormatError::Malformed(format!("bad FDT magic {magic:#010x}; expected {FDT_MAGIC:#010x}")));
    }
    let totalsize = r.u32_be(4).ok_or_else(|| FormatError::Truncated("missing FDT totalsize".into()))?;
    let off_dt_struct = r.u32_be(8).ok_or_else(|| FormatError::Truncated("missing off_dt_struct".into()))?;
    let off_dt_strings = r.u32_be(12).ok_or_else(|| FormatError::Truncated("missing off_dt_strings".into()))?;
    let off_mem_rsvmap = r.u32_be(16).ok_or_else(|| FormatError::Truncated("missing off_mem_rsvmap".into()))?;
    let version = r.u32_be(20).ok_or_else(|| FormatError::Truncated("missing FDT version".into()))?;
    let last_comp_version = r.u32_be(24).ok_or_else(|| FormatError::Truncated("missing last_comp_version".into()))?;
    let boot_cpuid_phys = r.u32_be(28).ok_or_else(|| FormatError::Truncated("missing boot_cpuid_phys".into()))?;
    let size_dt_strings = r.u32_be(32).ok_or_else(|| FormatError::Truncated("missing size_dt_strings".into()))?;
    let size_dt_struct = r.u32_be(36).ok_or_else(|| FormatError::Truncated("missing size_dt_struct".into()))?;

    if totalsize < 40 {
        return Err(FormatError::Malformed(format!("FDT totalsize {totalsize} is smaller than 40-byte header")));
    }
    let total_usize = usize::try_from(totalsize).map_err(|_| FormatError::TooLarge("FDT totalsize overflows usize".into()))?;
    if total_usize > data.len() {
        return Err(FormatError::Truncated(format!("FDT totalsize ({total_usize}) exceeds file size ({})", data.len())));
    }
    if last_comp_version > 17 || version < last_comp_version || version == 0 {
        return Err(FormatError::Malformed(format!("unsupported FDT version {version} (last_comp_version={last_comp_version})")));
    }
    if !off_mem_rsvmap.is_multiple_of(8) || off_mem_rsvmap < 40 || off_mem_rsvmap >= totalsize {
        return Err(FormatError::Malformed(format!("invalid off_mem_rsvmap {off_mem_rsvmap:#x}")));
    }
    if !off_dt_struct.is_multiple_of(4) || off_dt_struct < 40 {
        return Err(FormatError::Malformed(format!("invalid off_dt_struct {off_dt_struct:#x}")));
    }
    let struct_start = usize::try_from(off_dt_struct).map_err(|_| FormatError::TooLarge("off_dt_struct overflow".into()))?;
    let struct_size = usize::try_from(size_dt_struct).map_err(|_| FormatError::TooLarge("size_dt_struct overflow".into()))?;
    let struct_end = struct_start.checked_add(struct_size).ok_or_else(|| FormatError::Malformed("dt_struct bounds overflow".into()))?;
    if struct_end > total_usize {
        return Err(FormatError::Malformed("dt_struct block extends past totalsize".into()));
    }

    let strings_start = usize::try_from(off_dt_strings).map_err(|_| FormatError::TooLarge("off_dt_strings overflow".into()))?;
    let strings_size = usize::try_from(size_dt_strings).map_err(|_| FormatError::TooLarge("size_dt_strings overflow".into()))?;
    let strings_end = strings_start.checked_add(strings_size).ok_or_else(|| FormatError::Malformed("dt_strings bounds overflow".into()))?;
    if strings_end > total_usize {
        return Err(FormatError::Malformed("dt_strings block extends past totalsize".into()));
    }

    let blob = data.get(..total_usize).ok_or_else(|| FormatError::Truncated("FDT blob slice out of bounds".into()))?;
    let br = Reader::new(blob);
    let sha256 = sha256_lower(blob);

    // 1. Memory reservation map.
    let mut reservations = Vec::new();
    let mut rsv_off = usize::try_from(off_mem_rsvmap).map_err(|_| FormatError::TooLarge("off_mem_rsvmap overflow".into()))?;
    let mut saw_rsv_term = false;
    while rsv_off.checked_add(16).is_some_and(|e| e <= total_usize) {
        let addr = br.u64_be(rsv_off).ok_or_else(|| FormatError::Truncated("truncated reservation address".into()))?;
        let size = br.u64_be(rsv_off + 8).ok_or_else(|| FormatError::Truncated("truncated reservation size".into()))?;
        if addr == 0 && size == 0 {
            saw_rsv_term = true;
            break;
        }
        if reservations.len() >= limits.max_nodes {
            return Err(FormatError::TooLarge(format!("FDT memory reservations exceed max_nodes ({})", limits.max_nodes)));
        }
        reservations.push(FdtReservation { offset: rsv_off, address: format!("{addr:#x}"), size: format!("{size:#x}") });
        rsv_off += 16;
    }
    if !saw_rsv_term {
        return Err(FormatError::Malformed("FDT memory reservation map missing (0, 0) terminator".into()));
    }

    // 2. Structure tree walk.
    let strings_block = blob.get(strings_start..strings_end).ok_or_else(|| FormatError::Malformed("dt_strings slice out of bounds".into()))?;
    let mut nodes: Vec<FdtNode> = Vec::new();
    let mut stack: Vec<OpenNode> = Vec::new();
    let mut phandles: BTreeMap<u32, String> = BTreeMap::new();
    let mut duplicate_phandles: Vec<u32> = Vec::new();
    let mut pending_refs: Vec<(String, String, u32)> = Vec::new();
    let mut aliases: BTreeMap<String, String> = BTreeMap::new();
    let mut total_properties = 0usize;
    let mut decoded_bytes = 0usize;
    let mut root_count = 0usize;
    let mut saw_end = false;

    let mut pos = struct_start;
    while pos < struct_end {
        let token = br.u32_be(pos).ok_or_else(|| FormatError::Truncated("truncated FDT structure token".into()))?;
        let tok_off = pos;
        pos = pos.checked_add(4).ok_or_else(|| FormatError::Malformed("FDT offset overflow".into()))?;
        match token {
            FDT_NOP => continue,
            FDT_BEGIN_NODE => {
                if stack.len() >= limits.max_depth {
                    return Err(FormatError::TooLarge(format!("FDT depth exceeds max_depth ({})", limits.max_depth)));
                }
                if nodes.len() >= limits.max_nodes {
                    return Err(FormatError::TooLarge(format!("FDT node count exceeds max_nodes ({})", limits.max_nodes)));
                }
                let rest = blob.get(pos..struct_end).ok_or_else(|| FormatError::Truncated("truncated FDT node name".into()))?;
                let nul = rest.iter().position(|&b| b == 0).ok_or_else(|| FormatError::Malformed("unterminated FDT node name".into()))?;
                const MAX_FDT_NODE_NAME_BYTES: usize = 4096;
                if nul > MAX_FDT_NODE_NAME_BYTES {
                    return Err(FormatError::TooLarge(format!("FDT node name exceeds {MAX_FDT_NODE_NAME_BYTES} bytes")));
                }
                let name_bytes = rest.get(..nul).ok_or_else(|| FormatError::Malformed("invalid node name slice".into()))?;
                let name = std::str::from_utf8(name_bytes).map_err(|_| FormatError::Malformed("non-UTF-8 FDT node name".into()))?.to_string();
                pos = align4(pos.checked_add(nul + 1).ok_or_else(|| FormatError::Malformed("node name offset overflow".into()))?)?;
                if pos > struct_end {
                    return Err(FormatError::Malformed("padded FDT node name extends past dt_struct".into()));
                }

                let (path, parent) = if let Some(top) = stack.last() {
                    let p = if top.path == "/" { format!("/{name}") } else { format!("{}/{name}", top.path) };
                    (p, Some(top.path.clone()))
                } else {
                    root_count += 1;
                    if root_count > 1 {
                        return Err(FormatError::Malformed("multiple root nodes in FDT".into()));
                    }
                    if !name.is_empty() {
                        return Err(FormatError::Malformed(format!("FDT root node must have empty name, got {name:?}")));
                    }
                    ("/".to_string(), None)
                };

                let retained = path.len().saturating_add(parent.as_deref().map_or(0, str::len));
                decoded_bytes = decoded_bytes.saturating_add(retained);
                if decoded_bytes > limits.max_decoded_bytes {
                    return Err(FormatError::TooLarge(format!("FDT decoded bytes exceed limit ({})", limits.max_decoded_bytes)));
                }

                let index = nodes.len();
                nodes.push(FdtNode { path: path.clone(), parent, offset: tok_off, properties: Vec::new() });
                stack.push(OpenNode { index, path, own_address_cells: None, own_size_cells: None });
            }
            FDT_END_NODE => {
                if stack.pop().is_none() {
                    return Err(FormatError::Malformed("unexpected FDT_END_NODE with empty node stack".into()));
                }
            }
            FDT_PROP => {
                if stack.is_empty() {
                    return Err(FormatError::Malformed("FDT_PROP outside of any node".into()));
                }
                if total_properties >= limits.max_properties {
                    return Err(FormatError::TooLarge(format!("FDT property count exceeds max_properties ({})", limits.max_properties)));
                }
                if pos.checked_add(8).is_none_or(|e| e > struct_end) {
                    return Err(FormatError::Truncated("truncated FDT_PROP header".into()));
                }
                let prop_len = br.u32_be(pos).ok_or_else(|| FormatError::Truncated("missing prop len".into()))?;
                let nameoff = br.u32_be(pos + 4).ok_or_else(|| FormatError::Truncated("missing prop nameoff".into()))?;
                pos = pos.checked_add(8).ok_or_else(|| FormatError::Malformed("prop header overflow".into()))?;
                let prop_len_usize = usize::try_from(prop_len).map_err(|_| FormatError::TooLarge("property length overflows usize".into()))?;
                let val_end = pos.checked_add(prop_len_usize).ok_or_else(|| FormatError::Malformed("property value overflow".into()))?;
                if val_end > struct_end {
                    return Err(FormatError::Truncated("FDT property value extends past dt_struct".into()));
                }
                let raw = blob.get(pos..val_end).ok_or_else(|| FormatError::Truncated("property slice out of bounds".into()))?;
                pos = align4(val_end)?;
                if pos > struct_end {
                    return Err(FormatError::Malformed("padded FDT property value extends past dt_struct".into()));
                }

                let nameoff_usize = usize::try_from(nameoff).map_err(|_| FormatError::TooLarge("nameoff overflow".into()))?;
                let name = read_fdt_string(strings_block, nameoff_usize)?;
                decoded_bytes = decoded_bytes.saturating_add(name.len()).saturating_add(raw.len());
                if decoded_bytes > limits.max_decoded_bytes {
                    return Err(FormatError::TooLarge(format!("FDT decoded bytes exceed limit ({})", limits.max_decoded_bytes)));
                }

                // Parent's #address-cells / #size-cells govern this node's `reg`.
                let (parent_addr_cells, parent_size_cells) = if stack.len() >= 2 {
                    let parent_open = stack.get(stack.len() - 2);
                    (parent_open.and_then(|p| p.own_address_cells).unwrap_or(2), parent_open.and_then(|p| p.own_size_cells).unwrap_or(1))
                } else {
                    (2, 1)
                };

                let node_path = stack.last().map(|o| o.path.clone()).unwrap_or_default();
                let node_index = stack.last().map(|o| o.index).unwrap_or(0);
                let in_aliases = node_path == "/aliases";

                let force_str = is_known_string_prop(&name, in_aliases);
                let strings = decode_string_list(raw, force_str);
                let cells = if strings.is_none() || is_known_cell_prop(&name) { decode_u32_cells(raw) } else { None };
                let reg = if name == "reg" { decode_reg_tuples(raw, parent_addr_cells, parent_size_cells) } else { None };

                if raw.len() == 4
                    && let Ok(arr) = <[u8; 4]>::try_from(raw)
                {
                    let val = u32::from_be_bytes(arr);
                    if name == "#address-cells"
                        && let Some(top) = stack.last_mut()
                    {
                        top.own_address_cells = Some(val);
                    } else if name == "#size-cells"
                        && let Some(top) = stack.last_mut()
                    {
                        top.own_size_cells = Some(val);
                    } else if (name == "phandle" || name == "linux,phandle") && val != 0 && val != u32::MAX {
                        if let Some(prev) = phandles.insert(val, node_path.clone())
                            && prev != node_path
                            && !duplicate_phandles.contains(&val)
                        {
                            duplicate_phandles.push(val);
                        }
                    } else if is_single_cell_phandle_ref(&name) && val != 0 {
                        pending_refs.push((node_path.clone(), name.clone(), val));
                    }
                }

                if in_aliases && let Some(first) = strings.as_ref().and_then(|v| v.first()) {
                    aliases.insert(name.clone(), first.clone());
                }

                let truncated = raw.len() > MAX_PROP_HEX_PREVIEW_BYTES;
                let preview = raw.get(..raw.len().min(MAX_PROP_HEX_PREVIEW_BYTES)).unwrap_or(&[]);
                let prop = FdtProperty {
                    name,
                    offset: tok_off,
                    bytes: raw.len(),
                    hex: hex_lower(preview),
                    truncated,
                    derived: FdtDerived { confidence: "derived", strings, cells, reg },
                };
                if let Some(node) = nodes.get_mut(node_index) {
                    node.properties.push(prop);
                }
                total_properties += 1;
            }
            FDT_END => {
                saw_end = true;
                break;
            }
            other => {
                return Err(FormatError::Malformed(format!("unknown FDT structure token {other:#010x} at offset {tok_off:#x}")));
            }
        }
    }

    if !saw_end {
        return Err(FormatError::Malformed("FDT dt_struct missing FDT_END token".into()));
    }
    if !stack.is_empty() {
        return Err(FormatError::Malformed(format!("FDT dt_struct has {} unclosed node(s)", stack.len())));
    }
    if nodes.is_empty() {
        return Err(FormatError::Malformed("FDT contains no root node".into()));
    }

    let mut references = Vec::with_capacity(pending_refs.len());
    let mut unresolved_phandle_count = 0usize;
    for (from_path, property, phandle) in pending_refs {
        let target_path = phandles.get(&phandle).cloned();
        let resolved = target_path.is_some();
        if !resolved {
            unresolved_phandle_count += 1;
        }
        references.push(FdtPhandleRef { from_path, property, phandle, target_path, resolved });
    }

    let root_compatible =
        nodes.first().and_then(|n| n.properties.iter().find(|p| p.name == "compatible")).and_then(|p| p.derived.strings.clone()).unwrap_or_default();

    let chosen = nodes.iter().find(|n| n.path == "/chosen").map(|n| FdtChosen {
        bootargs: n.properties.iter().find(|p| p.name == "bootargs").and_then(|p| p.derived.strings.as_ref()?.first().cloned()),
        stdout_path: n.properties.iter().find(|p| p.name == "stdout-path").and_then(|p| p.derived.strings.as_ref()?.first().cloned()),
        properties_count: n.properties.len(),
    });

    duplicate_phandles.sort_unstable();
    let summary = FdtSummary {
        node_count: nodes.len(),
        property_count: total_properties,
        reservation_count: reservations.len(),
        phandle_count: phandles.len(),
        reference_count: references.len(),
        unresolved_phandle_count,
        duplicate_phandles,
        root_compatible,
    };

    Ok(FdtReport {
        sha256,
        blob_bytes: total_usize,
        header: FdtHeader {
            magic,
            totalsize,
            off_dt_struct,
            off_dt_strings,
            off_mem_rsvmap,
            version,
            last_comp_version,
            boot_cpuid_phys,
            size_dt_strings,
            size_dt_struct,
        },
        reservations,
        aliases,
        chosen,
        nodes,
        references,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pad4(buf: &mut Vec<u8>) {
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
    }

    fn build_sample_fdt() -> Vec<u8> {
        let mut strings = Vec::new();
        let mut offs = BTreeMap::new();
        let mut s_off = |name: &str| -> u32 {
            if let Some(&o) = offs.get(name) {
                return o;
            }
            let o = strings.len() as u32;
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
            offs.insert(name.to_string(), o);
            o
        };
        let mut st = Vec::new();
        let begin = |st: &mut Vec<u8>, name: &str| {
            st.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
            st.extend_from_slice(name.as_bytes());
            st.push(0);
            pad4(st);
        };
        let end = |st: &mut Vec<u8>| st.extend_from_slice(&FDT_END_NODE.to_be_bytes());
        let prop = |st: &mut Vec<u8>, name_off: u32, val: &[u8]| {
            st.extend_from_slice(&FDT_PROP.to_be_bytes());
            st.extend_from_slice(&(val.len() as u32).to_be_bytes());
            st.extend_from_slice(&name_off.to_be_bytes());
            st.extend_from_slice(val);
            pad4(st);
        };

        let (k_compat, k_ac, k_sc, k_ser0, k_bootargs, k_stdout, k_ph, k_reg, k_ip, k_irq, k_status, k_phy) = (
            s_off("compatible"),
            s_off("#address-cells"),
            s_off("#size-cells"),
            s_off("serial0"),
            s_off("bootargs"),
            s_off("stdout-path"),
            s_off("phandle"),
            s_off("reg"),
            s_off("interrupt-parent"),
            s_off("interrupts"),
            s_off("status"),
            s_off("phy-handle"),
        );

        begin(&mut st, "");
        prop(&mut st, k_compat, b"vendor,board\0generic,soc\0");
        prop(&mut st, k_ac, &1u32.to_be_bytes());
        prop(&mut st, k_sc, &1u32.to_be_bytes());
        begin(&mut st, "aliases");
        prop(&mut st, k_ser0, b"/soc/uart@10000000\0");
        end(&mut st);
        begin(&mut st, "chosen");
        prop(&mut st, k_bootargs, b"console=ttyS0,115200\0");
        prop(&mut st, k_stdout, b"serial0:115200n8\0");
        end(&mut st);
        begin(&mut st, "soc");
        prop(&mut st, k_ac, &1u32.to_be_bytes());
        prop(&mut st, k_sc, &1u32.to_be_bytes());
        begin(&mut st, "intc@20000000");
        prop(&mut st, k_compat, b"arm,gic-400\0");
        prop(&mut st, k_ph, &1u32.to_be_bytes());
        let mut r = Vec::new();
        r.extend_from_slice(&0x2000_0000u32.to_be_bytes());
        r.extend_from_slice(&0x1000u32.to_be_bytes());
        prop(&mut st, k_reg, &r);
        end(&mut st);
        begin(&mut st, "uart@10000000");
        prop(&mut st, k_compat, b"ns16550a\0");
        let mut ur = Vec::new();
        ur.extend_from_slice(&0x1000_0000u32.to_be_bytes());
        ur.extend_from_slice(&0x100u32.to_be_bytes());
        prop(&mut st, k_reg, &ur);
        prop(&mut st, k_ip, &1u32.to_be_bytes());
        prop(&mut st, k_irq, &42u32.to_be_bytes());
        prop(&mut st, k_status, b"okay\0");
        prop(&mut st, k_phy, &99u32.to_be_bytes());
        end(&mut st);
        end(&mut st);
        end(&mut st);
        st.extend_from_slice(&FDT_END.to_be_bytes());

        let mut rsv = Vec::new();
        rsv.extend_from_slice(&0x8000_0000u64.to_be_bytes());
        rsv.extend_from_slice(&0x1_0000u64.to_be_bytes());
        rsv.extend_from_slice(&[0u8; 16]);

        let off_rsv = 40u32;
        let off_struct = off_rsv + rsv.len() as u32;
        let off_strings = off_struct + st.len() as u32;
        let totalsize = off_strings + strings.len() as u32;
        let mut out = Vec::with_capacity(totalsize as usize);
        for w in [FDT_MAGIC, totalsize, off_struct, off_strings, off_rsv, 17, 16, 0, strings.len() as u32, st.len() as u32] {
            out.extend_from_slice(&w.to_be_bytes());
        }
        out.extend_from_slice(&rsv);
        out.extend_from_slice(&st);
        out.extend_from_slice(&strings);
        out
    }

    #[test]
    fn parses_fdt_v17_tree_reg_aliases_and_phandle_refs() {
        let dtb = build_sample_fdt();
        let rep = inspect(&dtb, &FdtLimits::default()).expect("valid FDT");
        assert_eq!(rep.header.version, 17);
        assert_eq!(rep.header.totalsize as usize, dtb.len());
        assert_eq!(rep.reservations.len(), 1);
        assert_eq!(rep.reservations[0].address, "0x80000000");
        assert_eq!(rep.reservations[0].size, "0x10000");
        assert_eq!(rep.aliases.get("serial0").map(String::as_str), Some("/soc/uart@10000000"));
        assert_eq!(rep.chosen.as_ref().and_then(|c| c.bootargs.as_deref()), Some("console=ttyS0,115200"));
        assert_eq!(rep.summary.node_count, 6);
        assert_eq!(rep.summary.root_compatible, vec!["vendor,board", "generic,soc"]);

        let uart = rep.nodes.iter().find(|n| n.path == "/soc/uart@10000000").expect("uart node");
        let reg = uart.properties.iter().find(|p| p.name == "reg").expect("reg prop");
        assert_eq!(reg.derived.reg, Some(vec![FdtRegEntry { address: "0x10000000".into(), size: Some("0x100".into()) }]));
        assert_eq!(rep.summary.reference_count, 2);
        assert_eq!(rep.summary.unresolved_phandle_count, 1);
        assert!(rep.references.iter().any(|r| r.property == "interrupt-parent" && r.resolved && r.target_path.as_deref() == Some("/soc/intc@20000000")));
        assert!(rep.references.iter().any(|r| r.property == "phy-handle" && !r.resolved && r.phandle == 99));
    }

    #[test]
    fn rejects_malformed_and_survives_mutations() {
        assert!(inspect(&[], &FdtLimits::default()).is_err());
        assert!(inspect(&[0u8; 40], &FdtLimits::default()).is_err());
        let dtb = build_sample_fdt();
        let tight = FdtLimits { max_depth: 2, ..FdtLimits::default() };
        assert!(inspect(&dtb, &tight).is_err());
        for m in breakitdown_testkit::mutations(&dtb).into_iter().step_by(3) {
            let _ = inspect(&m, &FdtLimits::default());
        }
    }

    #[test]
    fn deep_fdt_with_long_node_names_is_bounded() {
        let mut st = Vec::new();
        let long_name = "a".repeat(500);
        for _ in 0..20 {
            st.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
            st.extend_from_slice(long_name.as_bytes());
            st.push(0);
            while st.len() % 4 != 0 {
                st.push(0);
            }
        }
        for _ in 0..20 {
            st.extend_from_slice(&FDT_END_NODE.to_be_bytes());
        }
        st.extend_from_slice(&FDT_END.to_be_bytes());
        let off_rsv = 40u32;
        let rsv = [0u8; 16];
        let off_struct = off_rsv + rsv.len() as u32;
        let off_strings = off_struct + st.len() as u32;
        let totalsize = off_strings;
        let mut dtb = Vec::with_capacity(totalsize as usize);
        for w in [FDT_MAGIC, totalsize, off_struct, off_strings, off_rsv, 17, 16, 0, 0, st.len() as u32] {
            dtb.extend_from_slice(&w.to_be_bytes());
        }
        dtb.extend_from_slice(&rsv);
        dtb.extend_from_slice(&st);
        let tight = FdtLimits { max_decoded_bytes: 2048, ..FdtLimits::default() };
        assert!(inspect(&dtb, &tight).is_err(), "quadratic path amplification must be capped by max_decoded_bytes");
    }
}
