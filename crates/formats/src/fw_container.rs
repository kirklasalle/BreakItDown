//! Pure-Rust embedded, boot-image, flash, and kernel container inspector:
//! - U-Boot legacy `uImage` (`0x2705_1956`)
//! - U-Boot FIT (Flattened Image Tree via [`crate::devicetree`])
//! - Android Boot Image (`ANDROID!` v0–v4 & `VNDRBOOT` v3–v4)
//! - Microsoft UF2 flash image
//! - Intel HEX
//! - Motorola S-Record
//! - ESP-IDF v1/v2 NVS flash partition (CRC-32 seed `0xFFFFFFFF`, v1/v2 blobs, slot-by-slot recovery)
//! - Linux kernel image (`vmlinux`/`Image`/`bzImage` banner + `IKCFG_ST`..`IKCFG_ED` gzipped config)
//! - Uncompressed ELF32/64 `ET_REL` Linux kernel module (`.modinfo`, `__versions`, `__version_ext_*`,
//!   `__ksymtab_strings`, `__kcrctab*`, lifecycle sections, appended module signature trailer)
//!
//! Bounded, zero-`unsafe`, zero-panic, and `wasm32-unknown-unknown`-safe.

use crate::bytes::Reader;
use crate::common::{FormatError, find_bytes};
use crate::devicetree::{self, FdtLimits, hex_lower, sha256_lower};
use crate::firmware::{crc32, crc32_raw, gunzip};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const DEFAULT_MAX_DECODED_BYTES: usize = 32 << 20;
pub const DEFAULT_MAX_ENTRIES: usize = 16_384;
pub const DEFAULT_LIMIT: usize = 256;

/// ESP-IDF ROM `esp_rom_crc32_le(0xFFFFFFFF, buf)` (internal init register 0, post-inverted).
pub fn esp_nvs_crc32(bytes: &[u8]) -> u32 {
    !crc32_raw(0, bytes)
}

/// Requested container format (default `auto` detects from magic/headers).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerFormat {
    #[default]
    Auto,
    UImage,
    Fit,
    AndroidBoot,
    Uf2,
    IHex,
    SRec,
    EspNvs,
    LinuxKernel,
    LinuxKmod,
}

/// Options for [`inspect`].
#[derive(Debug, Clone)]
pub struct ContainerOptions {
    pub format: ContainerFormat,
    pub partition_offset: u64,
    pub partition_bytes: Option<u64>,
    pub max_decoded_bytes: usize,
    pub max_entries: usize,
    pub config_name: Option<String>,
    pub offset: usize,
    pub limit: usize,
}

impl Default for ContainerOptions {
    fn default() -> Self {
        Self {
            format: ContainerFormat::Auto,
            partition_offset: 0,
            partition_bytes: None,
            max_decoded_bytes: DEFAULT_MAX_DECODED_BYTES,
            max_entries: DEFAULT_MAX_ENTRIES,
            config_name: None,
            offset: 0,
            limit: DEFAULT_LIMIT,
        }
    }
}

/// Contiguous address range decoded from UF2 / Intel HEX / S-Record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AddressSegment {
    pub start_address: String,
    pub end_address: String,
    pub byte_length: usize,
}

/// Unified report returned by [`inspect`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ContainerReport {
    UImage(UImageReport),
    Fit(FitReport),
    AndroidBoot(AndroidBootReport),
    Uf2(Uf2Report),
    IHex(TextRecordReport),
    SRec(TextRecordReport),
    EspNvs(EspNvsReport),
    LinuxKernel(LinuxKernelReport),
    LinuxKmod(LinuxKmodReport),
}

impl ContainerReport {
    pub fn kind_name(&self) -> &'static str {
        match self {
            ContainerReport::UImage(_) => "uimage",
            ContainerReport::Fit(_) => "fit",
            ContainerReport::AndroidBoot(_) => "android_boot",
            ContainerReport::Uf2(_) => "uf2",
            ContainerReport::IHex(_) => "ihex",
            ContainerReport::SRec(_) => "srec",
            ContainerReport::EspNvs(_) => "esp_nvs",
            ContainerReport::LinuxKernel(_) => "linux_kernel",
            ContainerReport::LinuxKmod(_) => "linux_kmod",
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Helpers

fn cstr_trim(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(slice.get(..end).unwrap_or(&[])).trim().to_string()
}

fn coalesce_spans(mut spans: Vec<(u64, usize)>) -> Vec<AddressSegment> {
    spans.sort_unstable_by_key(|&(addr, _)| addr);
    let mut out: Vec<AddressSegment> = Vec::new();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (addr, len) in spans {
        if len == 0 {
            continue;
        }
        let end = addr.saturating_add(len as u64);
        match merged.last_mut() {
            Some(last) if addr <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((addr, end)),
        }
    }
    for (s, e) in merged {
        out.push(AddressSegment { start_address: format!("{s:#x}"), end_address: format!("{e:#x}"), byte_length: (e - s) as usize });
    }
    out
}

fn hex_byte(pair: &[u8]) -> Option<u8> {
    let s = std::str::from_utf8(pair).ok()?;
    u8::from_str_radix(s, 16).ok()
}

fn decode_hex_line(line: &str) -> Option<Vec<u8>> {
    let bytes = line.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &chunk in bytes.as_chunks::<2>().0 {
        out.push(hex_byte(&chunk)?);
    }
    Some(out)
}

// ---------------------------------------------------------------------------------------------
// U-Boot legacy uImage

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UImageReport {
    pub sha256: String,
    pub file_size: usize,
    pub header_crc_valid: bool,
    pub data_crc_valid: Option<bool>,
    pub timestamp: u32,
    pub data_size: u32,
    pub load_address: String,
    pub entry_point: String,
    pub os_code: u8,
    pub os_name: &'static str,
    pub arch_code: u8,
    pub arch_name: &'static str,
    pub type_code: u8,
    pub type_name: &'static str,
    pub compression_code: u8,
    pub compression_name: &'static str,
    pub image_name: String,
    pub payload_sha256: String,
    pub truncated: bool,
    pub multi_image_sizes: Vec<u32>,
}

fn parse_uimage(data: &[u8]) -> Result<UImageReport, FormatError> {
    if data.len() < 64 {
        return Err(FormatError::Truncated("uImage header requires 64 bytes".into()));
    }
    let r = Reader::new(data);
    if r.u32_be(0) != Some(0x2705_1956) {
        return Err(FormatError::Malformed("bad uImage magic".into()));
    }
    let mut hdr = data.get(..64).ok_or_else(|| FormatError::Truncated("uImage header".into()))?.to_vec();
    let hcrc = r.u32_be(4).unwrap_or(0);
    if let Some(s) = hdr.get_mut(4..8) {
        s.copy_from_slice(&[0; 4]);
    }
    let header_crc_valid = crc32(&hdr) == hcrc;
    let timestamp = r.u32_be(8).unwrap_or(0);
    let data_size = r.u32_be(12).unwrap_or(0);
    let load = r.u32_be(16).unwrap_or(0);
    let ep = r.u32_be(20).unwrap_or(0);
    let dcrc = r.u32_be(24).unwrap_or(0);
    let os_code = r.u8(28).unwrap_or(0);
    let arch_code = r.u8(29).unwrap_or(0);
    let type_code = r.u8(30).unwrap_or(0);
    let comp_code = r.u8(31).unwrap_or(0);
    let image_name = cstr_trim(r.slice(32, 32).unwrap_or(&[]));
    let declared = usize::try_from(data_size).unwrap_or(usize::MAX);
    let avail = data.len().saturating_sub(64);
    let truncated = declared > avail;
    let payload = data.get(64..64 + declared.min(avail)).unwrap_or(&[]);
    let data_crc_valid = if truncated { None } else { Some(crc32(payload) == dcrc) };

    let mut multi_image_sizes = Vec::new();
    if type_code == 4 {
        let mut p = 64usize;
        while p.checked_add(4).is_some_and(|e| e <= data.len()) && multi_image_sizes.len() < 64 {
            let sz = r.u32_be(p).unwrap_or(0);
            if sz == 0 {
                break;
            }
            multi_image_sizes.push(sz);
            p += 4;
        }
    }

    Ok(UImageReport {
        sha256: sha256_lower(data),
        file_size: data.len(),
        header_crc_valid,
        data_crc_valid,
        timestamp,
        data_size,
        load_address: format!("{load:#x}"),
        entry_point: format!("{ep:#x}"),
        os_code,
        os_name: match os_code {
            0 => "invalid",
            5 => "linux",
            17 => "u-boot",
            _ => "other",
        },
        arch_code,
        arch_name: match arch_code {
            2 => "arm",
            3 => "x86",
            5 => "mips",
            7 => "powerpc",
            22 => "arm64",
            26 => "riscv",
            _ => "other",
        },
        type_code,
        type_name: match type_code {
            1 => "standalone",
            2 => "kernel",
            3 => "ramdisk",
            4 => "multi",
            5 => "firmware",
            6 => "script",
            8 => "flat_dt",
            _ => "other",
        },
        compression_code: comp_code,
        compression_name: match comp_code {
            0 => "none",
            1 => "gzip",
            2 => "bzip2",
            3 => "lzma",
            4 => "lzo",
            5 => "lz4",
            6 => "zstd",
            _ => "unknown",
        },
        image_name,
        payload_sha256: sha256_lower(payload),
        truncated,
        multi_image_sizes,
    })
}

// ---------------------------------------------------------------------------------------------
// U-Boot FIT (Flattened Image Tree)

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FitHash {
    pub name: String,
    pub algo: Option<String>,
    pub value_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FitImage {
    pub name: String,
    pub description: Option<String>,
    pub image_type: Option<String>,
    pub arch: Option<String>,
    pub os: Option<String>,
    pub compression: Option<String>,
    pub load: Option<String>,
    pub entry: Option<String>,
    pub data_bytes: Option<usize>,
    pub data_offset: Option<u64>,
    pub hashes: Vec<FitHash>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FitConfig {
    pub name: String,
    pub description: Option<String>,
    pub kernel: Option<String>,
    pub ramdisk: Option<String>,
    pub fdt: Option<String>,
    pub loadables: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FitReport {
    pub sha256: String,
    pub blob_bytes: usize,
    pub description: Option<String>,
    pub default_config: Option<String>,
    pub images: Vec<FitImage>,
    pub configurations: Vec<FitConfig>,
}

fn fdt_first_str(node: &devicetree::FdtNode, prop: &str) -> Option<String> {
    node.properties.iter().find(|p| p.name == prop)?.derived.strings.as_ref()?.first().cloned()
}

fn fdt_all_strs(node: &devicetree::FdtNode, prop: &str) -> Vec<String> {
    node.properties.iter().find(|p| p.name == prop).and_then(|p| p.derived.strings.clone()).unwrap_or_default()
}

fn fdt_cell_hex(node: &devicetree::FdtNode, prop: &str) -> Option<String> {
    let cells = node.properties.iter().find(|p| p.name == prop)?.derived.cells.as_ref()?;
    let mut v = 0u128;
    for &c in cells.iter().take(4) {
        v = (v << 32) | u128::from(c);
    }
    Some(format!("{v:#x}"))
}

fn fdt_cell_u64(node: &devicetree::FdtNode, prop: &str) -> Option<u64> {
    let cells = node.properties.iter().find(|p| p.name == prop)?.derived.cells.as_ref()?;
    let mut v = 0u64;
    for &c in cells.iter().take(2) {
        v = (v << 32) | u64::from(c);
    }
    Some(v)
}

fn parse_fit(data: &[u8]) -> Result<FitReport, FormatError> {
    let dt = devicetree::inspect(data, &FdtLimits::default())?;
    let root_desc = dt.nodes.first().and_then(|n| fdt_first_str(n, "description"));
    let default_config = dt.nodes.iter().find(|n| n.path == "/configurations").and_then(|n| fdt_first_str(n, "default"));

    let mut images = Vec::new();
    for node in dt.nodes.iter().filter(|n| n.parent.as_deref() == Some("/images")) {
        let name = node.path.rsplit('/').next().unwrap_or(&node.path).to_string();
        let data_bytes = node
            .properties
            .iter()
            .find(|p| p.name == "data")
            .map(|p| p.bytes)
            .or_else(|| fdt_cell_u64(node, "data-size").and_then(|v| usize::try_from(v).ok()));
        let data_offset = fdt_cell_u64(node, "data-offset").or_else(|| fdt_cell_u64(node, "data-position"));
        let mut hashes = Vec::new();
        for hnode in dt.nodes.iter().filter(|h| h.parent.as_deref() == Some(node.path.as_str())) {
            let hname = hnode.path.rsplit('/').next().unwrap_or(&hnode.path).to_string();
            if hname.starts_with("hash") {
                hashes.push(FitHash {
                    name: hname,
                    algo: fdt_first_str(hnode, "algo"),
                    value_hex: hnode.properties.iter().find(|p| p.name == "value").map(|p| p.hex.clone()),
                });
            }
        }
        images.push(FitImage {
            name,
            description: fdt_first_str(node, "description"),
            image_type: fdt_first_str(node, "type"),
            arch: fdt_first_str(node, "arch"),
            os: fdt_first_str(node, "os"),
            compression: fdt_first_str(node, "compression"),
            load: fdt_cell_hex(node, "load"),
            entry: fdt_cell_hex(node, "entry"),
            data_bytes,
            data_offset,
            hashes,
        });
    }

    let mut configurations = Vec::new();
    for node in dt.nodes.iter().filter(|n| n.parent.as_deref() == Some("/configurations")) {
        let name = node.path.rsplit('/').next().unwrap_or(&node.path).to_string();
        configurations.push(FitConfig {
            name,
            description: fdt_first_str(node, "description"),
            kernel: fdt_first_str(node, "kernel"),
            ramdisk: fdt_first_str(node, "ramdisk"),
            fdt: fdt_first_str(node, "fdt"),
            loadables: fdt_all_strs(node, "loadables"),
        });
    }

    Ok(FitReport { sha256: dt.sha256, blob_bytes: dt.blob_bytes, description: root_desc, default_config, images, configurations })
}

// ---------------------------------------------------------------------------------------------
// Android Boot Image (ANDROID! v0-v4 & VNDRBOOT v3-v4)

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AndroidComponent {
    pub name: &'static str,
    pub offset: u64,
    pub size: u64,
    pub load_address: Option<String>,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AndroidBootReport {
    pub sha256: String,
    pub file_size: usize,
    pub variant: &'static str,
    pub header_version: u32,
    pub page_size: u32,
    pub os_version: Option<String>,
    pub os_patch_level: Option<String>,
    pub product_name: String,
    pub cmdline: String,
    pub components: Vec<AndroidComponent>,
    pub truncated: bool,
}

fn decode_android_os_ver(raw: u32) -> (Option<String>, Option<String>) {
    if raw == 0 {
        return (None, None);
    }
    let a = raw >> 11;
    let b = raw & 0x7ff;
    let ver = if a != 0 { Some(format!("{}.{}.{}", (a >> 14) & 0x7f, (a >> 7) & 0x7f, a & 0x7f)) } else { None };
    let patch = if b != 0 { Some(format!("{:04}-{:02}", 2000 + (b >> 4), b & 0x0f)) } else { None };
    (ver, patch)
}

fn parse_android_boot(data: &[u8]) -> Result<AndroidBootReport, FormatError> {
    let r = Reader::new(data);
    let align_up = |sz: u64, page: u64| sz.div_ceil(page).saturating_mul(page);
    let component = |name: &'static str, off: u64, size: u64, load: Option<u32>| -> (AndroidComponent, bool) {
        if size == 0 {
            return (AndroidComponent { name, offset: off, size, load_address: load.map(|a| format!("{a:#x}")), sha256: None }, false);
        }
        let s = usize::try_from(off).ok();
        let l = usize::try_from(size).ok();
        if let (Some(so), Some(sl)) = (s, l)
            && let Some(slice) = so.checked_add(sl).and_then(|e| data.get(so..e))
        {
            return (AndroidComponent { name, offset: off, size, load_address: load.map(|a| format!("{a:#x}")), sha256: Some(sha256_lower(slice)) }, false);
        }
        (AndroidComponent { name, offset: off, size, load_address: load.map(|a| format!("{a:#x}")), sha256: None }, true)
    };

    if r.slice(0, 8) == Some(b"VNDRBOOT") {
        if data.len() < 2112 {
            return Err(FormatError::Truncated("VNDRBOOT header truncated".into()));
        }
        let hv = r.u32_le(8).unwrap_or(0);
        let page_size = r.u32_le(12).unwrap_or(0);
        if page_size == 0 || !page_size.is_power_of_two() {
            return Err(FormatError::Malformed(format!("invalid VNDRBOOT page_size {page_size}")));
        }
        let kernel_addr = r.u32_le(16).unwrap_or(0);
        let ramdisk_addr = r.u32_le(20).unwrap_or(0);
        let vram_sz = u64::from(r.u32_le(24).unwrap_or(0));
        let cmdline = cstr_trim(r.slice(28, 2048).unwrap_or(&[]));
        let name = cstr_trim(r.slice(2080, 16).unwrap_or(&[]));
        let dtb_sz = u64::from(r.u32_le(2100).unwrap_or(0));
        let dtb_addr = r.u64_le(2104).unwrap_or(0);
        let p = u64::from(page_size);
        let off_ram = p;
        let off_dtb = off_ram + align_up(vram_sz, p);
        let (c_ram, t1) = component("vendor_ramdisk", off_ram, vram_sz, Some(ramdisk_addr));
        let (c_dtb, t2) = component("dtb", off_dtb, dtb_sz, u32::try_from(dtb_addr).ok());
        let mut comps = vec![c_ram, c_dtb];
        comps.push(AndroidComponent { name: "kernel_addr_ref", offset: 0, size: 0, load_address: Some(format!("{kernel_addr:#x}")), sha256: None });
        return Ok(AndroidBootReport {
            sha256: sha256_lower(data),
            file_size: data.len(),
            variant: "vndrboot",
            header_version: hv,
            page_size,
            os_version: None,
            os_patch_level: None,
            product_name: name,
            cmdline,
            components: comps,
            truncated: t1 || t2,
        });
    }

    if r.slice(0, 8) != Some(b"ANDROID!") {
        return Err(FormatError::Malformed("bad Android boot magic".into()));
    }
    if data.len() < 64 {
        return Err(FormatError::Truncated("Android boot header requires at least 64 bytes".into()));
    }
    let hv = r.u32_le(40).unwrap_or(0);
    if hv > 4 {
        return Err(FormatError::Unsupported(format!("unsupported Android boot header version {hv}")));
    }
    let mut truncated = false;
    let mut comps = Vec::new();
    let (page_size, os_raw, product_name, cmdline) = if hv >= 3 {
        let page_size = 4096u32;
        let p = u64::from(page_size);
        let ksz = u64::from(r.u32_le(8).unwrap_or(0));
        let rsz = u64::from(r.u32_le(12).unwrap_or(0));
        let os_raw = r.u32_le(16).unwrap_or(0);
        let cmdline = cstr_trim(r.slice(44, 1536).unwrap_or(&[]));
        let off_k = p;
        let off_r = off_k + align_up(ksz, p);
        let (ck, t1) = component("kernel", off_k, ksz, None);
        let (cr, t2) = component("ramdisk", off_r, rsz, None);
        truncated |= t1 || t2;
        comps.push(ck);
        comps.push(cr);
        if hv >= 4 {
            let sig_sz = u64::from(r.u32_le(1580).unwrap_or(0));
            if sig_sz > 0 {
                let off_sig = off_r + align_up(rsz, p);
                let (cs, ts) = component("boot_signature", off_sig, sig_sz, None);
                truncated |= ts;
                comps.push(cs);
            }
        }
        (page_size, os_raw, String::new(), cmdline)
    } else {
        let ksz = u64::from(r.u32_le(8).unwrap_or(0));
        let kaddr = r.u32_le(12).unwrap_or(0);
        let rsz = u64::from(r.u32_le(16).unwrap_or(0));
        let raddr = r.u32_le(20).unwrap_or(0);
        let ssz = u64::from(r.u32_le(24).unwrap_or(0));
        let saddr = r.u32_le(28).unwrap_or(0);
        let page_size = r.u32_le(36).unwrap_or(0);
        if !matches!(page_size, 2048 | 4096 | 8192 | 16384) {
            return Err(FormatError::Malformed(format!("invalid Android boot page_size {page_size}")));
        }
        let os_raw = r.u32_le(44).unwrap_or(0);
        let name = cstr_trim(r.slice(48, 16).unwrap_or(&[]));
        let mut cmdline = cstr_trim(r.slice(64, 512).unwrap_or(&[]));
        let extra = cstr_trim(r.slice(608, 1024).unwrap_or(&[]));
        if !extra.is_empty() {
            if !cmdline.is_empty() {
                cmdline.push(' ');
            }
            cmdline.push_str(&extra);
        }
        let p = u64::from(page_size);
        let mut cur = p;
        let (ck, tk) = component("kernel", cur, ksz, Some(kaddr));
        cur += align_up(ksz, p);
        let (cr, tr) = component("ramdisk", cur, rsz, Some(raddr));
        cur += align_up(rsz, p);
        let (cs, ts) = component("second", cur, ssz, Some(saddr));
        cur += align_up(ssz, p);
        truncated |= tk || tr || ts;
        comps.push(ck);
        comps.push(cr);
        if ssz > 0 {
            comps.push(cs);
        }
        if hv >= 1 {
            let rec_sz = u64::from(r.u32_le(1632).unwrap_or(0));
            if rec_sz > 0 {
                let (crec, trec) = component("recovery_dtbo", cur, rec_sz, None);
                cur += align_up(rec_sz, p);
                truncated |= trec;
                comps.push(crec);
            }
        }
        if hv >= 2 {
            let dtb_sz = u64::from(r.u32_le(1648).unwrap_or(0));
            let dtb_addr = r.u64_le(1652).unwrap_or(0);
            if dtb_sz > 0 {
                let (cd, td) = component("dtb", cur, dtb_sz, u32::try_from(dtb_addr).ok());
                truncated |= td;
                comps.push(cd);
            }
        }
        (page_size, os_raw, name, cmdline)
    };
    let (os_version, os_patch_level) = decode_android_os_ver(os_raw);
    Ok(AndroidBootReport {
        sha256: sha256_lower(data),
        file_size: data.len(),
        variant: "android-boot",
        header_version: hv,
        page_size,
        os_version,
        os_patch_level,
        product_name,
        cmdline,
        components: comps,
        truncated,
    })
}

// ---------------------------------------------------------------------------------------------
// Microsoft UF2

const UF2_MAGIC0: u32 = 0x0a32_4655;
const UF2_MAGIC1: u32 = 0x9e5d_5157;
const UF2_MAGIC_END: u32 = 0x0ab1_6f30;

fn uf2_family_name(id: u32) -> Option<&'static str> {
    match id {
        0xe48b_ff56 => Some("RP2040"),
        0xe48b_ff57 => Some("Absolute (RP2350)"),
        0xe48b_ff58 => Some("Data (RP2350)"),
        0xe48b_ff59 => Some("RP2350 ARM-S"),
        0xe48b_ff5a => Some("RP2350 RISC-V"),
        0xe48b_ff5b => Some("RP2350 ARM-NS"),
        0x1c5f_21b0 => Some("ESP32"),
        0xbfdd_4eee => Some("ESP32-S2"),
        0xc47e_5767 => Some("ESP32-S3"),
        0xd42b_a06c => Some("ESP32-C3"),
        0x5ee2_1072 => Some("STM32F1"),
        0x5775_5a57 => Some("STM32F4"),
        0x68ed_2b88 => Some("SAMD21"),
        0x5511_4460 => Some("SAMD51"),
        0xada5_2840 => Some("nRF52840"),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Uf2Report {
    pub sha256: String,
    pub block_count: usize,
    pub declared_num_blocks: u32,
    pub flags: u32,
    pub family_id: Option<String>,
    pub family_name: Option<&'static str>,
    pub total_payload_bytes: usize,
    pub segments: Vec<AddressSegment>,
    pub missing_block_indices: Vec<u32>,
    pub anomalies: Vec<String>,
}

fn parse_uf2(data: &[u8]) -> Result<Uf2Report, FormatError> {
    if data.is_empty() || !data.len().is_multiple_of(512) {
        return Err(FormatError::Malformed(format!("UF2 size ({}) must be a non-zero multiple of 512 bytes", data.len())));
    }
    let blocks = data.len() / 512;
    let mut anomalies = Vec::new();
    let mut seen = vec![false; blocks];
    let mut spans = Vec::new();
    let mut total_payload_bytes = 0usize;
    let mut first_flags = 0u32;
    let mut first_num_blocks = 0u32;
    let mut family_id_val = None;

    for i in 0..blocks {
        let Some(blk) = data.get(i * 512..(i + 1) * 512) else { break };
        let r = Reader::new(blk);
        let m0 = r.u32_le(0).unwrap_or(0);
        let m1 = r.u32_le(4).unwrap_or(0);
        let mend = r.u32_le(508).unwrap_or(0);
        if m0 != UF2_MAGIC0 || m1 != UF2_MAGIC1 || mend != UF2_MAGIC_END {
            if i == 0 {
                return Err(FormatError::Malformed("block 0 does not have valid UF2 magic numbers".into()));
            }
            if anomalies.len() < 32 {
                anomalies.push(format!("block {i} has invalid UF2 magic numbers"));
            }
            continue;
        }
        let flags = r.u32_le(8).unwrap_or(0);
        let target_addr = r.u32_le(12).unwrap_or(0);
        let payload_sz = usize::try_from(r.u32_le(16).unwrap_or(0)).unwrap_or(0).min(476);
        let block_no = r.u32_le(20).unwrap_or(0);
        let num_blocks = r.u32_le(24).unwrap_or(0);
        let family_or_size = r.u32_le(28).unwrap_or(0);
        if i == 0 {
            first_flags = flags;
            first_num_blocks = num_blocks;
            if (flags & 0x2000) != 0 {
                family_id_val = Some(family_or_size);
            }
        }
        if let Some(slot) = usize::try_from(block_no).ok().and_then(|idx| seen.get_mut(idx)) {
            *slot = true;
        }
        spans.push((u64::from(target_addr), payload_sz));
        total_payload_bytes = total_payload_bytes.saturating_add(payload_sz);
    }

    let missing_block_indices: Vec<u32> =
        (0..first_num_blocks.min(blocks as u32)).filter(|&idx| seen.get(idx as usize).is_none_or(|&present| !present)).take(64).collect();
    let segments = coalesce_spans(spans);
    Ok(Uf2Report {
        sha256: sha256_lower(data),
        block_count: blocks,
        declared_num_blocks: first_num_blocks,
        flags: first_flags,
        family_id: family_id_val.map(|id| format!("{id:#010x}")),
        family_name: family_id_val.and_then(uf2_family_name),
        total_payload_bytes,
        segments,
        missing_block_indices,
        anomalies,
    })
}

// ---------------------------------------------------------------------------------------------
// Intel HEX & Motorola S-Record

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TextRecordReport {
    pub sha256: String,
    pub record_count: usize,
    pub data_record_count: usize,
    pub total_payload_bytes: usize,
    pub header_text: Option<String>,
    pub entry_address: Option<String>,
    pub eof_seen: bool,
    pub count_verified: Option<bool>,
    pub segments: Vec<AddressSegment>,
}

fn parse_ihex(data: &[u8]) -> Result<TextRecordReport, FormatError> {
    let text = std::str::from_utf8(data).map_err(|_| FormatError::Malformed("Intel HEX must be UTF-8/ASCII text".into()))?;
    let mut record_count = 0usize;
    let mut data_record_count = 0usize;
    let mut total_payload_bytes = 0usize;
    let mut base_addr = 0u64;
    let mut entry_address = None;
    let mut eof_seen = false;
    let mut spans = Vec::new();

    for (ln, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some(hex_body) = line.strip_prefix(':') else {
            return Err(FormatError::Malformed(format!("Intel HEX line {} does not start with ':'", ln + 1)));
        };
        let bytes = decode_hex_line(hex_body).ok_or_else(|| FormatError::Malformed(format!("invalid hex digits on line {}", ln + 1)))?;
        if bytes.len() < 5 {
            return Err(FormatError::Malformed(format!("Intel HEX line {} too short", ln + 1)));
        }
        let sum = bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        if sum != 0 {
            return Err(FormatError::Malformed(format!("Intel HEX checksum mismatch on line {}", ln + 1)));
        }
        let len = usize::from(bytes[0]);
        if bytes.len() != len + 5 {
            return Err(FormatError::Malformed(format!("Intel HEX length mismatch on line {}", ln + 1)));
        }
        let addr = u64::from(u16::from_be_bytes([bytes[1], bytes[2]]));
        let rtype = bytes[3];
        let payload = bytes.get(4..4 + len).unwrap_or(&[]);
        record_count += 1;
        match rtype {
            0x00 => {
                spans.push((base_addr.saturating_add(addr), len));
                total_payload_bytes = total_payload_bytes.saturating_add(len);
                data_record_count += 1;
            }
            0x01 => {
                eof_seen = true;
            }
            0x02 => {
                if len != 2 {
                    return Err(FormatError::Malformed(format!("type 02 expects 2 bytes on line {}", ln + 1)));
                }
                base_addr = u64::from(u16::from_be_bytes([payload[0], payload[1]])) << 4;
            }
            0x03 => {
                if len == 4 {
                    let cs = u64::from(u16::from_be_bytes([payload[0], payload[1]]));
                    let ip = u64::from(u16::from_be_bytes([payload[2], payload[3]]));
                    entry_address = Some(format!("{:#x}", (cs << 4) + ip));
                }
            }
            0x04 => {
                if len != 2 {
                    return Err(FormatError::Malformed(format!("type 04 expects 2 bytes on line {}", ln + 1)));
                }
                base_addr = u64::from(u16::from_be_bytes([payload[0], payload[1]])) << 16;
            }
            0x05 => {
                if len == 4 {
                    let eip = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    entry_address = Some(format!("{eip:#x}"));
                }
            }
            other => {
                return Err(FormatError::Malformed(format!("unknown Intel HEX record type {other:#04x} on line {}", ln + 1)));
            }
        }
    }
    if record_count == 0 {
        return Err(FormatError::Malformed("empty Intel HEX file".into()));
    }
    Ok(TextRecordReport {
        sha256: sha256_lower(data),
        record_count,
        data_record_count,
        total_payload_bytes,
        header_text: None,
        entry_address,
        eof_seen,
        count_verified: None,
        segments: coalesce_spans(spans),
    })
}

fn parse_srec(data: &[u8]) -> Result<TextRecordReport, FormatError> {
    let text = std::str::from_utf8(data).map_err(|_| FormatError::Malformed("S-Record must be UTF-8/ASCII text".into()))?;
    let mut record_count = 0usize;
    let mut data_record_count = 0usize;
    let mut total_payload_bytes = 0usize;
    let mut header_text = None;
    let mut entry_address = None;
    let mut eof_seen = false;
    let mut count_verified = None;
    let mut spans = Vec::new();

    for (ln, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some(rest) = line.strip_prefix('S') else {
            return Err(FormatError::Malformed(format!("S-Record line {} does not start with 'S'", ln + 1)));
        };
        let (Some(type_ch), Some(hex_body)) = (rest.chars().next(), rest.get(1..)) else {
            return Err(FormatError::Malformed(format!("S-Record line {} truncated", ln + 1)));
        };
        let bytes = decode_hex_line(hex_body).ok_or_else(|| FormatError::Malformed(format!("invalid hex on S-Record line {}", ln + 1)))?;
        if bytes.len() < 4 {
            return Err(FormatError::Malformed(format!("S-Record line {} too short", ln + 1)));
        }
        let count = usize::from(bytes[0]);
        if bytes.len() != count + 1 {
            return Err(FormatError::Malformed(format!("S-Record byte count mismatch on line {}", ln + 1)));
        }
        let sum = bytes.get(..count).unwrap_or(&[]).iter().fold(0u8, |a, &b| a.wrapping_add(b));
        if (!sum) != bytes[count] {
            return Err(FormatError::Malformed(format!("S-Record checksum mismatch on line {}", ln + 1)));
        }
        let body = bytes.get(1..count).unwrap_or(&[]);
        record_count += 1;
        let read_addr = |n: usize| -> Option<(u64, &[u8])> {
            let ab = body.get(..n)?;
            let mut v = 0u64;
            for &b in ab {
                v = (v << 8) | u64::from(b);
            }
            Some((v, body.get(n..)?))
        };
        match type_ch {
            '0' => {
                if let Some((_, payload)) = read_addr(2) {
                    header_text = Some(cstr_trim(payload));
                }
            }
            '1' | '2' | '3' => {
                let ab = match type_ch {
                    '1' => 2,
                    '2' => 3,
                    _ => 4,
                };
                if let Some((addr, payload)) = read_addr(ab) {
                    spans.push((addr, payload.len()));
                    total_payload_bytes = total_payload_bytes.saturating_add(payload.len());
                    data_record_count += 1;
                }
            }
            '5' | '6' => {
                let ab = if type_ch == '5' { 2 } else { 3 };
                if let Some((expected, _)) = read_addr(ab) {
                    count_verified = Some(expected == data_record_count as u64);
                }
            }
            '7' | '8' | '9' => {
                let ab = match type_ch {
                    '7' => 4,
                    '8' => 3,
                    _ => 2,
                };
                if let Some((addr, _)) = read_addr(ab) {
                    entry_address = Some(format!("{addr:#x}"));
                }
                eof_seen = true;
            }
            _ => return Err(FormatError::Malformed(format!("unknown S-Record type S{type_ch} on line {}", ln + 1))),
        }
    }
    if record_count == 0 {
        return Err(FormatError::Malformed("empty S-Record file".into()));
    }
    Ok(TextRecordReport {
        sha256: sha256_lower(data),
        record_count,
        data_record_count,
        total_payload_bytes,
        header_text,
        entry_address,
        eof_seen,
        count_verified,
        segments: coalesce_spans(spans),
    })
}

// ---------------------------------------------------------------------------------------------
// ESP-IDF v1/v2 NVS Partition

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EspNvsPage {
    pub page_index: usize,
    pub file_offset: usize,
    pub raw_state: String,
    pub state: &'static str,
    pub seq_no: Option<u32>,
    pub format_version: Option<&'static str>,
    pub header_crc_valid: bool,
    pub entries_decoded: bool,
    pub written_slot_count: usize,
    pub erased_slot_count: usize,
    pub empty_slot_count: usize,
    pub illegal_slot_count: usize,
    pub inconsistent_item_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EspNvsNamespace {
    pub namespace_id: u8,
    pub name: String,
    pub page_index: usize,
    pub entry_index: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EspNvsEntry {
    pub page_index: usize,
    pub entry_index: usize,
    pub file_offset: usize,
    pub namespace_id: u8,
    pub namespace: Option<String>,
    pub key: String,
    pub data_type: &'static str,
    pub raw_type_code: u8,
    pub span: u8,
    pub value_text: Option<String>,
    pub value_integer: Option<String>,
    pub blob_size: Option<usize>,
    pub blob_preview_hex: Option<String>,
    pub blob_sha256: Option<String>,
    pub crc_valid: bool,
    pub completeness: &'static str,
    pub superseded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EspNvsReport {
    pub sha256: String,
    pub file_size: usize,
    pub partition_start: u64,
    pub partition_end: u64,
    pub page_count: usize,
    pub trailing_unaligned_bytes: usize,
    pub pages: Vec<EspNvsPage>,
    pub namespaces: Vec<EspNvsNamespace>,
    pub entries: Vec<EspNvsEntry>,
    pub corrupt_entry_count: usize,
    pub undecoded_page_count: usize,
    pub anomalies: Vec<String>,
}

fn parse_esp_nvs(data: &[u8], opts: &ContainerOptions) -> Result<EspNvsReport, FormatError> {
    if !opts.partition_offset.is_multiple_of(4096) {
        return Err(FormatError::Malformed("partition_offset must be a multiple of 4096".into()));
    }
    let start = usize::try_from(opts.partition_offset).map_err(|_| FormatError::TooLarge("partition_offset overflow".into()))?;
    if start >= data.len() {
        return Err(FormatError::Truncated(format!("partition_offset ({start:#x}) is past end of file ({})", data.len())));
    }
    let avail = data.len() - start;
    let part_len = match opts.partition_bytes {
        Some(b) => {
            if b == 0 || !b.is_multiple_of(4096) {
                return Err(FormatError::Malformed("partition_bytes must be a positive multiple of 4096".into()));
            }
            let bl = usize::try_from(b).map_err(|_| FormatError::TooLarge("partition_bytes overflow".into()))?;
            if bl > avail {
                return Err(FormatError::Truncated(format!("partition_bytes ({bl}) exceeds available bytes ({avail})")));
            }
            bl
        }
        None => avail,
    };
    let page_count = part_len / 4096;
    let trailing_unaligned_bytes = part_len % 4096;
    if page_count == 0 {
        return Err(FormatError::Truncated("ESP-IDF NVS requires at least one 4096-byte page".into()));
    }

    let mut pages = Vec::with_capacity(page_count);
    let mut namespaces = Vec::new();
    let mut ns_map: BTreeMap<u8, String> = BTreeMap::new();
    let mut entries = Vec::new();
    let mut blob_chunks: BTreeMap<(u8, String, u8), (Vec<u8>, bool)> = BTreeMap::new();
    let mut corrupt_entry_count = 0usize;
    let mut undecoded_page_count = 0usize;
    let mut anomalies = Vec::new();

    for pi in 0..page_count {
        let p_off = start + pi * 4096;
        let Some(page) = data.get(p_off..p_off + 4096) else { break };
        let pr = Reader::new(page);
        let raw_state = pr.u32_le(0).unwrap_or(0xffff_ffff);
        let state = match raw_state {
            0xffff_ffff => "uninitialized",
            0xffff_fffe => "active",
            0xffff_fffc => "full",
            0xffff_fff8 => "freeing",
            0x0000_0000 => "corrupt",
            _ => "invalid",
        };
        let hdr_body = page.get(4..28).unwrap_or(&[]);
        let expected_crc = pr.u32_le(28).unwrap_or(0);
        let header_crc_valid = state != "uninitialized" && esp_nvs_crc32(hdr_body) == expected_crc;
        let seq_no = if header_crc_valid { pr.u32_le(4) } else { None };
        let format_version = if header_crc_valid {
            match pr.u8(8).unwrap_or(0) {
                0xff => Some("v1"),
                0xfe => Some("v2"),
                _ => None,
            }
        } else {
            None
        };

        let bitmap = page.get(32..64).unwrap_or(&[]);
        let slot_state = |idx: usize| -> u8 {
            let b = bitmap.get(idx / 4).copied().unwrap_or(0xff);
            (b >> ((idx % 4) * 2)) & 0x03
        };
        let (mut written_cnt, mut erased_cnt, mut empty_cnt, mut illegal_cnt) = (0usize, 0usize, 0usize, 0usize);
        for slot in 0..126usize {
            match slot_state(slot) {
                0b10 => written_cnt += 1,
                0b00 => erased_cnt += 1,
                0b11 => empty_cnt += 1,
                _ => illegal_cnt += 1,
            }
        }

        let mut inconsistent = 0usize;
        let mut entries_decoded = false;
        if state == "uninitialized" {
            entries_decoded = true;
        } else if !header_crc_valid {
            undecoded_page_count += 1;
            anomalies
                .push(format!("Page {pi} at offset {p_off:#x} (state {raw_state:#010x}) failed header CRC32 (possible whole-flash encryption or damage)."));
        } else {
            entries_decoded = true;
            let mut slot = 0usize;
            while slot < 126 {
                if slot_state(slot) != 0b10 {
                    slot += 1;
                    continue;
                }
                let item_off = 64 + slot * 32;
                let Some(item) = page.get(item_off..item_off + 32) else { break };
                let ir = Reader::new(item);
                let mut crc_input = [0u8; 28];
                if let (Some(a), Some(b)) = (item.get(0..4), item.get(8..32)) {
                    crc_input[..4].copy_from_slice(a);
                    crc_input[4..28].copy_from_slice(b);
                }
                let hdr_ok = esp_nvs_crc32(&crc_input) == ir.u32_le(4).unwrap_or(0);
                if !hdr_ok {
                    corrupt_entry_count += 1;
                    inconsistent += 1;
                    slot += 1;
                    continue;
                }
                let ns_id = item[0];
                let type_code = item[1];
                let span = item[2].max(1);
                let chunk_idx = item[3];
                let key = cstr_trim(item.get(8..24).unwrap_or(&[]));
                let entry_file_off = p_off + item_off;

                if ns_id == 0 && type_code == 0x01 && span == 1 {
                    let target_ns = item[24];
                    ns_map.insert(target_ns, key.clone());
                    namespaces.push(EspNvsNamespace { namespace_id: target_ns, name: key, page_index: pi, entry_index: slot });
                    slot += 1;
                    continue;
                }

                let mut value_text = None;
                let mut value_integer = None;
                let mut blob_size = None;
                let mut blob_preview_hex = None;
                let mut blob_sha256 = None;
                let mut data_ok = true;
                let mut completeness = "complete";

                let data_type = match type_code {
                    0x01 => {
                        value_integer = Some(item[24].to_string());
                        "u8"
                    }
                    0x11 => {
                        value_integer = Some((item[24] as i8).to_string());
                        "i8"
                    }
                    0x02 => {
                        value_integer = ir.u16_le(24).map(|v| v.to_string());
                        "u16"
                    }
                    0x12 => {
                        value_integer = ir.u16_le(24).map(|v| (v as i16).to_string());
                        "i16"
                    }
                    0x04 => {
                        value_integer = ir.u32_le(24).map(|v| v.to_string());
                        "u32"
                    }
                    0x14 => {
                        value_integer = ir.u32_le(24).map(|v| (v as i32).to_string());
                        "i32"
                    }
                    0x08 => {
                        value_integer = ir.u64_le(24).map(|v| v.to_string());
                        "u64"
                    }
                    0x18 => {
                        value_integer = ir.u64_le(24).map(|v| (v as i64).to_string());
                        "i64"
                    }
                    0x21 | 0x41 | 0x42 => {
                        let dsz = usize::from(ir.u16_le(24).unwrap_or(0));
                        let expected_dcrc = ir.u32_le(28).unwrap_or(0);
                        let p_slots = usize::from(span - 1);
                        let p_start = item_off + 32;
                        let p_avail = p_slots.saturating_mul(32);
                        let raw_p = page.get(p_start..p_start.saturating_add(p_avail).min(page.len())).unwrap_or(&[]);
                        if dsz > raw_p.len() {
                            data_ok = false;
                            completeness = "truncated";
                        } else {
                            let payload = raw_p.get(..dsz).unwrap_or(&[]);
                            data_ok = esp_nvs_crc32(payload) == expected_dcrc;
                            if !data_ok {
                                corrupt_entry_count += 1;
                                completeness = "corrupt";
                            }
                            if type_code == 0x21 {
                                let trimmed = payload.strip_suffix(&[0]).unwrap_or(payload);
                                value_text = Some(String::from_utf8_lossy(trimmed).into_owned());
                            } else if type_code == 0x41 {
                                blob_size = Some(payload.len());
                                blob_preview_hex = Some(hex_lower(payload.get(..payload.len().min(32)).unwrap_or(&[])));
                                blob_sha256 = Some(sha256_lower(payload));
                            } else {
                                blob_chunks.insert((ns_id, key.clone(), chunk_idx), (payload.to_vec(), data_ok));
                                slot += usize::from(span);
                                continue;
                            }
                        }
                        match type_code {
                            0x21 => "sz",
                            0x41 => "blob",
                            _ => "blob_data",
                        }
                    }
                    0x48 => {
                        if entries.len() >= opts.max_entries {
                            slot += usize::from(span);
                            continue;
                        }
                        let total_sz = usize::try_from(ir.u32_le(24).unwrap_or(0)).unwrap_or(0);
                        let chunk_count = item[28];
                        let chunk_start = item[29];
                        let mut assembled = Vec::new();
                        let mut all_ok = true;
                        let mut complete = true;
                        for ci in 0..chunk_count {
                            let cidx = chunk_start.wrapping_add(ci);
                            if let Some((chunk_bytes, ok)) = blob_chunks.get(&(ns_id, key.clone(), cidx)) {
                                if !ok {
                                    all_ok = false;
                                }
                                assembled.extend_from_slice(chunk_bytes);
                            } else {
                                complete = false;
                            }
                        }
                        if complete && assembled.len() >= total_sz {
                            assembled.truncate(total_sz);
                            blob_size = Some(assembled.len());
                            blob_preview_hex = Some(hex_lower(assembled.get(..assembled.len().min(32)).unwrap_or(&[])));
                            blob_sha256 = Some(sha256_lower(&assembled));
                            data_ok = all_ok;
                            completeness = if all_ok { "complete" } else { "corrupt" };
                        } else {
                            blob_size = Some(total_sz);
                            completeness = "partial";
                            data_ok = false;
                        }
                        "blob_idx"
                    }
                    _ => "unknown",
                };

                if entries.len() < opts.max_entries {
                    entries.push(EspNvsEntry {
                        page_index: pi,
                        entry_index: slot,
                        file_offset: entry_file_off,
                        namespace_id: ns_id,
                        namespace: ns_map.get(&ns_id).cloned(),
                        key,
                        data_type,
                        raw_type_code: type_code,
                        span,
                        value_text,
                        value_integer,
                        blob_size,
                        blob_preview_hex,
                        blob_sha256,
                        crc_valid: hdr_ok && data_ok,
                        completeness,
                        superseded: false,
                    });
                }
                slot += usize::from(span);
            }
            if written_cnt > 0 && inconsistent == written_cnt {
                anomalies.push(format!(
                    "Page {pi} at offset {p_off:#x} has valid header CRC32 but all written item headers failed (possible XTS-AES NVS encryption)."
                ));
            }
        }

        pages.push(EspNvsPage {
            page_index: pi,
            file_offset: p_off,
            raw_state: format!("{raw_state:#010x}"),
            state,
            seq_no,
            format_version,
            header_crc_valid,
            entries_decoded,
            written_slot_count: written_cnt,
            erased_slot_count: erased_cnt,
            empty_slot_count: empty_cnt,
            illegal_slot_count: illegal_cnt,
            inconsistent_item_count: inconsistent,
        });
    }

    // Backfill namespace labels resolved on later pages & mark superseded duplicates by page seq_no.
    for e in &mut entries {
        if e.namespace.is_none() {
            e.namespace = ns_map.get(&e.namespace_id).cloned();
        }
    }
    let mut latest: BTreeMap<(u8, String), (u32, usize, usize)> = BTreeMap::new();
    for (idx, e) in entries.iter().enumerate() {
        let seq = pages.get(e.page_index).and_then(|p| p.seq_no).unwrap_or(e.page_index as u32);
        let key = (e.namespace_id, e.key.clone());
        let order = (seq, e.entry_index, idx);
        match latest.get(&key) {
            Some(&prev) if prev >= order => {}
            _ => {
                latest.insert(key, order);
            }
        }
    }
    for (idx, e) in entries.iter_mut().enumerate() {
        let key = (e.namespace_id, e.key.clone());
        if let Some(&(_, _, winner)) = latest.get(&key)
            && winner != idx
        {
            e.superseded = true;
        }
    }

    Ok(EspNvsReport {
        sha256: sha256_lower(data),
        file_size: data.len(),
        partition_start: start as u64,
        partition_end: (start + part_len) as u64,
        page_count,
        trailing_unaligned_bytes,
        pages,
        namespaces,
        entries,
        corrupt_entry_count,
        undecoded_page_count,
        anomalies,
    })
}

// ---------------------------------------------------------------------------------------------
// Linux Kernel Image (banner + IKCFG_ST..IKCFG_ED)

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KernelBanner {
    pub text: String,
    pub version: Option<String>,
    pub builder: Option<String>,
    pub compiler: Option<String>,
    pub offset: usize,
    pub space: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KernelConfigEntry {
    pub name: String,
    pub kind: &'static str,
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KernelConfigSection {
    pub status: &'static str,
    pub marker_offset: Option<usize>,
    pub end_marker_offset: Option<usize>,
    pub gzip_offset: Option<usize>,
    pub gzip_bytes: Option<usize>,
    pub sha256: Option<String>,
    pub option_count: usize,
    pub matched_count: usize,
    pub offset: usize,
    pub limit: usize,
    pub entries: Vec<KernelConfigEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinuxKernelReport {
    pub sha256: String,
    pub file_size: usize,
    pub format: &'static str,
    pub payload_codec: Option<&'static str>,
    pub payload_status: &'static str,
    pub payload_inflated_bytes: Option<usize>,
    pub banner: Option<KernelBanner>,
    pub config: KernelConfigSection,
}

fn find_banner(buf: &[u8], space: &'static str) -> Option<KernelBanner> {
    let at = find_bytes(buf, b"Linux version ", buf.len())?;
    let rest = buf.get(at..at.saturating_add(512).min(buf.len()))?;
    let end = rest.iter().position(|&b| b == 0 || b == b'\n' || b == b'\r').unwrap_or(rest.len());
    let text = String::from_utf8_lossy(rest.get(..end).unwrap_or(&[])).to_string();
    let version = text.strip_prefix("Linux version ").and_then(|s| s.split_whitespace().next()).map(String::from);
    let mut builder = None;
    let mut compiler = None;
    let mut parens = Vec::new();
    let mut depth = 0usize;
    let mut pstart = None;
    for (i, ch) in text.char_indices() {
        if ch == '(' {
            if depth == 0 {
                pstart = Some(i + 1);
            }
            depth += 1;
        } else if ch == ')' && depth > 0 {
            depth -= 1;
            if depth == 0
                && let Some(ps) = pstart.take()
                && let Some(inner) = text.get(ps..i)
            {
                parens.push(inner.to_string());
            }
        }
    }
    if let Some(first) = parens.first() {
        builder = Some(first.clone());
    }
    if let Some(second) = parens.get(1) {
        compiler = Some(second.clone());
    }
    Some(KernelBanner { text, version, builder, compiler, offset: at, space })
}

fn parse_ikconfig(buf: &[u8], opts: &ContainerOptions) -> Result<Option<KernelConfigSection>, FormatError> {
    let mut search_from = 0usize;
    while let Some(rel) = find_bytes(buf.get(search_from..).unwrap_or(&[]), b"IKCFG_ST", buf.len().saturating_sub(search_from)) {
        let marker = search_from + rel;
        let gz_start = marker + 8;
        if buf.get(gz_start..gz_start + 3) != Some(&[0x1f, 0x8b, 0x08]) {
            search_from = gz_start;
            continue;
        }
        let (raw_cfg, consumed) = gunzip(buf.get(gz_start..).unwrap_or(&[]), opts.max_decoded_bytes as u64)
            .map_err(|e| FormatError::Malformed(format!("framed IKCFG_ST gzip member failed to decode: {e:?}")))?;
        let end_marker = gz_start + consumed;
        if buf.get(end_marker..end_marker + 8) != Some(b"IKCFG_ED") {
            return Err(FormatError::Malformed("framed IKCFG_ST gzip member is not followed by IKCFG_ED".into()));
        }
        let text = std::str::from_utf8(&raw_cfg).map_err(|_| FormatError::Malformed("IKCONFIG payload is not valid UTF-8".into()))?;
        let mut all_entries = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                if let Some(rest) = trimmed.strip_prefix("# CONFIG_").and_then(|s| s.strip_suffix(" is not set")) {
                    all_entries.push(KernelConfigEntry { name: format!("CONFIG_{rest}"), kind: "not_set", value: None });
                }
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                return Err(FormatError::Malformed(format!("invalid IKCONFIG line: {trimmed}")));
            };
            if !k.starts_with("CONFIG_") {
                return Err(FormatError::Malformed(format!("unexpected IKCONFIG key: {k}")));
            }
            let kind = if v == "y" {
                "y"
            } else if v == "m" {
                "m"
            } else if v.starts_with('"') && v.ends_with('"') {
                "string"
            } else if v.starts_with("0x") || v.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
                "number"
            } else {
                "value"
            };
            all_entries.push(KernelConfigEntry { name: k.to_string(), kind, value: Some(v.to_string()) });
            if all_entries.len() > opts.max_entries {
                return Err(FormatError::TooLarge(format!("IKCONFIG exceeds max_entries ({})", opts.max_entries)));
            }
        }
        let sha256 = sha256_lower(&raw_cfg);
        let option_count = all_entries.len();
        let filtered: Vec<KernelConfigEntry> = match opts.config_name.as_deref() {
            Some(name) => all_entries.into_iter().filter(|e| e.name == name).collect(),
            None => all_entries,
        };
        let matched_count = filtered.len();
        let page: Vec<KernelConfigEntry> = filtered.into_iter().skip(opts.offset).take(opts.limit.clamp(1, 4096)).collect();
        return Ok(Some(KernelConfigSection {
            status: "present",
            marker_offset: Some(marker),
            end_marker_offset: Some(end_marker),
            gzip_offset: Some(gz_start),
            gzip_bytes: Some(consumed),
            sha256: Some(sha256),
            option_count,
            matched_count,
            offset: opts.offset,
            limit: opts.limit,
            entries: page,
        }));
    }
    Ok(None)
}

fn parse_linux_kernel(data: &[u8], opts: &ContainerOptions) -> Result<LinuxKernelReport, FormatError> {
    let r = Reader::new(data);
    let mut format = "file";
    let mut payload_codec = None;
    let mut payload_status = "uncompressed";
    let mut inflated: Option<Vec<u8>> = None;

    if data.len() > 0x250 && r.slice(0x202, 4) == Some(b"HdrS") {
        let proto = r.u16_le(0x206).unwrap_or(0);
        if proto >= 0x0208 {
            format = "x86-bzimage";
            let setup_sects = usize::from(r.u8(0x1f1).unwrap_or(0));
            let setup_sz = (if setup_sects == 0 { 4 } else { setup_sects } + 1) * 512;
            let p_off = setup_sz.saturating_add(usize::try_from(r.u32_le(0x248).unwrap_or(0)).unwrap_or(0));
            let p_len = usize::try_from(r.u32_le(0x24c).unwrap_or(0)).unwrap_or(0);
            if let Some(payload) = p_off.checked_add(p_len).and_then(|e| data.get(p_off..e)) {
                if payload.starts_with(&[0x1f, 0x8b, 0x08]) {
                    payload_codec = Some("gzip");
                    let (buf, _) =
                        gunzip(payload, opts.max_decoded_bytes as u64).map_err(|e| FormatError::Malformed(format!("bzImage gzip payload failed: {e:?}")))?;
                    payload_status = "inflated";
                    inflated = Some(buf);
                } else if payload.starts_with(b"\xfd7zXZ\0") {
                    payload_codec = Some("xz");
                    payload_status = "compressed_unsupported_codec";
                } else if payload.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
                    payload_codec = Some("zstd");
                    payload_status = "compressed_unsupported_codec";
                } else if payload.starts_with(&[0x04, 0x22, 0x4d, 0x18]) {
                    payload_codec = Some("lz4");
                    payload_status = "compressed_unsupported_codec";
                } else if payload.starts_with(b"BZh") {
                    payload_codec = Some("bzip2");
                    payload_status = "compressed_unsupported_codec";
                } else if payload.starts_with(&[0x5d, 0x00, 0x00]) {
                    payload_codec = Some("lzma");
                    payload_status = "compressed_unsupported_codec";
                }
            }
        }
    }

    let banner = find_banner(data, "file").or_else(|| inflated.as_deref().and_then(|b| find_banner(b, "inflated_payload")));
    let config = match parse_ikconfig(data, opts)? {
        Some(c) => c,
        None => match inflated.as_deref().map(|b| parse_ikconfig(b, opts)).transpose()? {
            Some(Some(c)) => c,
            _ => KernelConfigSection {
                status: "absent",
                marker_offset: None,
                end_marker_offset: None,
                gzip_offset: None,
                gzip_bytes: None,
                sha256: None,
                option_count: 0,
                matched_count: 0,
                offset: opts.offset,
                limit: opts.limit,
                entries: Vec::new(),
            },
        },
    };

    Ok(LinuxKernelReport {
        sha256: sha256_lower(data),
        file_size: data.len(),
        format,
        payload_codec,
        payload_status,
        payload_inflated_bytes: inflated.as_ref().map(Vec::len),
        banner,
        config,
    })
}

// ---------------------------------------------------------------------------------------------
// Linux Kernel Module (.ko, ELF32/64 ET_REL)

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KmodModinfoEntry {
    pub index: usize,
    pub offset: usize,
    pub bytes: usize,
    pub key: String,
    pub value: String,
    pub raw_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KmodVersionEntry {
    pub index: usize,
    pub crc_hex: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KmodSectionRange {
    pub name: String,
    pub offset: usize,
    pub bytes: usize,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KmodSignature {
    pub algo: u8,
    pub hash: u8,
    pub id_type: u8,
    pub signer: String,
    pub key_id_hex: String,
    pub sig_offset: usize,
    pub sig_len: usize,
    pub sig_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinuxKmodReport {
    pub sha256: String,
    pub file_size: usize,
    pub format: &'static str,
    pub byte_order: &'static str,
    pub machine: u16,
    pub elf_type: u16,
    pub applicability: &'static str,
    pub compression: Option<&'static str>,
    pub modinfo: Vec<KmodModinfoEntry>,
    pub versions: Vec<KmodVersionEntry>,
    pub extended_versions: Vec<KmodVersionEntry>,
    pub ksymtab_strings: Vec<String>,
    pub sections: Vec<KmodSectionRange>,
    pub signature: Option<KmodSignature>,
}

fn parse_linux_kmod(data: &[u8], opts: &ContainerOptions) -> Result<LinuxKmodReport, FormatError> {
    let sha256 = sha256_lower(data);
    if data.starts_with(&[0x1f, 0x8b, 0x08]) || data.starts_with(b"\xfd7zXZ\0") || data.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        let comp = if data.starts_with(&[0x1f, 0x8b, 0x08]) {
            "gzip"
        } else if data.starts_with(b"\xfd7zXZ\0") {
            "xz"
        } else {
            "zstd"
        };
        return Ok(LinuxKmodReport {
            sha256,
            file_size: data.len(),
            format: "compressed",
            byte_order: "unknown",
            machine: 0,
            elf_type: 0,
            applicability: "compressed_container",
            compression: Some(comp),
            modinfo: Vec::new(),
            versions: Vec::new(),
            extended_versions: Vec::new(),
            ksymtab_strings: Vec::new(),
            sections: Vec::new(),
            signature: None,
        });
    }

    let r = Reader::new(data);
    if r.slice(0, 4) != Some(b"\x7fELF") || data.len() < 52 {
        return Err(FormatError::Malformed("not an ELF Linux kernel module".into()));
    }
    let class = r.u8(4).unwrap_or(0);
    let ei_data = r.u8(5).unwrap_or(0);
    let is_64 = match class {
        1 => false,
        2 => true,
        _ => return Err(FormatError::Malformed(format!("invalid ELF class {class}"))),
    };
    let be = match ei_data {
        1 => false,
        2 => true,
        _ => return Err(FormatError::Malformed(format!("invalid ELF byte order {ei_data}"))),
    };
    let u16f = |o: usize| if be { r.u16_be(o) } else { r.u16_le(o) };
    let u32f = |o: usize| if be { r.u32_be(o) } else { r.u32_le(o) };
    let u64f = |o: usize| if be { r.u64_be(o) } else { r.u64_le(o) };

    let elf_type = u16f(16).unwrap_or(0);
    let machine = u16f(18).unwrap_or(0);
    let (shoff, shentsize, shnum, shstrndx) = if is_64 {
        (
            usize::try_from(u64f(40).unwrap_or(0)).unwrap_or(0),
            usize::from(u16f(58).unwrap_or(0)),
            usize::from(u16f(60).unwrap_or(0)),
            usize::from(u16f(62).unwrap_or(0)),
        )
    } else {
        (
            usize::try_from(u32f(32).unwrap_or(0)).unwrap_or(0),
            usize::from(u16f(46).unwrap_or(0)),
            usize::from(u16f(48).unwrap_or(0)),
            usize::from(u16f(50).unwrap_or(0)),
        )
    };
    let applicability = if elf_type == 1 { "applicable" } else { "not_relocatable" };

    let mut raw_secs: Vec<(usize, u32, usize, usize)> = Vec::new();
    let min_shdr = if is_64 { 64 } else { 40 };
    if shoff > 0 && shentsize >= min_shdr && shnum <= 4096 {
        for i in 0..shnum {
            let Some(so) = shoff.checked_add(i.saturating_mul(shentsize)) else { break };
            if so.checked_add(shentsize).is_none_or(|e| e > data.len()) {
                break;
            }
            let name_off = usize::try_from(u32f(so).unwrap_or(0)).unwrap_or(0);
            let sh_type = u32f(so + 4).unwrap_or(0);
            let (off, size) = if is_64 {
                (usize::try_from(u64f(so + 24).unwrap_or(0)).unwrap_or(0), usize::try_from(u64f(so + 32).unwrap_or(0)).unwrap_or(0))
            } else {
                (usize::try_from(u32f(so + 16).unwrap_or(0)).unwrap_or(0), usize::try_from(u32f(so + 20).unwrap_or(0)).unwrap_or(0))
            };
            raw_secs.push((name_off, sh_type, off, size));
        }
    }

    let shstrtab = raw_secs.get(shstrndx).and_then(|&(_, _, o, s)| o.checked_add(s).and_then(|e| data.get(o..e))).unwrap_or(&[]);
    let sec_name = |name_off: usize| -> String {
        let rest = shstrtab.get(name_off..).unwrap_or(&[]);
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        String::from_utf8_lossy(rest.get(..end).unwrap_or(&[])).into_owned()
    };

    let mut modinfo = Vec::new();
    let mut versions = Vec::new();
    let mut ext_names: Vec<String> = Vec::new();
    let mut ext_crcs: Vec<u32> = Vec::new();
    let mut ksymtab_strings = Vec::new();
    let mut sections = Vec::new();

    for &(noff, sh_type, off, size) in &raw_secs {
        let name = sec_name(noff);
        if sh_type == 8 {
            continue;
        }
        let Some(slice) = off.checked_add(size).and_then(|e| data.get(off..e)) else { continue };
        match name.as_str() {
            ".modinfo" => {
                let mut p = 0usize;
                let mut idx = 0usize;
                while p < slice.len() && idx < opts.max_entries {
                    if slice[p] == 0 {
                        p += 1;
                        continue;
                    }
                    let rest = slice.get(p..).unwrap_or(&[]);
                    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                    let raw_entry = rest.get(..end).unwrap_or(&[]);
                    let with_nul = slice.get(p..(p + end + 1).min(slice.len())).unwrap_or(raw_entry);
                    let s = String::from_utf8_lossy(raw_entry);
                    let (k, v) = s.split_once('=').unwrap_or((s.as_ref(), ""));
                    modinfo.push(KmodModinfoEntry {
                        index: idx,
                        offset: off + p,
                        bytes: with_nul.len(),
                        key: k.to_string(),
                        value: v.to_string(),
                        raw_sha256: sha256_lower(with_nul),
                    });
                    p += end + 1;
                    idx += 1;
                }
            }
            "__versions" => {
                let entry_sz = if is_64 { 64usize } else { 60usize };
                let crc_sz = if is_64 { 8usize } else { 4usize };
                for (idx, chunk) in slice.chunks_exact(entry_sz).take(opts.max_entries).enumerate() {
                    let cr = Reader::new(chunk);
                    let crc_hex = if is_64 {
                        let v = if be { cr.u64_be(0).unwrap_or(0) } else { cr.u64_le(0).unwrap_or(0) };
                        format!("{v:016x}")
                    } else {
                        let v = if be { cr.u32_be(0).unwrap_or(0) } else { cr.u32_le(0).unwrap_or(0) };
                        format!("{v:08x}")
                    };
                    let sym = cstr_trim(chunk.get(crc_sz..entry_sz).unwrap_or(&[]));
                    versions.push(KmodVersionEntry { index: idx, crc_hex, name: sym });
                }
            }
            "__version_ext_names" => {
                for seg in slice.split(|&b| b == 0).filter(|s| !s.is_empty()).take(opts.max_entries) {
                    ext_names.push(String::from_utf8_lossy(seg).into_owned());
                }
            }
            "__version_ext_crcs" => {
                for &arr in slice.as_chunks::<4>().0.iter().take(opts.max_entries) {
                    let v = if be { u32::from_be_bytes(arr) } else { u32::from_le_bytes(arr) };
                    ext_crcs.push(v);
                }
            }
            "__ksymtab_strings" => {
                for seg in slice.split(|&b| b == 0).filter(|s| !s.is_empty()).take(opts.max_entries) {
                    ksymtab_strings.push(String::from_utf8_lossy(seg).into_owned());
                }
            }
            "__kcrctab" | "__kcrctab_gpl" | ".gnu.linkonce.this_module" | ".init.text" | ".exit.text" => {
                sections.push(KmodSectionRange { name, offset: off, bytes: size, sha256: sha256_lower(slice) });
            }
            _ => {}
        }
    }

    let extended_versions: Vec<KmodVersionEntry> =
        ext_names.into_iter().zip(ext_crcs).enumerate().map(|(index, (name, crc))| KmodVersionEntry { index, crc_hex: format!("{crc:08x}"), name }).collect();

    const SIG_MAGIC: &[u8] = b"~Module signature appended~\n";
    let signature = if data.ends_with(SIG_MAGIC) && data.len() >= SIG_MAGIC.len() + 12 {
        let info_end = data.len() - SIG_MAGIC.len();
        let info_start = info_end - 12;
        if let Some(info) = data.get(info_start..info_end) {
            let ir = Reader::new(info);
            let algo = info[0];
            let hash = info[1];
            let id_type = info[2];
            let signer_len = usize::from(info[3]);
            let key_id_len = usize::from(info[4]);
            let sig_len = usize::try_from(ir.u32_be(8).unwrap_or(0)).unwrap_or(0);
            let total_tail = signer_len.saturating_add(key_id_len).saturating_add(sig_len);
            if total_tail <= info_start {
                let tail_start = info_start - total_tail;
                let signer = String::from_utf8_lossy(data.get(tail_start..tail_start + signer_len).unwrap_or(&[])).into_owned();
                let key_id = data.get(tail_start + signer_len..tail_start + signer_len + key_id_len).unwrap_or(&[]);
                let sig_off = tail_start + signer_len + key_id_len;
                let sig_bytes = data.get(sig_off..sig_off + sig_len).unwrap_or(&[]);
                Some(KmodSignature {
                    algo,
                    hash,
                    id_type,
                    signer,
                    key_id_hex: hex_lower(key_id),
                    sig_offset: sig_off,
                    sig_len,
                    sig_sha256: sha256_lower(sig_bytes),
                })
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    Ok(LinuxKmodReport {
        sha256,
        file_size: data.len(),
        format: if is_64 { "elf64" } else { "elf32" },
        byte_order: if be { "big" } else { "little" },
        machine,
        elf_type,
        applicability,
        compression: None,
        modinfo,
        versions,
        extended_versions,
        ksymtab_strings,
        sections,
        signature,
    })
}

// ---------------------------------------------------------------------------------------------
// Auto-detection & Dispatch

fn detect_format(data: &[u8]) -> Option<ContainerFormat> {
    if data.starts_with(&[0x27, 0x05, 0x19, 0x56]) {
        return Some(ContainerFormat::UImage);
    }
    if data.starts_with(&[0xd0, 0x0d, 0xfe, 0xed]) {
        return Some(ContainerFormat::Fit);
    }
    if data.starts_with(b"ANDROID!") || data.starts_with(b"VNDRBOOT") {
        return Some(ContainerFormat::AndroidBoot);
    }
    if data.len() >= 512 && data.len().is_multiple_of(512) {
        let r = Reader::new(data);
        if r.u32_le(0) == Some(UF2_MAGIC0) && r.u32_le(4) == Some(UF2_MAGIC1) && r.u32_le(508) == Some(UF2_MAGIC_END) {
            return Some(ContainerFormat::Uf2);
        }
    }
    if data.starts_with(&[0x7f, b'E', b'L', b'F']) {
        let r = Reader::new(data);
        let is_64 = r.u8(4) == Some(2);
        let be = r.u8(5) == Some(2);
        let etype = if be { r.u16_be(16) } else { r.u16_le(16) };
        if etype == Some(1) {
            return Some(ContainerFormat::LinuxKmod);
        }
        if is_64 || r.u8(4) == Some(1) {
            return Some(ContainerFormat::LinuxKernel);
        }
    }
    if data.len() > 0x206 && data.get(0x202..0x206) == Some(b"HdrS") {
        return Some(ContainerFormat::LinuxKernel);
    }
    if data.len() >= 4096 && data.len().is_multiple_of(4096) {
        let r = Reader::new(data);
        let st = r.u32_le(0).unwrap_or(0);
        if matches!(st, 0xffff_fffe | 0xffff_fffc | 0xffff_fff8) && esp_nvs_crc32(data.get(4..28).unwrap_or(&[])) == r.u32_le(28).unwrap_or(0) {
            return Some(ContainerFormat::EspNvs);
        }
    }
    if let Some(first_non_ws) = data.iter().find(|&&b| !b.is_ascii_whitespace()).copied() {
        if first_non_ws == b':' {
            return Some(ContainerFormat::IHex);
        }
        if first_non_ws == b'S' && data.len() > 8 {
            return Some(ContainerFormat::SRec);
        }
    }
    if find_bytes(data, b"Linux version ", data.len().min(4 << 20)).is_some() || find_bytes(data, b"IKCFG_ST", data.len().min(4 << 20)).is_some() {
        return Some(ContainerFormat::LinuxKernel);
    }
    None
}

/// Inspect a firmware, boot, flash, or Linux kernel container.
pub fn inspect(data: &[u8], opts: &ContainerOptions) -> Result<ContainerReport, FormatError> {
    if data.is_empty() {
        return Err(FormatError::Truncated("empty firmware container input".into()));
    }
    let fmt = match opts.format {
        ContainerFormat::Auto => {
            detect_format(data).ok_or_else(|| FormatError::Unsupported("could not auto-detect firmware container format; pass format explicitly".into()))?
        }
        explicit => explicit,
    };
    match fmt {
        ContainerFormat::UImage => parse_uimage(data).map(ContainerReport::UImage),
        ContainerFormat::Fit => parse_fit(data).map(ContainerReport::Fit),
        ContainerFormat::AndroidBoot => parse_android_boot(data).map(ContainerReport::AndroidBoot),
        ContainerFormat::Uf2 => parse_uf2(data).map(ContainerReport::Uf2),
        ContainerFormat::IHex => parse_ihex(data).map(ContainerReport::IHex),
        ContainerFormat::SRec => parse_srec(data).map(ContainerReport::SRec),
        ContainerFormat::EspNvs => parse_esp_nvs(data, opts).map(ContainerReport::EspNvs),
        ContainerFormat::LinuxKernel => parse_linux_kernel(data, opts).map(ContainerReport::LinuxKernel),
        ContainerFormat::LinuxKmod => parse_linux_kmod(data, opts).map(ContainerReport::LinuxKmod),
        ContainerFormat::Auto => Err(FormatError::Unsupported("unresolved auto format".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use miniz_oxide::deflate::compress_to_vec_zlib;

    fn gzip_wrap(raw: &[u8]) -> Vec<u8> {
        let mut z = compress_to_vec_zlib(raw, 6);
        let deflate = if z.len() >= 6 { &z[2..z.len() - 4] } else { &[] };
        let mut out = vec![0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0x03];
        out.extend_from_slice(deflate);
        out.extend_from_slice(&crc32(raw).to_le_bytes());
        out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
        let _ = &mut z;
        out
    }

    #[test]
    fn parses_uimage_with_crc_verification() {
        let payload = b"kernel-bytes-123";
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(&0x2705_1956u32.to_be_bytes());
        buf[12..16].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        buf[16..20].copy_from_slice(&0x8000_8000u32.to_be_bytes());
        buf[20..24].copy_from_slice(&0x8000_8000u32.to_be_bytes());
        buf[24..28].copy_from_slice(&crc32(payload).to_be_bytes());
        buf[28] = 5; // linux
        buf[29] = 22; // arm64
        buf[30] = 2; // kernel
        buf[31] = 0; // none
        buf[32..37].copy_from_slice(b"Linux");
        let hcrc = crc32(&buf);
        buf[4..8].copy_from_slice(&hcrc.to_be_bytes());
        buf.extend_from_slice(payload);

        let ContainerReport::UImage(rep) = inspect(&buf, &ContainerOptions::default()).unwrap() else { panic!("expected uImage") };
        assert!(rep.header_crc_valid);
        assert_eq!(rep.data_crc_valid, Some(true));
        assert_eq!(rep.arch_name, "arm64");
        assert_eq!(rep.image_name, "Linux");
    }

    #[test]
    fn parses_fit_images_and_configs() {
        let mut strings = Vec::new();
        let mut offs = BTreeMap::new();
        let mut s_off = |n: &str| -> u32 {
            if let Some(&o) = offs.get(n) {
                return o;
            }
            let o = strings.len() as u32;
            strings.extend_from_slice(n.as_bytes());
            strings.push(0);
            offs.insert(n.to_string(), o);
            o
        };
        let pad4 = |v: &mut Vec<u8>| {
            while !v.len().is_multiple_of(4) {
                v.push(0);
            }
        };
        let mut st = Vec::new();
        let begin = |st: &mut Vec<u8>, name: &str| {
            st.extend_from_slice(&1u32.to_be_bytes());
            st.extend_from_slice(name.as_bytes());
            st.push(0);
            pad4(st);
        };
        let prop = |st: &mut Vec<u8>, no: u32, val: &[u8]| {
            st.extend_from_slice(&3u32.to_be_bytes());
            st.extend_from_slice(&(val.len() as u32).to_be_bytes());
            st.extend_from_slice(&no.to_be_bytes());
            st.extend_from_slice(val);
            pad4(st);
        };
        let (k_desc, k_type, k_arch, k_def, k_kern) = (s_off("description"), s_off("type"), s_off("arch"), s_off("default"), s_off("kernel"));
        begin(&mut st, "");
        prop(&mut st, k_desc, b"Test FIT\0");
        begin(&mut st, "images");
        begin(&mut st, "kernel-1");
        prop(&mut st, k_type, b"kernel\0");
        prop(&mut st, k_arch, b"arm64\0");
        st.extend_from_slice(&2u32.to_be_bytes());
        st.extend_from_slice(&2u32.to_be_bytes());
        begin(&mut st, "configurations");
        prop(&mut st, k_def, b"conf-1\0");
        begin(&mut st, "conf-1");
        prop(&mut st, k_kern, b"kernel-1\0");
        st.extend_from_slice(&2u32.to_be_bytes());
        st.extend_from_slice(&2u32.to_be_bytes());
        st.extend_from_slice(&2u32.to_be_bytes());
        st.extend_from_slice(&9u32.to_be_bytes());

        let off_st = 56u32;
        let off_str = off_st + st.len() as u32;
        let total = off_str + strings.len() as u32;
        let mut out = Vec::new();
        for w in [0xd00d_feedu32, total, off_st, off_str, 40, 17, 16, 0, strings.len() as u32, st.len() as u32] {
            out.extend_from_slice(&w.to_be_bytes());
        }
        out.extend_from_slice(&[0u8; 16]);
        out.extend_from_slice(&st);
        out.extend_from_slice(&strings);

        let ContainerReport::Fit(rep) = inspect(&out, &ContainerOptions::default()).unwrap() else { panic!("expected FIT") };
        assert_eq!(rep.default_config.as_deref(), Some("conf-1"));
        assert_eq!(rep.images.len(), 1);
        assert_eq!(rep.images[0].name, "kernel-1");
        assert_eq!(rep.configurations[0].kernel.as_deref(), Some("kernel-1"));
    }

    #[test]
    fn parses_android_boot_v2() {
        let mut img = vec![0u8; 4096 + 2048];
        img[0..8].copy_from_slice(b"ANDROID!");
        img[8..12].copy_from_slice(&128u32.to_le_bytes()); // kernel size
        img[12..16].copy_from_slice(&0x1000_8000u32.to_le_bytes());
        img[36..40].copy_from_slice(&2048u32.to_le_bytes());
        img[40..44].copy_from_slice(&2u32.to_le_bytes()); // v2
        img[44..48].copy_from_slice(&(((14u32 << 14) | 1) << 11 | ((24u32 << 4) | 6)).to_le_bytes());
        img[48..55].copy_from_slice(b"testdev");
        img[64..77].copy_from_slice(b"console=ttyS0");
        let ContainerReport::AndroidBoot(rep) = inspect(&img, &ContainerOptions::default()).unwrap() else { panic!("expected android boot") };
        assert_eq!(rep.header_version, 2);
        assert_eq!(rep.os_version.as_deref(), Some("14.0.1"));
        assert_eq!(rep.os_patch_level.as_deref(), Some("2024-06"));
        assert_eq!(rep.cmdline, "console=ttyS0");
    }

    #[test]
    fn parses_uf2_ihex_and_srec() {
        // UF2
        let mut uf2 = vec![0u8; 1024];
        for i in 0..2usize {
            let b = &mut uf2[i * 512..(i + 1) * 512];
            b[0..4].copy_from_slice(&UF2_MAGIC0.to_le_bytes());
            b[4..8].copy_from_slice(&UF2_MAGIC1.to_le_bytes());
            b[8..12].copy_from_slice(&0x2000u32.to_le_bytes());
            b[12..16].copy_from_slice(&(0x1000_0000u32 + (i as u32) * 256).to_le_bytes());
            b[16..20].copy_from_slice(&256u32.to_le_bytes());
            b[20..24].copy_from_slice(&(i as u32).to_le_bytes());
            b[24..28].copy_from_slice(&2u32.to_le_bytes());
            b[28..32].copy_from_slice(&0xe48b_ff56u32.to_le_bytes()); // RP2040
            b[508..512].copy_from_slice(&UF2_MAGIC_END.to_le_bytes());
        }
        let ContainerReport::Uf2(rep) = inspect(&uf2, &ContainerOptions::default()).unwrap() else { panic!("expected UF2") };
        assert_eq!(rep.family_name, Some("RP2040"));
        assert_eq!(rep.total_payload_bytes, 512);
        assert_eq!(rep.segments.len(), 1);
        assert!(rep.missing_block_indices.is_empty());

        // Intel HEX
        let ihex = b":020000040800F2\n:0400000001020304F2\n:0400000508000001EE\n:00000001FF\n";
        let ContainerReport::IHex(ir) = inspect(ihex, &ContainerOptions::default()).unwrap() else { panic!("expected ihex") };
        assert!(ir.eof_seen);
        assert_eq!(ir.total_payload_bytes, 4);
        assert_eq!(ir.entry_address.as_deref(), Some("0x8000001"));
        assert_eq!(ir.segments[0].start_address, "0x8000000");

        // Motorola S-Record
        let srec = b"S00600004844521B\nS107100001020304DE\nS5030001FB\nS9031000EC\n";
        let ContainerReport::SRec(sr) = inspect(srec, &ContainerOptions::default()).unwrap() else { panic!("expected srec") };
        assert_eq!(sr.header_text.as_deref(), Some("HDR"));
        assert_eq!(sr.count_verified, Some(true));
        assert_eq!(sr.entry_address.as_deref(), Some("0x1000"));
    }

    #[test]
    fn parses_esp_nvs_v2_with_string_and_corrupt_slot_recovery() {
        let mut page = vec![0xffu8; 4096];
        page[0..4].copy_from_slice(&0xffff_fffeu32.to_le_bytes()); // ACTIVE
        page[4..8].copy_from_slice(&1u32.to_le_bytes());
        page[8] = 0xfe; // v2
        let hcrc = esp_nvs_crc32(&page[4..28]);
        page[28..32].copy_from_slice(&hcrc.to_le_bytes());
        // Slots 0,1,2,3,4 written: 10b each -> byte 0 = 0xAA, byte 1 = 0xFE
        page[32] = 0xaa;
        page[33] = 0xfe;

        let make_item = |ns: u8, ty: u8, span: u8, chunk: u8, key: &str, data8: &[u8]| -> [u8; 32] {
            let mut it = [0xffu8; 32];
            it[0] = ns;
            it[1] = ty;
            it[2] = span;
            it[3] = chunk;
            it[8..24].fill(0);
            let kb = key.as_bytes();
            it[8..8 + kb.len().min(15)].copy_from_slice(&kb[..kb.len().min(15)]);
            it[24..24 + data8.len().min(8)].copy_from_slice(&data8[..data8.len().min(8)]);
            let mut ci = [0u8; 28];
            ci[..4].copy_from_slice(&it[..4]);
            ci[4..28].copy_from_slice(&it[8..32]);
            it[4..8].copy_from_slice(&esp_nvs_crc32(&ci).to_le_bytes());
            it
        };
        page[64..96].copy_from_slice(&make_item(0, 0x01, 1, 0xff, "wifi", &[1]));
        // Corrupt slot 1
        page[96] = 0xde;
        // Slot 2: u32 channel=6
        page[128..160].copy_from_slice(&make_item(1, 0x04, 1, 0xff, "channel", &6u32.to_le_bytes()));
        // Slot 3..4: sz ssid="my-ssid\0"
        let sbytes = b"my-ssid\0";
        let mut d8 = [0xffu8; 8];
        d8[0..2].copy_from_slice(&(sbytes.len() as u16).to_le_bytes());
        d8[4..8].copy_from_slice(&esp_nvs_crc32(sbytes).to_le_bytes());
        page[160..192].copy_from_slice(&make_item(1, 0x21, 2, 0xff, "ssid", &d8));
        page[192..192 + sbytes.len()].copy_from_slice(sbytes);

        let ContainerReport::EspNvs(rep) = inspect(&page, &ContainerOptions::default()).unwrap() else { panic!("expected esp nvs") };
        assert_eq!(rep.corrupt_entry_count, 1);
        assert_eq!(rep.namespaces.len(), 1);
        assert_eq!(rep.namespaces[0].name, "wifi");
        assert_eq!(rep.entries.len(), 2);
        assert_eq!(rep.entries[0].value_integer.as_deref(), Some("6"));
        assert_eq!(rep.entries[1].value_text.as_deref(), Some("my-ssid"));
    }

    #[test]
    fn parses_linux_kernel_and_kmod_and_survives_mutations() {
        let cfg = b"CONFIG_64BIT=y\nCONFIG_HZ=250\n# CONFIG_DEBUG_INFO is not set\n";
        let mut kern = vec![0u8; 64];
        kern.extend_from_slice(b"Linux version 6.8.0-bid (builder@host) (gcc 13.2.0) #1 SMP\0");
        kern.extend_from_slice(b"IKCFG_ST");
        kern.extend_from_slice(&gzip_wrap(cfg));
        kern.extend_from_slice(b"IKCFG_ED");

        let ContainerReport::LinuxKernel(kr) = inspect(&kern, &ContainerOptions::default()).unwrap() else { panic!("expected linux kernel") };
        assert_eq!(kr.banner.as_ref().and_then(|b| b.version.as_deref()), Some("6.8.0-bid"));
        assert_eq!(kr.config.option_count, 3);
        assert_eq!(kr.config.entries[2].kind, "not_set");

        // Minimal ELF64 ET_REL .ko with .modinfo + __versions + signature trailer
        let shstr = b"\0.shstrtab\0.modinfo\0__versions\0";
        let modinfo = b"license=GPL\0vermagic=6.8.0\0";
        let mut ver = [0u8; 64];
        ver[0..8].copy_from_slice(&0x1234_5678u64.to_le_bytes());
        ver[8..14].copy_from_slice(b"printk");
        let mut ko = vec![0u8; 0x200];
        ko[0..4].copy_from_slice(b"\x7fELF");
        ko[4] = 2;
        ko[5] = 1;
        ko[6] = 1;
        ko[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
        ko[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86_64
        ko[40..48].copy_from_slice(&0x200u64.to_le_bytes());
        ko[58..60].copy_from_slice(&64u16.to_le_bytes());
        ko[60..62].copy_from_slice(&4u16.to_le_bytes());
        ko[62..64].copy_from_slice(&1u16.to_le_bytes());
        ko[0x40..0x40 + shstr.len()].copy_from_slice(shstr);
        ko[0x80..0x80 + modinfo.len()].copy_from_slice(modinfo);
        ko[0xc0..0x100].copy_from_slice(&ver);
        let shdr = |name: u32, ty: u32, off: u64, sz: u64| -> Vec<u8> {
            let mut s = vec![0u8; 64];
            s[0..4].copy_from_slice(&name.to_le_bytes());
            s[4..8].copy_from_slice(&ty.to_le_bytes());
            s[24..32].copy_from_slice(&off.to_le_bytes());
            s[32..40].copy_from_slice(&sz.to_le_bytes());
            s
        };
        ko.extend_from_slice(&shdr(0, 0, 0, 0));
        ko.extend_from_slice(&shdr(1, 3, 0x40, shstr.len() as u64));
        ko.extend_from_slice(&shdr(11, 1, 0x80, modinfo.len() as u64));
        ko.extend_from_slice(&shdr(20, 1, 0xc0, 64));
        ko.extend_from_slice(b"Key");
        ko.extend_from_slice(&[0xaa, 0xbb]);
        ko.extend_from_slice(&[0x11; 8]);
        let mut msig = [0u8; 12];
        msig[0] = 1;
        msig[1] = 4;
        msig[2] = 2;
        msig[3] = 3;
        msig[4] = 2;
        msig[8..12].copy_from_slice(&8u32.to_be_bytes());
        ko.extend_from_slice(&msig);
        ko.extend_from_slice(b"~Module signature appended~\n");

        let ContainerReport::LinuxKmod(km) = inspect(&ko, &ContainerOptions::default()).unwrap() else { panic!("expected kmod") };
        assert_eq!(km.applicability, "applicable");
        assert_eq!(km.modinfo.len(), 2);
        assert_eq!(km.versions[0].name, "printk");
        assert_eq!(km.signature.as_ref().map(|s| s.signer.as_str()), Some("Key"));

        for m in breakitdown_testkit::mutations(&ko).into_iter().step_by(9) {
            let _ = inspect(&m, &ContainerOptions::default());
        }
    }
}
