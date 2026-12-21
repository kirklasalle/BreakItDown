//! Stage S3 Wave 2 pure-Rust engine tools (`L4` wrappers over `breakitdown_formats`):
//! - `firmware_devicetree_show` (graduates REA `inspect_devicetree`)
//! - `firmware_uefi_show` (graduates REA `inspect_uefi_firmware` and `inspect_uefi_nvram`)
//! - `firmware_uefi_extract` (graduates REA `extract_uefi_firmware`)
//! - `firmware_container_show` (graduates REA `inspect_esp_nvs`, `inspect_kernel_build_config`,
//!   and `inspect_kernel_module`, plus U-Boot `uImage`/FIT, Android boot, UF2, Intel HEX, S-Record)
//!
//! All four operate purely in Rust with zero external runtime requirements and are refused
//! in Clean room mode (`deep_mode == false`).

use super::artifact_tools::{UnlessWritten, create_absent_dir, safe_components, write_new_file};
use super::native_common::{params_json, spec};
use super::static_input::{self, builder, format_err};
use super::{Detail, detailed};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use breakitdown_evidence::{Authority, Confidence, Coverage, CoverageStatus, Limitation, Location, ToolError, sha256_hex};
use breakitdown_formats::{devicetree, fw_container, uefi};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub fn specs() -> Vec<ToolSpec> {
    let e = Effects::EVIDENCE | Effects::CARRIES_TARGET_CONTENT;
    vec![
        spec(
            "firmware_devicetree_show",
            "Flattened devicetree (.dtb)",
            "Inspect a Flattened DeviceTree Blob (FDT v16/v17+ backwards-compatible with v17) without execution or external tools: validated 40-byte header, memory reservation map, full node/property tree with bounded raw hex previews, derived standard strings/cells, parent-scoped #address-cells/#size-cells reg tuples, /aliases, /chosen, and single-cell phandle cross-references with unresolved targets. Built-in pure-Rust parser.",
            "Inspect a hardware devicetree (.dtb) to see memory reservations, devices, addresses, and aliases.",
            Toolset::Formats,
            e,
            Requires::Nothing,
            schema_of::<DevicetreeParams>,
            firmware_devicetree_show,
        ),
        spec(
            "firmware_uefi_show",
            "UEFI firmware volumes & NVRAM",
            "Map PI firmware volumes (_FVH), FFSv2/FFSv3 files, section chains (PE32, PIC, TE Terse Executable, DXE/PEI/MM DEPEX disassembly, USER_INTERFACE, VERSION, RAW, FREEFORM_SUBTYPE_GUID, nested FIRMWARE_VOLUME_IMAGE, and GUID_DEFINED LZMA/LZMAF86/CRC32/zlib decompression), well-known EFI GUID names, AMD PSP directory candidates, uncovered flash regions, plus TianoCore EDK2 VARIABLE_STORE_HEADER and AMI NVAR NVRAM variable stores. Built-in pure-Rust parser.",
            "Map UEFI firmware volumes, drivers, sections, and NVRAM variable stores inside a flash image.",
            Toolset::Formats,
            e,
            Requires::Nothing,
            schema_of::<UefiParams>,
            firmware_uefi_show,
        ),
        spec(
            "firmware_uefi_extract",
            "Extract UEFI firmware",
            "Extract FFS file bodies and section payloads from a local UEFI firmware image into an absent directory (output_directory must not exist yet), preserving SHA-256 hashes, owning FFS metadata (GUID, UI string, type), source streams, and original file ranges (null for decoded bytes). Never overwrites or escapes output_directory. Writes manifest.json with the full extraction record. Built-in pure-Rust parser.",
            "Extract UEFI drivers and section payloads from a firmware image into a fresh folder.",
            Toolset::Formats,
            e | Effects::MUTATES_SESSION | Effects::WRITES_FILESYSTEM,
            Requires::Nothing,
            schema_of::<UefiExtractParams>,
            firmware_uefi_extract,
        ),
        spec(
            "firmware_container_show",
            "Firmware & boot containers",
            "Inspect embedded, boot-image, flash, and Linux kernel containers: U-Boot legacy uImage (CRC-32 verified), U-Boot FIT (images & configurations via devicetree parser), Android boot image (ANDROID! v0-v4 & VNDRBOOT), Microsoft UF2, Intel HEX, Motorola S-Record, ESP-IDF v1/v2 NVS flash partitions (CRC-32 seed 0xFFFFFFFF, slot-by-slot recovery, v1/v2 blobs), Linux kernel images (vmlinux/Image/bzImage banner & framed IKCFG_ST..IKCFG_ED gzipped CONFIG_IKCONFIG), and uncompressed ELF32/64 ET_REL Linux kernel modules (.modinfo, __versions, __version_ext_*, __ksymtab_strings, __kcrctab*, appended module signature trailer). Built-in pure-Rust parser.",
            "Inspect boot images, microcontroller flash formats, ESP-IDF NVS, Linux kernels, and kernel modules.",
            Toolset::Formats,
            e,
            Requires::Nothing,
            schema_of::<ContainerParams>,
            firmware_container_show,
        ),
    ]
}

fn d_fdt_file() -> u64 {
    4 << 20
}
fn d_fdt_nodes() -> usize {
    devicetree::DEFAULT_MAX_NODES
}
fn d_fdt_props() -> usize {
    devicetree::DEFAULT_MAX_PROPERTIES
}
fn d_fdt_depth() -> usize {
    devicetree::DEFAULT_MAX_DEPTH
}
fn d_max_decoded() -> usize {
    devicetree::DEFAULT_MAX_DECODED_BYTES
}
fn d_uefi_file() -> u64 {
    128 << 20
}
fn d_uefi_depth() -> usize {
    uefi::DEFAULT_MAX_DEPTH
}
fn d_uefi_vols() -> usize {
    uefi::DEFAULT_MAX_VOLUMES
}
fn d_uefi_files() -> usize {
    uefi::DEFAULT_MAX_FILES
}
fn d_uefi_stores() -> usize {
    uefi::DEFAULT_MAX_STORES
}
fn d_true() -> bool {
    true
}
fn d_out_bytes() -> u64 {
    256 << 20
}
fn d_out_files() -> usize {
    10_000
}
fn d_container_file() -> u64 {
    64 << 20
}
fn d_max_entries() -> usize {
    fw_container::DEFAULT_MAX_ENTRIES
}
fn d_limit() -> usize {
    fw_container::DEFAULT_LIMIT
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DevicetreeParams {
    /// Absolute path of a `.dtb` file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Maximum file size to read in bytes (default 4 MiB).
    #[serde(default = "d_fdt_file")]
    pub max_file_bytes: u64,
    #[serde(default = "d_fdt_nodes")]
    pub max_nodes: usize,
    #[serde(default = "d_fdt_props")]
    pub max_properties: usize,
    #[serde(default = "d_fdt_depth")]
    pub max_depth: usize,
    #[serde(default = "d_max_decoded")]
    pub max_decoded_bytes: usize,
    /// `complete` (default) or `summary`.
    #[serde(default)]
    pub detail: Detail,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UefiParams {
    /// Absolute path of a UEFI flash image; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Maximum file size to read in bytes (default 128 MiB).
    #[serde(default = "d_uefi_file")]
    pub max_file_bytes: u64,
    #[serde(default = "d_uefi_depth")]
    pub max_depth: usize,
    #[serde(default = "d_uefi_vols")]
    pub max_volumes: usize,
    #[serde(default = "d_uefi_files")]
    pub max_files: usize,
    #[serde(default = "d_uefi_stores")]
    pub max_stores: usize,
    #[serde(default = "d_true")]
    pub include_compressed: bool,
    /// `complete` (default) or `summary`.
    #[serde(default)]
    pub detail: Detail,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UefiExtractParams {
    /// Absolute path of a UEFI flash image; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Absolute path of a folder that does not exist yet (its parent must exist).
    pub output_directory: String,
    #[serde(default = "d_uefi_file")]
    pub max_file_bytes: u64,
    #[serde(default = "d_uefi_depth")]
    pub max_depth: usize,
    #[serde(default = "d_uefi_vols")]
    pub max_volumes: usize,
    #[serde(default = "d_uefi_files")]
    pub max_files: usize,
    #[serde(default = "d_out_bytes")]
    pub max_output_bytes: u64,
    #[serde(default = "d_out_files")]
    pub max_output_files: usize,
    #[serde(default = "d_true")]
    pub include_compressed: bool,
    /// `complete` (default) or `summary`.
    #[serde(default)]
    pub detail: Detail,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ContainerKindParam {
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

impl From<ContainerKindParam> for fw_container::ContainerFormat {
    fn from(v: ContainerKindParam) -> Self {
        match v {
            ContainerKindParam::Auto => Self::Auto,
            ContainerKindParam::UImage => Self::UImage,
            ContainerKindParam::Fit => Self::Fit,
            ContainerKindParam::AndroidBoot => Self::AndroidBoot,
            ContainerKindParam::Uf2 => Self::Uf2,
            ContainerKindParam::IHex => Self::IHex,
            ContainerKindParam::SRec => Self::SRec,
            ContainerKindParam::EspNvs => Self::EspNvs,
            ContainerKindParam::LinuxKernel => Self::LinuxKernel,
            ContainerKindParam::LinuxKmod => Self::LinuxKmod,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContainerParams {
    /// Absolute path of the container/image; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Container format (`auto` detects from magic/headers).
    #[serde(default)]
    pub format: ContainerKindParam,
    /// Optional 4096-byte-aligned start offset for ESP-IDF NVS partitions (default 0).
    #[serde(default)]
    pub partition_offset: u64,
    /// Optional 4096-byte-aligned byte length for ESP-IDF NVS partitions.
    #[serde(default)]
    pub partition_bytes: Option<u64>,
    /// Optional exact `CONFIG_*` filter for Linux kernel `IKCONFIG`.
    #[serde(default)]
    pub config_name: Option<String>,
    /// Maximum file size to read in bytes (default 64 MiB).
    #[serde(default = "d_container_file")]
    pub max_file_bytes: u64,
    /// Maximum decoded bytes for compressed payloads (default 32 MiB).
    #[serde(default = "d_max_decoded")]
    pub max_decoded_bytes: usize,
    /// Maximum entries decoded (default 16,384).
    #[serde(default = "d_max_entries")]
    pub max_entries: usize,
    /// First row of paged `IKCONFIG` entries (default 0).
    #[serde(default)]
    pub offset: usize,
    /// Maximum `IKCONFIG` entries per page (default 256).
    #[serde(default = "d_limit")]
    pub limit: usize,
    /// `complete` (default) or `summary`.
    #[serde(default)]
    pub detail: Detail,
}

fn firmware_devicetree_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: DevicetreeParams = parse_params(params)?;
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    ctx.report(None, format!("Inspecting devicetree {}", input.name));
    let limits = devicetree::FdtLimits {
        max_nodes: p.max_nodes.max(1),
        max_properties: p.max_properties.max(1),
        max_depth: p.max_depth.max(1),
        max_decoded_bytes: p.max_decoded_bytes.max(1),
    };
    let report = devicetree::inspect(&input.bytes, &limits).map_err(|e| format_err(e, "a flattened devicetree blob (.dtb)"))?;
    ctx.cancel.check()?;

    let summary = format!(
        "FDT v{} ({} bytes): {} node(s), {} property(ies), {} reservation(s), {} phandle ref(s) ({} unresolved).",
        report.header.version,
        report.blob_bytes,
        report.summary.node_count,
        report.summary.property_count,
        report.summary.reservation_count,
        report.summary.reference_count,
        report.summary.unresolved_phandle_count,
    );
    let extras = json!({
        "version": report.header.version,
        "totalsize": report.header.totalsize,
        "node_count": report.summary.node_count,
        "property_count": report.summary.property_count,
        "reservation_count": report.summary.reservation_count,
        "unresolved_phandle_count": report.summary.unresolved_phandle_count,
    });
    let ev = builder(ctx, "firmware_devicetree_show", input.subject.clone(), params_json(&p))
        .result(json!({"path": input.path, "report": report}))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .limitations(vec![Limitation::new(
            "binding_semantics_unknown",
            "Binding-specific arrays, runtime overlays, and dynamic firmware fixups are not interpreted.",
        )])
        .coverage(Coverage::complete(report.summary.node_count as u64))
        .location(Location::new("path", input.path.display().to_string()))
        .target_content(true)
        .build()?;
    detailed(ctx, ev, p.detail, extras)
}

fn firmware_uefi_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: UefiParams = parse_params(params)?;
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    ctx.report(None, format!("Mapping UEFI firmware & NVRAM in {}", input.name));
    let opts = uefi::UefiOptions {
        max_depth: p.max_depth.min(32),
        max_volumes: p.max_volumes.max(1),
        max_files: p.max_files.max(1),
        max_decoded_bytes: uefi::DEFAULT_MAX_DECODED_BYTES,
        include_compressed: p.include_compressed,
        max_stores: p.max_stores.max(1),
    };
    let (report, _) = uefi::inspect_with_extractions(&input.bytes, &opts, false).map_err(|e| format_err(e, "a UEFI flash image"))?;
    ctx.cancel.check()?;

    let summary = format!(
        "UEFI ({}): {} volume(s), {} FFS file(s), {} section(s), {} EDK2 store(s) ({} var(s)), {} AMI NVAR store(s) ({} entry(ies)), {} PSP candidate(s).",
        report.entry_basis,
        report.counts.volume_count,
        report.counts.ffs_file_count,
        report.counts.section_count,
        report.counts.edk2_store_count,
        report.counts.edk2_variable_count,
        report.counts.ami_nvar_store_count,
        report.counts.ami_nvar_entry_count,
        report.counts.psp_candidate_count,
    );
    let mut lims = vec![Limitation::new(
        "uefi_static_only",
        "NVRAM variable payloads are not interpreted; EFI standard compression (type 1) is recorded without decoding.",
    )];
    if report.truncated {
        lims.push(Limitation::new("truncated", "Stopped at configured volume or file budget."));
    }
    let extras = json!({"entry_basis": report.entry_basis, "counts": report.counts, "truncated": report.truncated});
    let ev = builder(ctx, "firmware_uefi_show", input.subject.clone(), params_json(&p))
        .result(json!({"path": input.path, "report": report}))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .limitations(lims)
        .coverage(if report.truncated {
            Coverage { status: CoverageStatus::Partial, examined: Some(report.counts.ffs_file_count as u64), total: None, next_offset: None }
        } else {
            Coverage::complete(report.counts.volume_count as u64)
        })
        .location(Location::new("path", input.path.display().to_string()))
        .target_content(true)
        .build()?;
    detailed(ctx, ev, p.detail, extras)
}

fn firmware_uefi_extract(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: UefiExtractParams = parse_params(params)?;
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    let out_dir = create_absent_dir(&p.output_directory)?;
    let keep = UnlessWritten::new(&out_dir);
    ctx.report(None, format!("Extracting UEFI firmware from {}", input.name));

    let opts = uefi::UefiOptions {
        max_depth: p.max_depth.min(32),
        max_volumes: p.max_volumes.max(1),
        max_files: p.max_files.max(1),
        max_decoded_bytes: uefi::DEFAULT_MAX_DECODED_BYTES,
        include_compressed: p.include_compressed,
        max_stores: uefi::DEFAULT_MAX_STORES,
    };
    let (report, items) = uefi::inspect_with_extractions(&input.bytes, &opts, true).map_err(|e| format_err(e, "a UEFI flash image"))?;
    ctx.cancel.check()?;

    let mut written = Vec::new();
    let mut skipped = Vec::new();
    let mut bytes_written = 0u64;
    let mut truncated = report.truncated;

    for item in items {
        ctx.cancel.check()?;
        if written.len() >= p.max_output_files || bytes_written.saturating_add(item.bytes.len() as u64) > p.max_output_bytes {
            truncated = true;
            break;
        }
        let Ok(comps) = safe_components(&item.relative_path) else {
            skipped.push(json!({"path": item.relative_path, "reason": "unsafe relative path"}));
            continue;
        };
        match write_new_file(&out_dir, &comps, &item.bytes) {
            Ok(full_path) => {
                bytes_written = bytes_written.saturating_add(item.bytes.len() as u64);
                written.push(json!({
                    "relative_path": item.relative_path,
                    "path": full_path,
                    "size": item.bytes.len(),
                    "sha256": item.sha256,
                    "source": item.source_kind,
                    "source_stream": item.source_stream,
                    "original_file_range": item.original_file_range.map(|(offset, length)| json!({"offset": offset, "length": length})),
                    "ffs_file": {
                        "guid": item.ffs_guid,
                        "ui_string": item.ffs_ui_string,
                        "type_name": item.ffs_type_name,
                        "logical_path": item.ffs_logical_path,
                    }
                }));
            }
            Err(e) => {
                skipped.push(json!({"path": item.relative_path, "reason": e}));
            }
        }
    }

    let manifest = json!({
        "source_path": input.path,
        "source_sha256": sha256_hex(&input.bytes),
        "volumes": report.counts.volume_count,
        "files_written": written.len(),
        "bytes_written": bytes_written,
        "truncated": truncated,
        "files": written,
        "skipped": skipped,
    });
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| ToolError::internal(e.to_string()))?;
    let _ = write_new_file(&out_dir, &["manifest.json".to_string()], &manifest_bytes);
    keep.keep();

    let summary = format!(
        "Extracted {} UEFI payload(s) ({} bytes) from {} volume(s) into {}.",
        written.len(),
        bytes_written,
        report.counts.volume_count,
        out_dir.display(),
    );
    let extras = json!({"output_directory": out_dir, "files_written": written.len(), "bytes_written": bytes_written, "truncated": truncated});
    let ev = builder(ctx, "firmware_uefi_extract", input.subject.clone(), params_json(&p))
        .result(json!({
            "output_directory": out_dir,
            "volumes": report.counts.volume_count,
            "files_written": written.len(),
            "bytes_written": bytes_written,
            "truncated": truncated,
            "files": written,
            "skipped": skipped,
        }))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .limitations(vec![Limitation::new(
            "extracted_untrusted",
            "Extracted payloads are untrusted target bytes; pass extracted PE32/TE files to native tools for further inspection.",
        )])
        .coverage(if truncated {
            Coverage { status: CoverageStatus::Partial, examined: Some(written.len() as u64), total: None, next_offset: None }
        } else {
            Coverage::complete(written.len() as u64)
        })
        .location(Location::new("path", out_dir.display().to_string()))
        .target_content(true)
        .build()?;
    detailed(ctx, ev, p.detail, extras)
}

fn firmware_container_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: ContainerParams = parse_params(params)?;
    let input = static_input::load(ctx, p.path.as_deref(), p.max_file_bytes)?;
    ctx.report(None, format!("Inspecting firmware container {}", input.name));
    let opts = fw_container::ContainerOptions {
        format: p.format.into(),
        partition_offset: p.partition_offset,
        partition_bytes: p.partition_bytes,
        max_decoded_bytes: p.max_decoded_bytes.max(1),
        max_entries: p.max_entries.max(1),
        config_name: p.config_name.clone(),
        offset: p.offset,
        limit: p.limit.clamp(1, 4096),
    };
    let report = fw_container::inspect(&input.bytes, &opts).map_err(|e| format_err(e, "a supported firmware/boot/kernel container"))?;
    ctx.cancel.check()?;

    let kind = report.kind_name();
    let summary = match &report {
        fw_container::ContainerReport::UImage(u) => format!(
            "U-Boot uImage {:?} ({} {} {}, {} bytes, header_crc={}, data_crc={:?}).",
            u.image_name, u.os_name, u.arch_name, u.type_name, u.data_size, u.header_crc_valid, u.data_crc_valid
        ),
        fw_container::ContainerReport::Fit(f) => {
            format!("U-Boot FIT: {} image(s), {} config(s), default={:?}.", f.images.len(), f.configurations.len(), f.default_config)
        }
        fw_container::ContainerReport::AndroidBoot(a) => {
            format!("{} v{}: page_size={}, {} component(s), os={:?}.", a.variant, a.header_version, a.page_size, a.components.len(), a.os_version)
        }
        fw_container::ContainerReport::Uf2(u) => {
            format!("UF2: {} block(s), {} payload bytes, {} segment(s), family={:?}.", u.block_count, u.total_payload_bytes, u.segments.len(), u.family_name)
        }
        fw_container::ContainerReport::IHex(t) => {
            format!("Intel HEX: {} record(s), {} bytes, {} segment(s), entry={:?}.", t.record_count, t.total_payload_bytes, t.segments.len(), t.entry_address)
        }
        fw_container::ContainerReport::SRec(t) => {
            format!(
                "Motorola S-Record: {} record(s), {} bytes, {} segment(s), entry={:?}.",
                t.record_count,
                t.total_payload_bytes,
                t.segments.len(),
                t.entry_address
            )
        }
        fw_container::ContainerReport::EspNvs(n) => format!(
            "ESP-IDF NVS: {} page(s), {} namespace(s), {} entry(ies), {} corrupt, {} undecoded.",
            n.page_count,
            n.namespaces.len(),
            n.entries.len(),
            n.corrupt_entry_count,
            n.undecoded_page_count
        ),
        fw_container::ContainerReport::LinuxKernel(k) => format!(
            "Linux kernel ({}): version={:?}, IKCONFIG={} ({} option(s)).",
            k.format,
            k.banner.as_ref().and_then(|b| b.version.as_deref()),
            k.config.status,
            k.config.option_count
        ),
        fw_container::ContainerReport::LinuxKmod(m) => format!(
            "Linux kernel module ({}, {}): {} modinfo, {} versions, signed={}.",
            m.format,
            m.applicability,
            m.modinfo.len(),
            m.versions.len(),
            m.signature.is_some()
        ),
    };
    let extras = json!({"kind": kind, "file_size": input.bytes.len()});
    let ev = builder(ctx, "firmware_container_show", input.subject.clone(), params_json(&p))
        .result(json!({"path": input.path, "report": report}))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OriginalFiles)
        .limitations(vec![Limitation::new(
            "static_container_inspection",
            "Target bytes are parsed statically without execution, decryption, or signature trust verification.",
        )])
        .coverage(Coverage::complete(1))
        .location(Location::new("path", input.path.display().to_string()))
        .target_content(true)
        .build()?;
    detailed(ctx, ev, p.detail, extras)
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::call;
    use crate::{CallOptions, Caller, Consent, Engine, clean_room};
    use breakitdown_testkit::temp_file;
    use serde_json::json;

    fn minimal_dtb() -> Vec<u8> {
        let mut out = Vec::with_capacity(72);
        for field in [0xd00d_feedu32, 72, 56, 72, 40, 17, 16, 0, 0, 16] {
            out.extend_from_slice(&field.to_be_bytes());
        }
        out.extend_from_slice(&[0u8; 16]);
        for w in [1u32, 0, 2, 9] {
            out.extend_from_slice(&w.to_be_bytes());
        }
        out
    }

    #[test]
    fn wave2_tools_return_target_content_evidence_and_refuse_clean_room() {
        let dtb = temp_file("board.dtb", &minimal_dtb());
        let mut s = crate::testing::session();
        s.settings.deep_mode = true;
        let eng = Engine::new(s);
        let ev = call(&eng, "firmware_devicetree_show", json!({"path": dtb}));
        assert_eq!(ev["carries_target_content"], true);
        assert_eq!(ev["result"]["report"]["header"]["version"], 17);

        let mut clean = crate::testing::session();
        clean.settings.deep_mode = false;
        let clean_eng = Engine::new(clean);
        for id in ["firmware_devicetree_show", "firmware_uefi_show", "firmware_uefi_extract", "firmware_container_show"] {
            let err = clean_eng
                .call(id, json!({"path": dtb, "output_directory": dtb.with_extension("out")}), CallOptions::new(Caller::Cli).with_consent(Consent::Granted))
                .unwrap_err();
            assert!(clean_room::is_refusal(&err), "Clean room must refuse {id}: {err:?}");
        }
    }
}
