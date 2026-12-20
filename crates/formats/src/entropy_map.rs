//! Pure-Rust sliding-window Shannon byte entropy map, packing indicator scan, and PE overlay
//! splitter (`certificate_table` vs `other` ranges with SHA-256 and leading format detection).
//! Zero `unsafe`, `wasm32-unknown-unknown`-safe.

use crate::binary::parse_binary;
use crate::{FormatError, entropy, pe};
use serde::Serialize;
use sha2::{Digest as _, Sha256};

pub const DEFAULT_BLOCK_SIZE: usize = 4096;
pub const MIN_BLOCK_SIZE: usize = 256;
pub const MAX_BLOCK_SIZE: usize = 65_536;
pub const MAX_WINDOW_BLOCKS: usize = 32_768;
pub const HIGH_ENTROPY_THRESHOLD: f32 = 7.2;
pub const ELEVATED_ENTROPY_THRESHOLD: f32 = 6.5;
pub const LOW_ENTROPY_THRESHOLD: f32 = 1.0;

#[derive(Debug, Clone, Copy)]
pub struct EntropyOptions {
    pub block_size: usize,
    pub offset: u64,
    pub length: Option<u64>,
}

impl Default for EntropyOptions {
    fn default() -> Self {
        Self { block_size: DEFAULT_BLOCK_SIZE, offset: 0, length: None }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ByteClasses {
    pub null_bytes: u64,
    pub ascii_printable_bytes: u64,
    pub high_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EntropyBlock {
    pub index: usize,
    pub offset: u64,
    pub length: usize,
    pub entropy: f32,
    pub class: &'static str,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EntropyRun {
    pub kind: &'static str,
    pub start_offset: u64,
    pub end_offset: u64,
    pub byte_length: u64,
    pub block_count: usize,
    pub mean_entropy: f32,
    pub peak_entropy: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PackingIndicator {
    pub kind: &'static str,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OverlayRange {
    pub kind: &'static str,
    pub offset: u64,
    pub size: u64,
    pub sha256: String,
    pub sample_4k_entropy: f32,
    pub first_16_bytes_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leading_format: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PeOverlayReport {
    pub image_end: u64,
    pub present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overlay_offset: Option<u64>,
    pub overlay_size: u64,
    pub zero_size_sections: Vec<String>,
    pub ranges: Vec<OverlayRange>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EntropyReport {
    pub file_size: u64,
    pub sha256: String,
    pub file_entropy: f32,
    pub block_size: usize,
    pub window_offset: u64,
    pub window_length: u64,
    pub byte_classes: ByteClasses,
    pub block_count: usize,
    pub run_count: usize,
    pub blocks: Vec<EntropyBlock>,
    pub runs: Vec<EntropyRun>,
    pub longest_runs: Vec<EntropyRun>,
    pub packing_indicators: Vec<PackingIndicator>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pe_overlay: Option<PeOverlayReport>,
}

const PACKER_SECTIONS: &[&str] = &[".UPX", "UPX0", "UPX1", ".aspack", ".adata", ".vmp", ".themida", ".enigma", ".petite", ".mpress"];

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[usize::from(b >> 4)] as char);
        out.push(DIGITS[usize::from(b & 0xf)] as char);
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

fn classify_entropy(e: f32) -> &'static str {
    if e <= LOW_ENTROPY_THRESHOLD {
        "low"
    } else if e >= HIGH_ENTROPY_THRESHOLD {
        "high"
    } else if e >= ELEVATED_ENTROPY_THRESHOLD {
        "elevated"
    } else {
        "moderate"
    }
}

fn sniff_leading_format(bytes: &[u8]) -> Option<String> {
    if let Some(kind) = craft_sniff::identify(bytes) {
        return Some(format!("{kind:?}").to_lowercase());
    }
    if bytes.starts_with(b"<?xml") || bytes.starts_with(b"<") {
        return Some("xml".into());
    }
    if bytes.starts_with(b"{") || bytes.starts_with(b"[") {
        return Some("json".into());
    }
    if bytes.len() >= 2 && bytes.first() == Some(&0x30) && matches!(bytes.get(1), Some(0x80..=0x84)) {
        return Some("der".into());
    }
    None
}

fn compute_pe_overlay(data: &[u8]) -> Option<PeOverlayReport> {
    if !craft_pe::has_pe_header(data) {
        return None;
    }
    let h = pe::headers(data).ok()?;
    let mut image_end = u64::from(h.size_of_headers);
    let mut zero_size_sections = Vec::new();
    for s in &h.sections {
        if s.raw_size == 0 {
            zero_size_sections.push(s.name.clone());
        } else {
            image_end = image_end.max(u64::from(s.raw_offset).saturating_add(u64::from(s.raw_size)));
        }
    }
    let file_len = data.len() as u64;
    if file_len <= image_end {
        return Some(PeOverlayReport { image_end, present: false, overlay_offset: None, overlay_size: 0, zero_size_sections, ranges: Vec::new() });
    }
    let overlay_size = file_len - image_end;
    let mut spans: Vec<(&'static str, u64, u64)> = Vec::new();

    // DataDirectory[4] (security) holds a raw FILE OFFSET (not an RVA).
    if let Some(&(sec_off, sec_sz)) = h.data_dirs.get(4)
        && sec_off != 0
        && sec_sz != 0
    {
        let c_start = u64::from(sec_off);
        let c_end = c_start.saturating_add(u64::from(sec_sz));
        if c_start >= image_end && c_end <= file_len {
            if c_start > image_end {
                spans.push(("other", image_end, c_start));
            }
            spans.push(("certificate_table", c_start, c_end));
            if c_end < file_len {
                spans.push(("other", c_end, file_len));
            }
        }
    }
    if spans.is_empty() {
        spans.push(("other", image_end, file_len));
    }

    let mut ranges = Vec::with_capacity(spans.len());
    for (kind, start, end) in spans {
        let (Ok(s), Ok(e)) = (usize::try_from(start), usize::try_from(end)) else { continue };
        let Some(slice) = data.get(s..e) else { continue };
        let sample = slice.get(..4096).unwrap_or(slice);
        let first16 = slice.get(..16).unwrap_or(slice);
        ranges.push(OverlayRange {
            kind,
            offset: start,
            size: end - start,
            sha256: sha256_hex(slice),
            sample_4k_entropy: entropy(sample),
            first_16_bytes_hex: hex_lower(first16),
            leading_format: (kind == "other").then(|| sniff_leading_format(slice)).flatten(),
        });
    }

    Some(PeOverlayReport { image_end, present: true, overlay_offset: Some(image_end), overlay_size, zero_size_sections, ranges })
}

pub fn inspect(data: &[u8], opts: &EntropyOptions) -> Result<EntropyReport, FormatError> {
    if !opts.block_size.is_power_of_two() || !(MIN_BLOCK_SIZE..=MAX_BLOCK_SIZE).contains(&opts.block_size) {
        return Err(FormatError::Malformed(format!("block_size ({}) must be a power of two between {MIN_BLOCK_SIZE} and {MAX_BLOCK_SIZE}", opts.block_size)));
    }
    let file_size = data.len() as u64;
    if opts.offset > file_size {
        return Err(FormatError::Malformed(format!("offset ({}) exceeds file size ({file_size})", opts.offset)));
    }
    let window_length = opts.length.unwrap_or_else(|| file_size.saturating_sub(opts.offset));
    let window_end = opts.offset.checked_add(window_length).ok_or_else(|| FormatError::Malformed("offset + length overflows".into()))?;
    if window_end > file_size {
        return Err(FormatError::Malformed(format!("selected window ({}..{}) exceeds file size ({file_size})", opts.offset, window_end)));
    }
    let num_blocks = window_length.div_ceil(opts.block_size as u64);
    if num_blocks > MAX_WINDOW_BLOCKS as u64 {
        return Err(FormatError::TooLarge(format!(
            "selected window needs {num_blocks} blocks (limit {MAX_WINDOW_BLOCKS}); increase block_size or narrow length"
        )));
    }

    let mut null_bytes = 0u64;
    let mut ascii_printable_bytes = 0u64;
    let mut high_bytes = 0u64;
    for &b in data {
        if b == 0 {
            null_bytes += 1;
        } else if matches!(b, 0x20..=0x7e) {
            ascii_printable_bytes += 1;
        } else if b >= 0x80 {
            high_bytes += 1;
        }
    }

    let w_start = usize::try_from(opts.offset).map_err(|_| FormatError::Malformed("offset overflow".into()))?;
    let w_end = usize::try_from(window_end).map_err(|_| FormatError::Malformed("window end overflow".into()))?;
    let window = data.get(w_start..w_end).ok_or_else(|| FormatError::Truncated("entropy window".into()))?;

    let mut blocks = Vec::with_capacity(usize::try_from(num_blocks).unwrap_or(0));
    let mut runs: Vec<EntropyRun> = Vec::new();
    let mut run_sum = 0.0f64;

    for (idx, chunk) in window.chunks(opts.block_size).enumerate() {
        let block_off = opts.offset + (idx as u64) * (opts.block_size as u64);
        let e = entropy(chunk);
        let class = classify_entropy(e);
        blocks.push(EntropyBlock { index: idx, offset: block_off, length: chunk.len(), entropy: e, class });

        if matches!(class, "high" | "low") {
            let chunk_end = block_off + chunk.len() as u64;
            if let Some(last) = runs.last_mut()
                && last.kind == class
                && last.end_offset == block_off
            {
                last.end_offset = chunk_end;
                last.byte_length += chunk.len() as u64;
                last.block_count += 1;
                run_sum += f64::from(e);
                last.mean_entropy = (run_sum / last.block_count as f64) as f32;
                last.peak_entropy = last.peak_entropy.max(e);
            } else {
                run_sum = f64::from(e);
                runs.push(EntropyRun {
                    kind: class,
                    start_offset: block_off,
                    end_offset: chunk_end,
                    byte_length: chunk.len() as u64,
                    block_count: 1,
                    mean_entropy: e,
                    peak_entropy: e,
                });
            }
        }
    }

    let mut longest_runs = runs.clone();
    longest_runs.sort_by(|a, b| b.byte_length.cmp(&a.byte_length).then_with(|| a.start_offset.cmp(&b.start_offset)));
    longest_runs.truncate(10);

    let mut packing_indicators = Vec::new();
    if let Ok(bin) = parse_binary(data) {
        for sec in &bin.sections {
            if let Some(ent) = sec.entropy
                && sec.exec
                && ent >= HIGH_ENTROPY_THRESHOLD
            {
                packing_indicators.push(PackingIndicator {
                    kind: "high_entropy_code",
                    detail: format!("executable section has entropy {ent:.2} bits/byte"),
                    section: Some(sec.name.clone()),
                });
            }
            if sec.alloc && sec.write && sec.exec {
                packing_indicators.push(PackingIndicator {
                    kind: "rwx_section",
                    detail: "section is simultaneously writable and executable".into(),
                    section: Some(sec.name.clone()),
                });
            }
            let upper = sec.name.to_ascii_uppercase();
            if PACKER_SECTIONS.iter().any(|p| upper.starts_with(&p.to_ascii_uppercase())) {
                packing_indicators.push(PackingIndicator {
                    kind: "packer_section_name",
                    detail: format!("section name matches known packer prefix: {}", sec.name),
                    section: Some(sec.name.clone()),
                });
            }
        }
    }

    let pe_overlay = compute_pe_overlay(data);

    Ok(EntropyReport {
        file_size,
        sha256: sha256_hex(data),
        file_entropy: entropy(data),
        block_size: opts.block_size,
        window_offset: opts.offset,
        window_length,
        byte_classes: ByteClasses { null_bytes, ascii_printable_bytes, high_bytes },
        block_count: blocks.len(),
        run_count: runs.len(),
        blocks,
        runs,
        longest_runs,
        packing_indicators,
        pe_overlay,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use breakitdown_testkit::Buf;

    fn pseudo_random_block(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 256) as u8).collect()
    }

    #[test]
    fn coalesces_low_and_high_runs_and_validates_block_size() {
        let mut data = vec![0u8; 512];
        data.extend(pseudo_random_block(512));
        let rep = inspect(&data, &EntropyOptions { block_size: 256, offset: 0, length: None }).unwrap();
        assert_eq!(rep.block_count, 4);
        assert_eq!(rep.run_count, 2);
        assert_eq!(rep.runs[0].kind, "low");
        assert_eq!((rep.runs[0].start_offset, rep.runs[0].end_offset), (0, 512));
        assert_eq!(rep.runs[1].kind, "high");
        assert_eq!((rep.runs[1].start_offset, rep.runs[1].end_offset), (512, 1024));
        assert!(rep.longest_runs[0].byte_length == 512);

        assert!(inspect(&data, &EntropyOptions { block_size: 300, ..Default::default() }).is_err());
        assert!(inspect(&data, &EntropyOptions { block_size: 128, ..Default::default() }).is_err());
        assert!(inspect(&data, &EntropyOptions { block_size: 256, offset: 2048, length: None }).is_err());
    }

    #[test]
    fn pe_overlay_splits_certificate_table_and_other_ranges() {
        let mut b = Buf::with_len(0x400);
        b.put(0, b"MZ");
        b.u32(0x3c, 0x80);
        b.put(0x80, b"PE\0\0");
        b.u16(0x84, 0x8664);
        b.u16(0x86, 1);
        b.u16(0x94, 0xf0);
        let opt = 0x98;
        b.u16(opt, 0x20b);
        b.u32(opt + 60, 0x200);
        b.u32(opt + 108, 16);
        // Security dir: raw offset 0x420, size 0x40 (inside overlay starting at 0x400)
        b.u32(opt + 112 + 4 * 8, 0x420);
        b.u32(opt + 112 + 4 * 8 + 4, 0x40);
        // Section .text: raw 0x200..0x400
        let sec = opt + 0xf0;
        b.put(sec, b".text\0\0\0");
        b.u32(sec + 16, 0x200);
        b.u32(sec + 20, 0x200);
        let mut bytes = b.into_vec();
        bytes.extend_from_slice(b"PK\x03\x04"); // leading ZIP bytes before cert
        bytes.resize(0x420, 0xaa);
        bytes.resize(0x460, 0x30); // cert table
        bytes.extend_from_slice(b"TAIL");

        let rep = inspect(&bytes, &EntropyOptions { block_size: 256, ..Default::default() }).unwrap();
        let ov = rep.pe_overlay.unwrap();
        assert!(ov.present);
        assert_eq!(ov.image_end, 0x400);
        assert_eq!(ov.overlay_size, bytes.len() as u64 - 0x400);
        assert_eq!(ov.ranges.len(), 3);
        assert_eq!(ov.ranges[0].kind, "other");
        assert_eq!(ov.ranges[0].leading_format.as_deref(), Some("zip"));
        assert_eq!(ov.ranges[1].kind, "certificate_table");
        assert_eq!(ov.ranges[1].size, 0x40);
        assert_eq!(ov.ranges[2].kind, "other");
        assert_eq!(ov.ranges[2].size, 4);
    }

    #[test]
    fn hostile_inputs_never_panic() {
        for len in 0..200usize {
            let junk: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
            let _ = inspect(&junk, &EntropyOptions { block_size: 256, ..Default::default() });
        }
    }
}
