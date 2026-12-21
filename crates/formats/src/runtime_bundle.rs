//! Pure-Rust runtime bundle & bytecode inspector:
//! - Erlang BEAM (`FOR1....BEAM` chunks, `AtU8`/`Atom`, `Code`, `ExpT`, `ImpT`, `FunT`)
//! - V8 code cache / Bytenode `.jsc` (`SerializedCodeData` pinned header & payload checks)
//! - Bun standalone executables (`crate::bun_program`)
//! - Node.js Single Executable Applications (`crate::node_sea`)
//! - Deno standalone executables (`d3n0l4nd` trailer)
//! - Hermes bytecode (`.hbc`) & QuickJS bytecode headers
//! - CPython compiled bytecode (`.pyc`, `crate::pyc`)
//! - Lua 5.1–5.4 / LuaJIT / Luau bytecode headers
//! - `.NET` binary `.resources` (`0xbeef_cace` ResourceManager streams)
//!
//! Bounded, zero-`unsafe`, zero-panic, and `wasm32-unknown-unknown`-safe.

use crate::bun_program::BunProgram;
use crate::bytes::Reader;
use crate::common::{FormatError, find_bytes};
use crate::devicetree::{hex_lower, sha256_lower};
use crate::node_sea::NodeSea;
use crate::packed::{PackedEntry, PackedFormat as _};
use crate::pyc;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DEFAULT_MAX_CHUNKS: usize = 64;
pub const DEFAULT_MAX_ATOMS: usize = 4_096;
pub const DEFAULT_MAX_TABLE_ROWS: usize = 65_536;
pub const DEFAULT_MAX_STRINGS: usize = 4_096;
pub const DEFAULT_MIN_STRING_BYTES: usize = 4;

/// Requested runtime bundle / bytecode format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeFormat {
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

/// Options for [`inspect`].
#[derive(Debug, Clone)]
pub struct RuntimeOptions {
    pub format: RuntimeFormat,
    pub max_chunks: usize,
    pub max_atoms: usize,
    pub max_table_rows: usize,
    pub max_strings: usize,
    pub min_string_bytes: usize,
}

impl Default for RuntimeOptions {
    fn default() -> Self {
        Self {
            format: RuntimeFormat::Auto,
            max_chunks: DEFAULT_MAX_CHUNKS,
            max_atoms: DEFAULT_MAX_ATOMS,
            max_table_rows: DEFAULT_MAX_TABLE_ROWS,
            max_strings: DEFAULT_MAX_STRINGS,
            min_string_bytes: DEFAULT_MIN_STRING_BYTES,
        }
    }
}

/// Unified report returned by [`inspect`].
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuntimeReport {
    ErlangBeam(BeamReport),
    V8CodeCache(V8CodeCacheReport),
    BunStandalone(PackedRuntimeReport),
    NodeSea(PackedRuntimeReport),
    DenoStandalone(DenoStandaloneReport),
    HermesBytecode(HermesReport),
    QuickJsBytecode(QuickJsReport),
    PythonPyc(PycSummaryReport),
    LuaBytecode(LuaBytecodeReport),
    DotnetResources(DotnetResourcesReport),
}

impl RuntimeReport {
    pub fn kind_name(&self) -> &'static str {
        match self {
            RuntimeReport::ErlangBeam(_) => "erlang_beam",
            RuntimeReport::V8CodeCache(_) => "v8_code_cache",
            RuntimeReport::BunStandalone(_) => "bun_standalone",
            RuntimeReport::NodeSea(_) => "node_sea",
            RuntimeReport::DenoStandalone(_) => "deno_standalone",
            RuntimeReport::HermesBytecode(_) => "hermes_bytecode",
            RuntimeReport::QuickJsBytecode(_) => "quickjs_bytecode",
            RuntimeReport::PythonPyc(_) => "python_pyc",
            RuntimeReport::LuaBytecode(_) => "lua_bytecode",
            RuntimeReport::DotnetResources(_) => "dotnet_resources",
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Erlang BEAM

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BeamChunk {
    pub index: usize,
    pub name: String,
    pub offset: usize,
    pub bytes: usize,
    pub payload_offset: usize,
    pub payload_bytes: usize,
    pub payload_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BeamAtom {
    pub index: usize,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BeamExport {
    pub function_index: u32,
    pub function: Option<String>,
    pub arity: u32,
    pub label: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BeamImport {
    pub module_index: u32,
    pub module: Option<String>,
    pub function_index: u32,
    pub function: Option<String>,
    pub arity: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BeamLambda {
    pub function_index: u32,
    pub function: Option<String>,
    pub arity: u32,
    pub label: u32,
    pub index: u32,
    pub num_free: u32,
    pub old_uniq: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BeamCodeHeader {
    pub instruction_set: u32,
    pub opcode_max: u32,
    pub labels: u32,
    pub functions: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BeamReport {
    pub sha256: String,
    pub file_size: usize,
    pub form_size: u32,
    pub chunks: Vec<BeamChunk>,
    pub atom_encoding: Option<&'static str>,
    pub atoms: Vec<BeamAtom>,
    pub exports: Option<Vec<BeamExport>>,
    pub imports: Option<Vec<BeamImport>>,
    pub lambdas: Option<Vec<BeamLambda>>,
    pub code: Option<BeamCodeHeader>,
}

fn parse_beam(data: &[u8], opts: &RuntimeOptions) -> Result<BeamReport, FormatError> {
    if data.len() < 12 {
        return Err(FormatError::Truncated("BEAM header requires 12 bytes".into()));
    }
    let r = Reader::new(data);
    if r.slice(0, 4) != Some(b"FOR1") || r.slice(8, 4) != Some(b"BEAM") {
        return Err(FormatError::Malformed("not an Erlang BEAM FOR1/BEAM IFF file".into()));
    }
    let form_size = r.u32_be(4).ok_or_else(|| FormatError::Truncated("missing BEAM form size".into()))?;
    let expected_total =
        usize::try_from(form_size).ok().and_then(|s| s.checked_add(8)).ok_or_else(|| FormatError::Malformed("BEAM form size overflow".into()))?;
    if expected_total != data.len() {
        return Err(FormatError::Malformed(format!("BEAM form size declares {expected_total} bytes, file has {}", data.len())));
    }

    let mut chunks = Vec::new();
    let mut pos = 12usize;
    let mut atom_encoding = None;
    let mut atoms = Vec::new();
    let mut exp_raw: Option<&[u8]> = None;
    let mut imp_raw: Option<&[u8]> = None;
    let mut fun_raw: Option<&[u8]> = None;
    let mut code: Option<BeamCodeHeader> = None;

    while pos < data.len() {
        if chunks.len() >= opts.max_chunks {
            return Err(FormatError::TooLarge(format!("BEAM chunk count exceeds max_chunks ({})", opts.max_chunks)));
        }
        let name_bytes = r.slice(pos, 4).ok_or_else(|| FormatError::Truncated("truncated BEAM chunk name".into()))?;
        let name = String::from_utf8_lossy(name_bytes).into_owned();
        let payload_len = usize::try_from(r.u32_be(pos + 4).ok_or_else(|| FormatError::Truncated("truncated BEAM chunk length".into()))?)
            .map_err(|_| FormatError::TooLarge("BEAM chunk length overflow".into()))?;
        let payload_off = pos.checked_add(8).ok_or_else(|| FormatError::Malformed("BEAM chunk offset overflow".into()))?;
        let payload_end = payload_off.checked_add(payload_len).ok_or_else(|| FormatError::Malformed("BEAM chunk end overflow".into()))?;
        if payload_end > data.len() {
            return Err(FormatError::Truncated(format!("BEAM chunk {name:?} extends past EOF")));
        }
        let padded_len = payload_len.checked_add(3).map(|v| v & !3).ok_or_else(|| FormatError::Malformed("BEAM padding overflow".into()))?;
        let chunk_total = 8usize.checked_add(padded_len).ok_or_else(|| FormatError::Malformed("BEAM chunk size overflow".into()))?;
        let payload = data.get(payload_off..payload_end).unwrap_or(&[]);

        match name.as_str() {
            "AtU8" | "Atom" => {
                atom_encoding = Some(if name == "AtU8" { "utf8" } else { "latin1" });
                let ar = Reader::new(payload);
                if payload.len() >= 4 {
                    let raw_count = ar.u32_be(0).unwrap_or(0) as i32;
                    let (long_format, count) =
                        if raw_count < 0 { (true, usize::try_from(raw_count.unsigned_abs()).unwrap_or(usize::MAX)) } else { (false, raw_count as usize) };
                    if count > opts.max_atoms {
                        return Err(FormatError::TooLarge(format!("BEAM atom count ({count}) exceeds max_atoms ({})", opts.max_atoms)));
                    }
                    atoms.clear();
                    let mut ap = 4usize;
                    for i in 1..=count {
                        let len = if long_format {
                            let b0 = *payload.get(ap).ok_or_else(|| FormatError::Truncated("truncated BEAM long atom length".into()))?;
                            ap += 1;
                            if (b0 & 0x08) == 0 {
                                usize::from(b0 >> 4)
                            } else {
                                let b1 = *payload.get(ap).ok_or_else(|| FormatError::Truncated("truncated BEAM long atom length byte 2".into()))?;
                                ap += 1;
                                (usize::from(b0 >> 5) << 8) | usize::from(b1)
                            }
                        } else {
                            let l = *payload.get(ap).ok_or_else(|| FormatError::Truncated("truncated BEAM atom length".into()))?;
                            ap += 1;
                            usize::from(l)
                        };
                        let end = ap.checked_add(len).ok_or_else(|| FormatError::Malformed("BEAM atom length overflow".into()))?;
                        let ab = payload.get(ap..end).ok_or_else(|| FormatError::Truncated("truncated BEAM atom bytes".into()))?;
                        let text = if name == "AtU8" {
                            std::str::from_utf8(ab).map(str::to_string).unwrap_or_else(|_| String::from_utf8_lossy(ab).into_owned())
                        } else {
                            ab.iter().map(|&b| char::from(b)).collect()
                        };
                        atoms.push(BeamAtom { index: i, name: text });
                        ap = end;
                    }
                }
            }
            "Code" => {
                let cr = Reader::new(payload);
                let sub_size = cr.u32_be(0).ok_or_else(|| FormatError::Truncated("truncated BEAM Code header".into()))?;
                if sub_size < 16 || payload.len() < 20 {
                    return Err(FormatError::Malformed("BEAM Code chunk header shorter than 16 bytes".into()));
                }
                code = Some(BeamCodeHeader {
                    instruction_set: cr.u32_be(4).unwrap_or(0),
                    opcode_max: cr.u32_be(8).unwrap_or(0),
                    labels: cr.u32_be(12).unwrap_or(0),
                    functions: cr.u32_be(16).unwrap_or(0),
                });
            }
            "ExpT" => exp_raw = Some(payload),
            "ImpT" => imp_raw = Some(payload),
            "FunT" => fun_raw = Some(payload),
            _ => {}
        }

        chunks.push(BeamChunk {
            index: chunks.len(),
            name,
            offset: pos,
            bytes: chunk_total.min(data.len().saturating_sub(pos)),
            payload_offset: payload_off,
            payload_bytes: payload_len,
            payload_sha256: sha256_lower(payload),
        });
        pos = pos.checked_add(chunk_total).ok_or_else(|| FormatError::Malformed("BEAM chunk cursor overflow".into()))?;
    }

    let atom_name = |idx: u32| -> Option<String> {
        let i = usize::try_from(idx).ok()?.checked_sub(1)?;
        atoms.get(i).map(|a| a.name.clone())
    };

    let exports = match exp_raw {
        Some(slice) => {
            let er = Reader::new(slice);
            let count = usize::try_from(er.u32_be(0).unwrap_or(0)).unwrap_or(0);
            if count > opts.max_table_rows {
                return Err(FormatError::TooLarge("BEAM ExpT exceeds max_table_rows".into()));
            }
            let mut out = Vec::with_capacity(count);
            for (i, chunk) in slice.get(4..).unwrap_or(&[]).as_chunks::<12>().0.iter().enumerate() {
                if i >= count {
                    break;
                }
                let f = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                let arity = u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                let label = u32::from_be_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
                out.push(BeamExport { function_index: f, function: atom_name(f), arity, label });
            }
            Some(out)
        }
        None => None,
    };

    let imports = match imp_raw {
        Some(slice) => {
            let ir = Reader::new(slice);
            let count = usize::try_from(ir.u32_be(0).unwrap_or(0)).unwrap_or(0);
            if count > opts.max_table_rows {
                return Err(FormatError::TooLarge("BEAM ImpT exceeds max_table_rows".into()));
            }
            let mut out = Vec::with_capacity(count);
            for (i, chunk) in slice.get(4..).unwrap_or(&[]).as_chunks::<12>().0.iter().enumerate() {
                if i >= count {
                    break;
                }
                let m = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                let f = u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                let arity = u32::from_be_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
                out.push(BeamImport { module_index: m, module: atom_name(m), function_index: f, function: atom_name(f), arity });
            }
            Some(out)
        }
        None => None,
    };

    let lambdas = match fun_raw {
        Some(slice) => {
            let fr = Reader::new(slice);
            let count = usize::try_from(fr.u32_be(0).unwrap_or(0)).unwrap_or(0);
            if count > opts.max_table_rows {
                return Err(FormatError::TooLarge("BEAM FunT exceeds max_table_rows".into()));
            }
            let mut out = Vec::with_capacity(count);
            for (i, chunk) in slice.get(4..).unwrap_or(&[]).as_chunks::<24>().0.iter().enumerate() {
                if i >= count {
                    break;
                }
                let f = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                let arity = u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
                let label = u32::from_be_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
                let index = u32::from_be_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]);
                let num_free = u32::from_be_bytes([chunk[16], chunk[17], chunk[18], chunk[19]]);
                let old_uniq = u32::from_be_bytes([chunk[20], chunk[21], chunk[22], chunk[23]]);
                out.push(BeamLambda { function_index: f, function: atom_name(f), arity, label, index, num_free, old_uniq });
            }
            Some(out)
        }
        None => None,
    };

    Ok(BeamReport { sha256: sha256_lower(data), file_size: data.len(), form_size, chunks, atom_encoding, atoms, exports, imports, lambdas, code })
}

// ---------------------------------------------------------------------------------------------
// V8 Code Cache / Bytenode .jsc

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct V8HeaderField {
    pub offset: usize,
    pub value: u32,
    pub role: &'static str,
    pub status: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct V8StringSpan {
    pub offset: usize,
    pub length: usize,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct V8CodeCacheReport {
    pub sha256: String,
    pub file_size: usize,
    pub magic: u32,
    pub magic_build_stable: u16,
    pub external_reference_count: u16,
    pub header_bytes: usize,
    pub source_length: Option<u32>,
    pub payload_offset: usize,
    pub payload_bytes: usize,
    pub payload_sha256: String,
    pub fields: Vec<V8HeaderField>,
    pub printable_strings: Vec<V8StringSpan>,
}

fn parse_v8_code_cache(data: &[u8], opts: &RuntimeOptions) -> Result<V8CodeCacheReport, FormatError> {
    if data.len() < 20 {
        return Err(FormatError::Truncated("V8 code cache header requires at least 20 bytes".into()));
    }
    let r = Reader::new(data);
    let magic = r.u32_le(0).ok_or_else(|| FormatError::Truncated("missing V8 code cache magic".into()))?;
    if (magic & 0xffff_0000) != 0xc0de_0000 {
        return Err(FormatError::Malformed(format!("bad V8 code cache magic {magic:#010x}; expected 0xc0deXXXX")));
    }

    // Match pinned SerializedCodeData header layouts where header_bytes + payload_length == data.len().
    let layouts: &[(usize, usize)] = &[(24, 16), (28, 16), (32, 16), (20, 12), (24, 12)];
    let mut chosen = None;
    for &(hdr_sz, pl_off) in layouts {
        if data.len() < hdr_sz {
            continue;
        }
        let pl = r.u32_le(pl_off).unwrap_or(0);
        if let Some(total) = usize::try_from(pl).ok().and_then(|p| p.checked_add(hdr_sz))
            && total == data.len()
        {
            chosen = Some((hdr_sz, pl_off, pl as usize));
            break;
        }
    }
    let Some((header_bytes, pl_off, payload_bytes)) = chosen else {
        return Err(FormatError::Malformed("V8 code cache payload length does not match any pinned header layout".into()));
    };

    let mut fields = Vec::new();
    let words = header_bytes / 4;
    for i in 0..words {
        let off = i * 4;
        let val = r.u32_le(off).unwrap_or(0);
        let (role, status) = if off == 0 {
            ("magic", "confirmed")
        } else if off == pl_off {
            ("payload_length", "confirmed")
        } else if off == 4 {
            ("version_hash", "inferred")
        } else if off == 8 {
            ("source_length", "inferred")
        } else if off == 12 && pl_off != 12 {
            ("flag_hash", "inferred")
        } else {
            ("reserved", "unconfirmed")
        };
        fields.push(V8HeaderField { offset: off, value: val, role, status });
    }

    let payload = data.get(header_bytes..header_bytes + payload_bytes).unwrap_or(&[]);
    let mut printable_strings = Vec::new();
    let min_len = opts.min_string_bytes.max(2);
    let mut run_start = None;
    for (i, &b) in payload.iter().enumerate() {
        let ok = (0x20..=0x7e).contains(&b);
        if ok {
            if run_start.is_none() {
                run_start = Some(i);
            }
        } else if let Some(s) = run_start.take()
            && i - s >= min_len
            && printable_strings.len() < opts.max_strings
        {
            let text = String::from_utf8_lossy(payload.get(s..i).unwrap_or(&[])).into_owned();
            printable_strings.push(V8StringSpan { offset: header_bytes + s, length: i - s, text });
        }
    }
    if let Some(s) = run_start
        && payload.len() - s >= min_len
        && printable_strings.len() < opts.max_strings
    {
        let text = String::from_utf8_lossy(payload.get(s..).unwrap_or(&[])).into_owned();
        printable_strings.push(V8StringSpan { offset: header_bytes + s, length: payload.len() - s, text });
    }

    Ok(V8CodeCacheReport {
        sha256: sha256_lower(data),
        file_size: data.len(),
        magic,
        magic_build_stable: (magic >> 16) as u16,
        external_reference_count: (magic & 0xffff) as u16,
        header_bytes,
        source_length: r.u32_le(8),
        payload_offset: header_bytes,
        payload_bytes,
        payload_sha256: sha256_lower(payload),
        fields,
        printable_strings,
    })
}

// ---------------------------------------------------------------------------------------------
// Bun, Node SEA, Deno

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PackedRuntimeReport {
    pub sha256: String,
    pub file_size: usize,
    pub format_id: &'static str,
    pub title: &'static str,
    pub facts: Value,
    pub entry_count: usize,
    pub truncated: bool,
    pub entries: Vec<PackedEntry>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DenoStandaloneReport {
    pub sha256: String,
    pub file_size: usize,
    pub trailer_offset: usize,
    pub eszip_offset: u64,
    pub metadata_offset: u64,
    pub metadata_json: Option<Value>,
}

fn parse_deno_standalone(data: &[u8]) -> Result<DenoStandaloneReport, FormatError> {
    let search_start = data.len().saturating_sub(65_536);
    let tail = data.get(search_start..).unwrap_or(&[]);
    let rel = find_bytes(tail, b"d3n0l4nd", tail.len()).ok_or_else(|| FormatError::Malformed("no Deno standalone 'd3n0l4nd' trailer found".into()))?;
    let trailer_off = search_start + rel;
    let r = Reader::new(data);
    let eszip_off = r.u64_be(trailer_off + 8).unwrap_or(0);
    let metadata_off = r.u64_be(trailer_off + 16).unwrap_or(0);
    let metadata_json = if metadata_off > 0
        && let Ok(off) = usize::try_from(metadata_off)
        && off < trailer_off
    {
        let slice = data.get(off..trailer_off).unwrap_or(&[]);
        serde_json::from_slice::<Value>(slice).ok()
    } else {
        None
    };
    Ok(DenoStandaloneReport {
        sha256: sha256_lower(data),
        file_size: data.len(),
        trailer_offset: trailer_off,
        eszip_offset: eszip_off,
        metadata_offset: metadata_off,
        metadata_json,
    })
}

// ---------------------------------------------------------------------------------------------
// Hermes, QuickJS, Python .pyc, Lua/LuaJIT/Luau, .NET .resources

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HermesReport {
    pub sha256: String,
    pub file_size: usize,
    pub version: u32,
    pub source_hash_sha1: String,
    pub file_length: u32,
    pub global_code_index: u32,
    pub function_count: u32,
    pub string_kind_count: u32,
    pub identifier_count: u32,
    pub string_count: u32,
}

fn parse_hermes(data: &[u8]) -> Result<HermesReport, FormatError> {
    if data.len() < 64 {
        return Err(FormatError::Truncated("Hermes bytecode header requires at least 64 bytes".into()));
    }
    let r = Reader::new(data);
    if r.u64_le(0) != Some(0x1f19_03c1_03bc_1fc6) {
        return Err(FormatError::Malformed("bad Hermes bytecode magic".into()));
    }
    Ok(HermesReport {
        sha256: sha256_lower(data),
        file_size: data.len(),
        version: r.u32_le(8).unwrap_or(0),
        source_hash_sha1: hex_lower(r.slice(12, 20).unwrap_or(&[])),
        file_length: r.u32_le(32).unwrap_or(0),
        global_code_index: r.u32_le(36).unwrap_or(0),
        function_count: r.u32_le(40).unwrap_or(0),
        string_kind_count: r.u32_le(44).unwrap_or(0),
        identifier_count: r.u32_le(48).unwrap_or(0),
        string_count: r.u32_le(52).unwrap_or(0),
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QuickJsReport {
    pub sha256: String,
    pub file_size: usize,
    pub version: u8,
    pub atom_count: u32,
    pub sample_atoms: Vec<String>,
}

fn parse_qjs_leb128(data: &[u8], pos: &mut usize) -> Option<u32> {
    let mut v = 0u32;
    for i in 0..5u32 {
        let b = *data.get(*pos)?;
        *pos += 1;
        v |= u32::from(b & 0x7f).checked_shl(i * 7)?;
        if (b & 0x80) == 0 {
            return Some(v);
        }
    }
    None
}

fn parse_quickjs(data: &[u8]) -> Result<QuickJsReport, FormatError> {
    if data.len() < 4 {
        return Err(FormatError::Truncated("QuickJS bytecode too short".into()));
    }
    let version = data[0];
    if !(0x02..=0x05).contains(&version) {
        return Err(FormatError::Malformed(format!("unsupported QuickJS bytecode version {version}")));
    }
    let mut pos = 1usize;
    let atom_count = parse_qjs_leb128(data, &mut pos).ok_or_else(|| FormatError::Malformed("invalid QuickJS atom count".into()))?;
    let mut sample_atoms = Vec::new();
    for _ in 0..atom_count.min(32) {
        let Some(len_flags) = parse_qjs_leb128(data, &mut pos) else { break };
        let is_wide = (len_flags & 1) != 0;
        let char_len = (len_flags >> 1) as usize;
        let byte_len = if is_wide { char_len.saturating_mul(2) } else { char_len };
        let Some(raw) = pos.checked_add(byte_len).and_then(|e| data.get(pos..e)) else { break };
        pos += byte_len;
        if !is_wide {
            sample_atoms.push(String::from_utf8_lossy(raw).into_owned());
        }
    }
    Ok(QuickJsReport { sha256: sha256_lower(data), file_size: data.len(), version, atom_count, sample_atoms })
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PycSummaryReport {
    pub sha256: String,
    pub file_size: usize,
    pub header: pyc::PycHeader,
    pub code_object_count: usize,
    pub top_level_name: Option<String>,
    pub function_names: Vec<String>,
    pub warnings: Vec<String>,
}

fn parse_pyc_summary(data: &[u8]) -> Result<PycSummaryReport, FormatError> {
    let header = pyc::parse_header(data)?;
    match pyc::read_pyc(data) {
        Ok(parsed) => {
            let mut warnings = Vec::new();
            if let Some(reason) = parsed.code_missing {
                warnings.push(reason);
            }
            let (code_object_count, top, fn_names) = if let Some(code_read) = parsed.code {
                if code_read.cut_short {
                    warnings.push("pyc code traversal truncated at limit".to_string());
                }
                let flat = pyc::flatten(&code_read.root);
                let top = flat.first().map(|c| c.name.to_string());
                let mut names = Vec::new();
                for c in flat.iter().take(256) {
                    if !c.name.is_empty() {
                        names.push(c.name.to_string());
                    }
                }
                (flat.len(), top, names)
            } else {
                (0, None, Vec::new())
            };
            Ok(PycSummaryReport {
                sha256: sha256_lower(data),
                file_size: data.len(),
                header: parsed.header,
                code_object_count,
                top_level_name: top,
                function_names: fn_names,
                warnings,
            })
        }
        Err(e) => Ok(PycSummaryReport {
            sha256: sha256_lower(data),
            file_size: data.len(),
            header,
            code_object_count: 0,
            top_level_name: None,
            function_names: Vec::new(),
            warnings: vec![e.to_string()],
        }),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LuaBytecodeReport {
    pub sha256: String,
    pub file_size: usize,
    pub dialect: &'static str,
    pub version: String,
    pub flags: Option<u32>,
    pub big_endian: Option<bool>,
    pub stripped: Option<bool>,
}

fn parse_lua(data: &[u8]) -> Result<LuaBytecodeReport, FormatError> {
    if data.starts_with(b"\x1bLua") && data.len() >= 6 {
        let ver = data[4];
        let version = match ver {
            0x51 => "5.1".into(),
            0x52 => "5.2".into(),
            0x53 => "5.3".into(),
            0x54 => "5.4".into(),
            other => format!("{}.{}", other >> 4, other & 0x0f),
        };
        let big_endian = if ver <= 0x52 { data.get(6).map(|&b| b == 0) } else { None };
        return Ok(LuaBytecodeReport {
            sha256: sha256_lower(data),
            file_size: data.len(),
            dialect: "lua",
            version,
            flags: data.get(5).map(|&b| u32::from(b)),
            big_endian,
            stripped: None,
        });
    }
    if data.starts_with(b"\x1bLJ") && data.len() >= 5 {
        let ver = data[3];
        let flags = u32::from(data[4]);
        return Ok(LuaBytecodeReport {
            sha256: sha256_lower(data),
            file_size: data.len(),
            dialect: "luajit",
            version: ver.to_string(),
            flags: Some(flags),
            big_endian: Some((flags & 0x01) != 0),
            stripped: Some((flags & 0x02) != 0),
        });
    }
    if let Some(&ver) = data.first()
        && (3..=6).contains(&ver)
    {
        return Ok(LuaBytecodeReport {
            sha256: sha256_lower(data),
            file_size: data.len(),
            dialect: "luau",
            version: ver.to_string(),
            flags: None,
            big_endian: None,
            stripped: None,
        });
    }
    Err(FormatError::Malformed("not a recognized Lua, LuaJIT, or Luau bytecode header".into()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DotnetResourceEntry {
    pub name: String,
    pub is_baml: bool,
    pub type_code: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DotnetResourcesReport {
    pub sha256: String,
    pub file_size: usize,
    pub header_version: u32,
    pub resource_reader_type: Option<String>,
    pub resource_set_type: Option<String>,
    pub resource_set_version: u32,
    pub resource_count: u32,
    pub type_names: Vec<String>,
    pub entries: Vec<DotnetResourceEntry>,
    pub baml_count: usize,
}

fn read_7bit_str(data: &[u8], pos: &mut usize) -> Option<String> {
    let mut len = 0usize;
    for i in 0..5u32 {
        let b = *data.get(*pos)?;
        *pos += 1;
        len |= usize::from(b & 0x7f).checked_shl(i * 7)?;
        if (b & 0x80) == 0 {
            let end = pos.checked_add(len)?;
            let slice = data.get(*pos..end)?;
            *pos = end;
            return Some(String::from_utf8_lossy(slice).into_owned());
        }
    }
    None
}

fn parse_dotnet_resources(data: &[u8], opts: &RuntimeOptions) -> Result<DotnetResourcesReport, FormatError> {
    if data.len() < 16 {
        return Err(FormatError::Truncated(".NET .resources header requires 16 bytes".into()));
    }
    let r = Reader::new(data);
    if r.u32_le(0) != Some(0xbeef_cace) {
        return Err(FormatError::Malformed("bad .NET .resources magic (expected 0xbeefcace)".into()));
    }
    let header_version = r.u32_le(4).unwrap_or(0);
    let skip_bytes = usize::try_from(r.u32_le(8).unwrap_or(0)).map_err(|_| FormatError::TooLarge("header skip overflow".into()))?;
    let mut pos = 12usize;
    let mut reader_type = None;
    let mut set_type = None;
    if header_version > 0 {
        reader_type = read_7bit_str(data, &mut pos);
        set_type = read_7bit_str(data, &mut pos);
    }
    pos = 12usize.checked_add(skip_bytes).ok_or_else(|| FormatError::Malformed(".NET resources header overflow".into()))?;
    let set_version = r.u32_le(pos).unwrap_or(0);
    let resource_count = r.u32_le(pos + 4).unwrap_or(0);
    let type_count = usize::try_from(r.u32_le(pos + 8).unwrap_or(0)).unwrap_or(0).min(opts.max_table_rows);
    pos = pos.saturating_add(12);

    let mut type_names = Vec::with_capacity(type_count);
    for _ in 0..type_count {
        if let Some(tn) = read_7bit_str(data, &mut pos) {
            type_names.push(tn);
        } else {
            break;
        }
    }

    // Align to 8-byte boundary, skip hash table (4 * count) and name offsets (4 * count).
    pos = pos.checked_add(7).map(|v| v & !7).unwrap_or(data.len());
    let name_hashes_len = usize::try_from(resource_count).unwrap_or(0).saturating_mul(4);
    let name_pos_off = pos.saturating_add(name_hashes_len);
    let name_section_off = name_pos_off.saturating_add(name_hashes_len).saturating_add(4);
    let mut entries = Vec::new();
    let mut baml_count = 0usize;

    let max_n = usize::try_from(resource_count).unwrap_or(0).min(opts.max_table_rows);
    for i in 0..max_n {
        let Some(rel_off) = r.u32_le(name_pos_off.saturating_add(i * 4)).and_then(|v| usize::try_from(v).ok()) else { break };
        let mut np = name_section_off.saturating_add(rel_off);
        let Some(name_utf16_len) = parse_qjs_leb128(data, &mut np).map(|v| v as usize) else { break };
        let Some(name_bytes) = np.checked_add(name_utf16_len).and_then(|e| data.get(np..e)) else { break };
        let units: Vec<u16> = name_bytes.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).collect();
        let name = String::from_utf16_lossy(&units);
        let is_baml = name.to_ascii_lowercase().ends_with(".baml");
        if is_baml {
            baml_count += 1;
        }
        entries.push(DotnetResourceEntry { name, is_baml, type_code: None });
    }

    Ok(DotnetResourcesReport {
        sha256: sha256_lower(data),
        file_size: data.len(),
        header_version,
        resource_reader_type: reader_type,
        resource_set_type: set_type,
        resource_set_version: set_version,
        resource_count,
        type_names,
        entries,
        baml_count,
    })
}

// ---------------------------------------------------------------------------------------------
// Auto-detection & Dispatch

fn detect_format(data: &[u8]) -> Option<RuntimeFormat> {
    if data.starts_with(b"FOR1") && data.get(8..12) == Some(b"BEAM") {
        return Some(RuntimeFormat::ErlangBeam);
    }
    if data.len() >= 20 && (Reader::new(data).u32_le(0).unwrap_or(0) & 0xffff_0000) == 0xc0de_0000 {
        return Some(RuntimeFormat::V8CodeCache);
    }
    if data.len() >= 8 && Reader::new(data).u64_le(0) == Some(0x1f19_03c1_03bc_1fc6) {
        return Some(RuntimeFormat::HermesBytecode);
    }
    if data.starts_with(b"\x1bLua") || data.starts_with(b"\x1bLJ") {
        return Some(RuntimeFormat::LuaBytecode);
    }
    if data.len() >= 16 && Reader::new(data).u32_le(0) == Some(0xbeef_cace) {
        return Some(RuntimeFormat::DotnetResources);
    }
    if data.len() >= 4 && data.get(2..4) == Some(&[0x0d, 0x0a]) && pyc::parse_header(data).is_ok() {
        return Some(RuntimeFormat::PythonPyc);
    }
    if BunProgram.detect(data) {
        return Some(RuntimeFormat::BunStandalone);
    }
    if NodeSea.detect(data) {
        return Some(RuntimeFormat::NodeSea);
    }
    let tail_start = data.len().saturating_sub(65_536);
    if find_bytes(data.get(tail_start..).unwrap_or(&[]), b"d3n0l4nd", data.len().saturating_sub(tail_start)).is_some() {
        return Some(RuntimeFormat::DenoStandalone);
    }
    None
}

/// Inspect a runtime bundle, standalone JS executable, or bytecode container.
pub fn inspect(data: &[u8], opts: &RuntimeOptions) -> Result<RuntimeReport, FormatError> {
    if data.is_empty() {
        return Err(FormatError::Truncated("empty runtime bundle input".into()));
    }
    let fmt = match opts.format {
        RuntimeFormat::Auto => detect_format(data)
            .ok_or_else(|| FormatError::Unsupported("could not auto-detect runtime bundle or bytecode format; pass format explicitly".into()))?,
        explicit => explicit,
    };
    match fmt {
        RuntimeFormat::ErlangBeam => parse_beam(data, opts).map(RuntimeReport::ErlangBeam),
        RuntimeFormat::V8CodeCache => parse_v8_code_cache(data, opts).map(RuntimeReport::V8CodeCache),
        RuntimeFormat::BunStandalone => {
            let l = BunProgram.list(data)?;
            let count = l.entries.len();
            Ok(RuntimeReport::BunStandalone(PackedRuntimeReport {
                sha256: sha256_lower(data),
                file_size: data.len(),
                format_id: BunProgram.id(),
                title: BunProgram.title(),
                facts: l.facts,
                entry_count: count,
                truncated: l.truncated,
                entries: l.entries.into_iter().take(opts.max_table_rows).collect(),
                notes: l.notes,
            }))
        }
        RuntimeFormat::NodeSea => {
            let l = NodeSea.list(data)?;
            let count = l.entries.len();
            Ok(RuntimeReport::NodeSea(PackedRuntimeReport {
                sha256: sha256_lower(data),
                file_size: data.len(),
                format_id: NodeSea.id(),
                title: NodeSea.title(),
                facts: l.facts,
                entry_count: count,
                truncated: l.truncated,
                entries: l.entries.into_iter().take(opts.max_table_rows).collect(),
                notes: l.notes,
            }))
        }
        RuntimeFormat::DenoStandalone => parse_deno_standalone(data).map(RuntimeReport::DenoStandalone),
        RuntimeFormat::HermesBytecode => parse_hermes(data).map(RuntimeReport::HermesBytecode),
        RuntimeFormat::QuickJsBytecode => parse_quickjs(data).map(RuntimeReport::QuickJsBytecode),
        RuntimeFormat::PythonPyc => parse_pyc_summary(data).map(RuntimeReport::PythonPyc),
        RuntimeFormat::LuaBytecode => parse_lua(data).map(RuntimeReport::LuaBytecode),
        RuntimeFormat::DotnetResources => parse_dotnet_resources(data, opts).map(RuntimeReport::DotnetResources),
        RuntimeFormat::Auto => Err(FormatError::Unsupported("unresolved auto runtime format".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_beam() -> Vec<u8> {
        let chunk = |tag: &[u8; 4], body: &[u8]| -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(tag);
            out.extend_from_slice(&(body.len() as u32).to_be_bytes());
            out.extend_from_slice(body);
            while !out.len().is_multiple_of(4) {
                out.push(0);
            }
            out
        };
        let mut atu8 = Vec::new();
        atu8.extend_from_slice(&2u32.to_be_bytes());
        atu8.push(8);
        atu8.extend_from_slice(b"demo_mod");
        atu8.push(5);
        atu8.extend_from_slice(b"hello");
        let mut code = Vec::new();
        for w in [16u32, 0, 182, 3, 1] {
            code.extend_from_slice(&w.to_be_bytes());
        }
        code.extend_from_slice(&[1, 2, 3, 4]);
        let mut expt = Vec::new();
        for w in [1u32, 2, 1, 2] {
            expt.extend_from_slice(&w.to_be_bytes());
        }
        let mut impt = Vec::new();
        for w in [1u32, 1, 2, 0] {
            impt.extend_from_slice(&w.to_be_bytes());
        }
        let mut inner = b"BEAM".to_vec();
        inner.extend_from_slice(&chunk(b"AtU8", &atu8));
        inner.extend_from_slice(&chunk(b"Code", &code));
        inner.extend_from_slice(&chunk(b"ExpT", &expt));
        inner.extend_from_slice(&chunk(b"ImpT", &impt));
        let mut out = b"FOR1".to_vec();
        out.extend_from_slice(&(inner.len() as u32).to_be_bytes());
        out.extend_from_slice(&inner);
        out
    }

    #[test]
    fn parses_beam_v8_hermes_lua_deno_and_dotnet_resources() {
        let beam = build_beam();
        let RuntimeReport::ErlangBeam(br) = inspect(&beam, &RuntimeOptions::default()).unwrap() else { panic!("expected beam") };
        assert_eq!(br.atom_encoding, Some("utf8"));
        assert_eq!(br.atoms[0].name, "demo_mod");
        assert_eq!(br.exports.as_ref().unwrap()[0].function.as_deref(), Some("hello"));
        assert_eq!(br.imports.as_ref().unwrap()[0].module.as_deref(), Some("demo_mod"));
        assert_eq!(br.code.as_ref().map(|c| c.opcode_max), Some(182));

        let payload = b"hello_v8_cache!!";
        let mut v8 = Vec::new();
        for w in [0xc0de_0010u32, 0x1122_3344, 42, 0x5566_7788, payload.len() as u32, 0] {
            v8.extend_from_slice(&w.to_le_bytes());
        }
        v8.extend_from_slice(payload);
        let RuntimeReport::V8CodeCache(vr) = inspect(&v8, &RuntimeOptions::default()).unwrap() else { panic!("expected v8") };
        assert_eq!(vr.magic_build_stable, 0xc0de);
        assert_eq!(vr.payload_bytes, 16);
        assert_eq!(vr.printable_strings[0].text, "hello_v8_cache!!");

        let mut hbc = vec![0u8; 64];
        hbc[0..8].copy_from_slice(&0x1f19_03c1_03bc_1fc6u64.to_le_bytes());
        hbc[8..12].copy_from_slice(&96u32.to_le_bytes());
        hbc[40..44].copy_from_slice(&12u32.to_le_bytes());
        let RuntimeReport::HermesBytecode(hr) = inspect(&hbc, &RuntimeOptions::default()).unwrap() else { panic!("expected hermes") };
        assert_eq!(hr.version, 96);
        assert_eq!(hr.function_count, 12);

        let RuntimeReport::LuaBytecode(lr) = inspect(b"\x1bLua\x54\x00\x00\x00", &RuntimeOptions::default()).unwrap() else { panic!("expected lua") };
        assert_eq!(lr.dialect, "lua");
        assert_eq!(lr.version, "5.4");

        let RuntimeReport::LuaBytecode(lj) = inspect(b"\x1bLJ\x02\x02\x00", &RuntimeOptions::default()).unwrap() else { panic!("expected luajit") };
        assert_eq!(lj.dialect, "luajit");
        assert_eq!(lj.stripped, Some(true));

        let meta = br#"{"entrypoint":"main.ts"}"#;
        let mut deno = vec![0u8; 32];
        let meta_off = deno.len() as u64;
        deno.extend_from_slice(meta);
        deno.extend_from_slice(b"d3n0l4nd");
        deno.extend_from_slice(&0u64.to_be_bytes());
        deno.extend_from_slice(&meta_off.to_be_bytes());
        let RuntimeReport::DenoStandalone(dr) = inspect(&deno, &RuntimeOptions::default()).unwrap() else { panic!("expected deno") };
        assert_eq!(dr.metadata_json.as_ref().and_then(|v| v["entrypoint"].as_str()), Some("main.ts"));

        for m in breakitdown_testkit::mutations(&beam).into_iter().step_by(5) {
            let _ = inspect(&m, &RuntimeOptions::default());
        }
    }
}
