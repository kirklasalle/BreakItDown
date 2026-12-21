//! Unified APK Signature Scheme v1 (JAR), v2, v3, v3.1, and v4 (`.apk.idsig`) inspector,
//! adding X.509 certificate fingerprints, v3 Proof-of-Rotation lineage (`0x3ba0_6f8c`),
//! Source Stamp v1/v2 (`0x2b09_189e` / `0x6dff_800d`), and signing posture checks on top of
//! [`crate::apk_sign`], [`crate::verify`], [`crate::der`], and [`crate::zip`].
//!
//! Bounded, zero-`unsafe`, zero-panic, and `wasm32-unknown-unknown`-safe.

use crate::apk_sign;
use crate::bytes::Reader;
use crate::common::FormatError;
use crate::der;
use crate::devicetree::{hex_lower, sha256_lower};
use crate::verify::{self, Digest};
use crate::zip;
use serde::Serialize;
use std::collections::BTreeSet;

const ROTATION_ATTR_ID: u32 = 0x3ba0_6f8c;
const SOURCE_STAMP_V1_ID: u32 = 0x2b09_189e;
const SOURCE_STAMP_V2_ID: u32 = 0x6dff_800d;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApkCertSummary {
    pub sha256_fingerprint: String,
    pub sha1_fingerprint: String,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub serial_number: Option<String>,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    pub public_key_algorithm: Option<String>,
    pub der_bytes: usize,
}

fn summarize_cert(cert_der: &[u8]) -> ApkCertSummary {
    let sha256_fingerprint = sha256_lower(cert_der);
    let sha1_fingerprint = hex_lower(&Digest::Sha1.hash(cert_der));
    let info = der::certificate(cert_der);
    let non_empty = |s: String| (!s.is_empty()).then_some(s);
    ApkCertSummary {
        sha256_fingerprint,
        sha1_fingerprint,
        subject: info.as_ref().and_then(|c| non_empty(c.subject.clone())),
        issuer: info.as_ref().and_then(|c| non_empty(c.issuer.clone())),
        serial_number: info.as_ref().and_then(|c| non_empty(c.serial.clone())),
        not_before: info.as_ref().and_then(|c| non_empty(c.not_before.clone())),
        not_after: info.as_ref().and_then(|c| non_empty(c.not_after.clone())),
        public_key_algorithm: info.as_ref().and_then(|c| non_empty(c.public_key_algorithm.clone())),
        der_bytes: cert_der.len(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApkDigestRecord {
    pub signature_algorithm_id: u32,
    pub algorithm: &'static str,
    pub declared_digest_hex: String,
    pub matches_apk: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApkRotationNode {
    pub certificate: ApkCertSummary,
    pub parent_sig_algorithm_id: Option<u32>,
    pub flags: u32,
    pub flag_names: Vec<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApkBlockSigner {
    pub certificate: Option<ApkCertSummary>,
    pub certificate_count: usize,
    pub digests: Vec<ApkDigestRecord>,
    pub signature_algorithms: Vec<String>,
    pub min_sdk: Option<u32>,
    pub max_sdk: Option<u32>,
    pub public_key_bytes: usize,
    pub signature_verified: bool,
    pub rotation_lineage: Vec<ApkRotationNode>,
    pub verification_error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ApkBlockScheme {
    pub present: bool,
    pub signers: Vec<ApkBlockSigner>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApkV1Signer {
    pub file: String,
    pub signature_file: Option<String>,
    pub certificates: Vec<ApkCertSummary>,
    pub signature_verified: bool,
    pub manifest_digest_matches: Option<bool>,
    pub files_matched: usize,
    pub files_mismatched: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ApkV1Scheme {
    pub present: bool,
    pub has_manifest: bool,
    pub signature_files: Vec<String>,
    pub block_files: Vec<String>,
    pub signers: Vec<ApkV1Signer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApkSchemes {
    pub v1: ApkV1Scheme,
    pub v2: ApkBlockScheme,
    pub v3: ApkBlockScheme,
    #[serde(rename = "v3.1")]
    pub v3_1: ApkBlockScheme,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ApkSourceStamp {
    pub present: bool,
    pub version: Option<&'static str>,
    pub certificate: Option<ApkCertSummary>,
    pub signed_digest_count: usize,
    pub decode_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApkV4IdSig {
    pub version: u32,
    pub hash_algorithm: u32,
    pub log2_blocksize: u8,
    pub salt_hex: String,
    pub raw_root_hash_hex: String,
    pub apk_digest_hex: String,
    pub certificate: Option<ApkCertSummary>,
    pub additional_data_bytes: usize,
    pub public_key_bytes: usize,
    pub signature_algorithm_id: u32,
    pub signature_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApkSigningPosture {
    pub v1_only: bool,
    pub schemes_agree_on_signer: bool,
    pub signer_change_declared_by_rotation: bool,
    pub v1_signers_match_block_signers: Option<bool>,
    pub rotation_present: bool,
    pub source_stamp_present: bool,
    pub v4_present: bool,
    pub strongest_scheme: Option<&'static str>,
    pub cryptographically_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApkSigningReport {
    pub sha256: String,
    pub file_size: usize,
    pub schemes: ApkSchemes,
    pub source_stamp: ApkSourceStamp,
    pub v4_idsig: Option<ApkV4IdSig>,
    pub posture: ApkSigningPosture,
    pub warnings: Vec<String>,
}

fn read_lp(data: &[u8], pos: usize) -> Option<(&[u8], usize)> {
    let len = usize::try_from(Reader::new(data).u32_le(pos)?).ok()?;
    let start = pos.checked_add(4)?;
    let end = start.checked_add(len)?;
    Some((data.get(start..end)?, end))
}

fn parse_rotation_lineage(signed_data: &[u8]) -> Vec<ApkRotationNode> {
    let mut nodes = Vec::new();
    let Some((_digests, p1)) = read_lp(signed_data, 0) else { return nodes };
    let Some((_certs, p2)) = read_lp(signed_data, p1) else { return nodes };
    // Skip v3 signed-data min_sdk + max_sdk (8 bytes).
    let Some(attr_pos) = p2.checked_add(8) else { return nodes };
    let Some((attrs, _)) = read_lp(signed_data, attr_pos) else { return nodes };

    let mut ap = 0usize;
    while ap < attrs.len() && nodes.len() < 64 {
        let Some((item, next)) = read_lp(attrs, ap) else { break };
        ap = next;
        let ir = Reader::new(item);
        if ir.u32_le(0) != Some(ROTATION_ATTR_ID) {
            continue;
        }
        let val = item.get(4..).unwrap_or(&[]);
        let vr = Reader::new(val);
        if val.len() < 8 {
            continue;
        }
        let _version = vr.u32_le(0).unwrap_or(0);
        let Some((levels, _)) = read_lp(val, 4) else { continue };
        let mut lp = 0usize;
        while lp < levels.len() && nodes.len() < 64 {
            let Some((level, lnext)) = read_lp(levels, lp) else { break };
            lp = lnext;
            let Some((signed_node, np1)) = read_lp(level, 0) else { continue };
            let flags = Reader::new(level).u32_le(np1).unwrap_or(0);
            let mut flag_names = Vec::new();
            for (bit, label) in [(0x01u32, "installed-data"), (0x02, "shared-uid"), (0x04, "permission"), (0x08, "rollback"), (0x10, "auth")] {
                if flags & bit != 0 {
                    flag_names.push(label);
                }
            }
            let Some((cert_der, sp1)) = read_lp(signed_node, 0) else { continue };
            let parent_sig_algorithm_id = Reader::new(signed_node).u32_le(sp1);
            nodes.push(ApkRotationNode { certificate: summarize_cert(cert_der), parent_sig_algorithm_id, flags, flag_names });
        }
    }
    nodes
}

fn parse_source_stamp(apk: &[u8], block_offset: u64, block_size: u64) -> ApkSourceStamp {
    let Some(start) = usize::try_from(block_offset).ok() else {
        return ApkSourceStamp::default();
    };
    let Some(size) = usize::try_from(block_size).ok() else {
        return ApkSourceStamp::default();
    };
    let Some(pairs_end) = start.checked_add(size).and_then(|e| e.checked_sub(16)) else {
        return ApkSourceStamp::default();
    };
    let mut pos = match start.checked_add(8) {
        Some(p) => p,
        None => return ApkSourceStamp::default(),
    };
    let r = Reader::new(apk);
    while pos < pairs_end {
        let Some(len) = r.u64_le(pos).and_then(|l| usize::try_from(l).ok()) else { break };
        let Some(next) = pos.checked_add(8).and_then(|p| p.checked_add(len)) else { break };
        if len < 4 || next > pairs_end {
            break;
        }
        let Some(id) = r.u32_le(pos + 8) else { break };
        if id == SOURCE_STAMP_V1_ID || id == SOURCE_STAMP_V2_ID {
            let ver = if id == SOURCE_STAMP_V2_ID { "v2" } else { "v1" };
            let val = apk.get(pos + 12..next).unwrap_or(&[]);
            let Some((outer, _)) = read_lp(val, 0) else {
                return ApkSourceStamp {
                    present: true,
                    version: Some(ver),
                    certificate: None,
                    signed_digest_count: 0,
                    decode_error: Some("malformed source stamp outer length-prefixed payload".into()),
                };
            };
            let Some((signed_stamp, _)) = read_lp(outer, 0) else {
                return ApkSourceStamp {
                    present: true,
                    version: Some(ver),
                    certificate: None,
                    signed_digest_count: 0,
                    decode_error: Some("malformed source stamp signed data".into()),
                };
            };
            let Some((cert_der, sp1)) = read_lp(signed_stamp, 0) else {
                return ApkSourceStamp {
                    present: true,
                    version: Some(ver),
                    certificate: None,
                    signed_digest_count: 0,
                    decode_error: Some("missing source stamp certificate".into()),
                };
            };
            let mut digest_count = 0usize;
            if let Some((digests, _)) = read_lp(signed_stamp, sp1) {
                let mut dp = 0usize;
                while dp < digests.len() && digest_count < 64 {
                    let Some((_, dnext)) = read_lp(digests, dp) else { break };
                    dp = dnext;
                    digest_count += 1;
                }
            }
            return ApkSourceStamp {
                present: true,
                version: Some(ver),
                certificate: (!cert_der.is_empty()).then(|| summarize_cert(cert_der)),
                signed_digest_count: digest_count,
                decode_error: None,
            };
        }
        pos = next;
    }
    ApkSourceStamp::default()
}

/// Parse an APK Signature Scheme v4 `.apk.idsig` file.
pub fn parse_v4_idsig(data: &[u8]) -> Result<ApkV4IdSig, FormatError> {
    if data.len() < 16 {
        return Err(FormatError::Truncated("APK v4 .idsig too short".into()));
    }
    let r = Reader::new(data);
    let version = r.u32_le(0).ok_or_else(|| FormatError::Truncated("missing v4 version".into()))?;
    if version != 2 {
        return Err(FormatError::Unsupported(format!("unsupported APK v4 .idsig version {version} (expected 2)")));
    }
    let (hashing_info, pos1) = read_lp(data, 4).ok_or_else(|| FormatError::Malformed("malformed v4 hashing_info".into()))?;
    let hr = Reader::new(hashing_info);
    let hash_algorithm = hr.u32_le(0).ok_or_else(|| FormatError::Malformed("missing v4 hash_algorithm".into()))?;
    let log2_blocksize = hr.u8(4).ok_or_else(|| FormatError::Malformed("missing v4 log2_blocksize".into()))?;
    let (salt, hp1) = read_lp(hashing_info, 5).ok_or_else(|| FormatError::Malformed("malformed v4 salt".into()))?;
    let (raw_root_hash, _) = read_lp(hashing_info, hp1).ok_or_else(|| FormatError::Malformed("malformed v4 raw_root_hash".into()))?;

    let (signing_info, _) = read_lp(data, pos1).ok_or_else(|| FormatError::Malformed("malformed v4 signing_info".into()))?;
    let (apk_digest, sp1) = read_lp(signing_info, 0).ok_or_else(|| FormatError::Malformed("malformed v4 apk_digest".into()))?;
    let (cert_der, sp2) = read_lp(signing_info, sp1).ok_or_else(|| FormatError::Malformed("malformed v4 certificate".into()))?;
    let (add_data, sp3) = read_lp(signing_info, sp2).ok_or_else(|| FormatError::Malformed("malformed v4 additional_data".into()))?;
    let (pub_key, sp4) = read_lp(signing_info, sp3).ok_or_else(|| FormatError::Malformed("malformed v4 public_key".into()))?;
    let sig_alg_id = Reader::new(signing_info).u32_le(sp4).ok_or_else(|| FormatError::Malformed("missing v4 sig_alg_id".into()))?;
    let (sig_bytes, _) = read_lp(signing_info, sp4 + 4).ok_or_else(|| FormatError::Malformed("malformed v4 signature".into()))?;

    Ok(ApkV4IdSig {
        version,
        hash_algorithm,
        log2_blocksize,
        salt_hex: hex_lower(salt),
        raw_root_hash_hex: hex_lower(raw_root_hash),
        apk_digest_hex: hex_lower(apk_digest),
        certificate: (!cert_der.is_empty()).then(|| summarize_cert(cert_der)),
        additional_data_bytes: add_data.len(),
        public_key_bytes: pub_key.len(),
        signature_algorithm_id: sig_alg_id,
        signature_bytes: sig_bytes.len(),
    })
}

fn alg_digest_name(id: u32) -> &'static str {
    match id {
        0x0101 | 0x0103 | 0x0201 | 0x0301 | 0x0421 | 0x0423 | 0x0425 => "sha256",
        0x0102 | 0x0104 | 0x0202 => "sha512",
        _ => "unknown",
    }
}

/// Inspect APK Signature Scheme v1/v2/v3/v3.1 (and optional v4 `.idsig`).
pub fn inspect_apk(apk: &[u8], idsig: Option<&[u8]>) -> Result<ApkSigningReport, FormatError> {
    if apk.is_empty() {
        return Err(FormatError::Truncated("empty APK input".into()));
    }
    let sha256 = sha256_lower(apk);
    let file_size = apk.len();

    // Allow standalone .idsig inspection when input is not a ZIP archive.
    if !apk.starts_with(b"PK") && Reader::new(apk).u32_le(0) == Some(2) {
        let v4 = parse_v4_idsig(apk)?;
        return Ok(ApkSigningReport {
            sha256,
            file_size,
            schemes: ApkSchemes { v1: ApkV1Scheme::default(), v2: ApkBlockScheme::default(), v3: ApkBlockScheme::default(), v3_1: ApkBlockScheme::default() },
            source_stamp: ApkSourceStamp::default(),
            v4_idsig: Some(v4),
            posture: ApkSigningPosture {
                v1_only: false,
                schemes_agree_on_signer: true,
                signer_change_declared_by_rotation: false,
                v1_signers_match_block_signers: None,
                rotation_present: false,
                source_stamp_present: false,
                v4_present: true,
                strongest_scheme: Some("v4"),
                cryptographically_verified: false,
            },
            warnings: Vec::new(),
        });
    }

    let z = zip::parse(apk, 200_000).map_err(|e| FormatError::Malformed(e.to_string()))?;
    let mut warnings = Vec::new();
    let mut seen_names: BTreeSet<&str> = BTreeSet::new();
    let mut dup_names: Vec<String> = Vec::new();
    let mut dup_seen: BTreeSet<&str> = BTreeSet::new();
    let mut expected_signed_entries = 0usize;
    for e in &z.entries {
        if !seen_names.insert(e.name.as_str()) && dup_seen.insert(e.name.as_str()) {
            dup_names.push(e.name.clone());
        }
        if !e.name.ends_with('/') && !e.name.to_ascii_uppercase().starts_with("META-INF/") {
            expected_signed_entries = expected_signed_entries.saturating_add(1);
        }
    }
    if !dup_names.is_empty() {
        warnings.push(format!("duplicate ZIP entry name(s) detected ({}): {}", dup_names.len(), dup_names.join(", ")));
    }
    let has_duplicates = !dup_names.is_empty();
    let read_entry = |name: &str| -> Option<Vec<u8>> {
        let e = z.entries.iter().find(|e| e.name == name)?;
        zip::read_entry(apk, e, 16 << 20).ok()
    };

    // v1 (JAR)
    let manifest_mf = read_entry("META-INF/MANIFEST.MF");
    let mut v1 = ApkV1Scheme { has_manifest: manifest_mf.is_some(), ..ApkV1Scheme::default() };
    for e in &z.entries {
        let upper = e.name.to_ascii_uppercase();
        if let Some(rest) = upper.strip_prefix("META-INF/")
            && !rest.contains('/')
        {
            if rest.ends_with(".SF") {
                v1.signature_files.push(e.name.clone());
            } else if rest.ends_with(".RSA") || rest.ends_with(".DSA") || rest.ends_with(".EC") {
                v1.block_files.push(e.name.clone());
                match zip::read_entry(apk, e, 4 << 20) {
                    Ok(bytes) => {
                        let certs: Vec<ApkCertSummary> = der::pkcs7_certificates(&bytes).into_iter().map(summarize_cert).collect();
                        let sf_name = format!("{}.SF", e.name.rsplit_once('.').map_or(e.name.as_str(), |(b, _)| b));
                        let sf = read_entry(&sf_name);
                        let p7 = sf.as_deref().and_then(|s| verify::verify_pkcs7_detached(s, &bytes));
                        let integrity = match (&manifest_mf, &sf) {
                            (Some(mf), Some(s)) => Some(verify::verify_jar_integrity(mf, s, &read_entry)),
                            _ => None,
                        };
                        let complete = integrity.as_ref().is_some_and(|i| {
                            if i.files_matched < expected_signed_entries {
                                let unsigned = expected_signed_entries - i.files_matched;
                                warnings.push(format!("{}: {unsigned} non-META-INF entry/entries are unsigned by v1 manifest", e.name));
                                false
                            } else {
                                true
                            }
                        });
                        let verified = !has_duplicates
                            && complete
                            && p7.as_ref().is_some_and(|p| p.signature_valid.is_valid())
                            && integrity.as_ref().is_some_and(|i| i.manifest_digest_matches == Some(true) && i.files_mismatched == 0 && i.files_matched > 0);
                        v1.signers.push(ApkV1Signer {
                            file: e.name.clone(),
                            signature_file: sf.as_ref().map(|_| sf_name),
                            certificates: certs,
                            signature_verified: verified,
                            manifest_digest_matches: integrity.as_ref().and_then(|i| i.manifest_digest_matches),
                            files_matched: integrity.as_ref().map_or(0, |i| i.files_matched),
                            files_mismatched: integrity.as_ref().map_or(0, |i| i.files_mismatched),
                        });
                    }
                    Err(err) => warnings.push(format!("{}: {err}", e.name)),
                }
            }
        }
    }
    v1.present = !v1.signers.is_empty();

    // v2 / v3 / v3.1 + Source Stamp
    let mut v2 = ApkBlockScheme::default();
    let mut v3 = ApkBlockScheme::default();
    let mut v3_1 = ApkBlockScheme::default();
    let mut source_stamp = ApkSourceStamp::default();

    if let Some(block) = apk_sign::parse(apk) {
        warnings.extend(block.warnings.iter().cloned());
        source_stamp = parse_source_stamp(apk, block.offset, block.size);
        let mut cached_sha256: Option<Option<Vec<u8>>> = None;
        let mut cached_sha512: Option<Option<Vec<u8>>> = None;
        for s in &block.signers {
            let v = verify::verify_apk_signer(apk, block.offset, s);
            let mut digests = Vec::new();
            for (alg_id, raw_d) in &s.signed_digests {
                let computed = match alg_id {
                    0x0101 | 0x0103 | 0x0201 | 0x0301 => {
                        cached_sha256.get_or_insert_with(|| verify::apk_content_digest(apk, block.offset, verify::Digest::Sha256)).as_deref()
                    }
                    0x0102 | 0x0104 | 0x0202 => {
                        cached_sha512.get_or_insert_with(|| verify::apk_content_digest(apk, block.offset, verify::Digest::Sha512)).as_deref()
                    }
                    _ => None,
                };
                let matches_apk = computed.is_some_and(|c| c == raw_d.as_slice());
                digests.push(ApkDigestRecord {
                    signature_algorithm_id: *alg_id,
                    algorithm: alg_digest_name(*alg_id),
                    declared_digest_hex: hex_lower(raw_d),
                    matches_apk,
                });
            }
            let rotation_lineage = if s.scheme != "v2" { parse_rotation_lineage(&s.signed_data) } else { Vec::new() };
            let rec = ApkBlockSigner {
                certificate: s.certificates.first().map(|c| summarize_cert(c)),
                certificate_count: s.certificates.len(),
                digests,
                signature_algorithms: s.signature_algorithms.clone(),
                min_sdk: s.min_sdk,
                max_sdk: s.max_sdk,
                public_key_bytes: s.public_key_bytes,
                signature_verified: v.verified,
                rotation_lineage,
                verification_error: s.verification_error.map(String::from),
            };
            match s.scheme {
                "v2" => {
                    v2.present = true;
                    v2.signers.push(rec);
                }
                "v3" => {
                    v3.present = true;
                    v3.signers.push(rec);
                }
                "v3.1" => {
                    v3_1.present = true;
                    v3_1.signers.push(rec);
                }
                _ => {}
            }
        }
    }

    let v4_idsig = match idsig {
        Some(bytes) => Some(parse_v4_idsig(bytes)?),
        None => None,
    };

    let rotation_present = v3.signers.iter().chain(v3_1.signers.iter()).any(|s| !s.rotation_lineage.is_empty());
    let mut block_fps: BTreeSet<&str> = BTreeSet::new();
    for s in v2.signers.iter().chain(v3.signers.iter()).chain(v3_1.signers.iter()) {
        if let Some(cert) = s.certificate.as_ref() {
            block_fps.insert(cert.sha256_fingerprint.as_str());
        }
    }
    let v1_fps: BTreeSet<&str> = v1.signers.iter().flat_map(|s| s.certificates.iter().map(|c| c.sha256_fingerprint.as_str())).collect();
    let schemes_agree_on_signer = block_fps.len() <= 1;
    let v1_signers_match_block_signers = if v1.present && !block_fps.is_empty() { Some(v1_fps == block_fps) } else { None };
    let strongest_scheme = if v4_idsig.is_some() {
        Some("v4")
    } else if v3_1.present {
        Some("v3.1")
    } else if v3.present {
        Some("v3")
    } else if v2.present {
        Some("v2")
    } else if v1.present {
        Some("v1")
    } else {
        None
    };
    let has_block = v2.present || v3.present || v3_1.present;
    let block_signers: Vec<_> = v2.signers.iter().chain(v3.signers.iter()).chain(v3_1.signers.iter()).collect();
    let cryptographically_verified = if !block_signers.is_empty() {
        // Fail closed: if ANY v2/v3/v3.1 block signer fails verification, do not report verified.
        block_signers.iter().all(|s| s.signature_verified)
    } else if !v1.signers.is_empty() {
        !has_duplicates && v1.signers.iter().all(|s| s.signature_verified)
    } else {
        false
    };

    let posture = ApkSigningPosture {
        v1_only: v1.present && !has_block && v4_idsig.is_none(),
        schemes_agree_on_signer,
        signer_change_declared_by_rotation: !schemes_agree_on_signer && rotation_present,
        v1_signers_match_block_signers,
        rotation_present,
        source_stamp_present: source_stamp.present,
        v4_present: v4_idsig.is_some(),
        strongest_scheme,
        cryptographically_verified,
    };

    Ok(ApkSigningReport { sha256, file_size, schemes: ApkSchemes { v1, v2, v3, v3_1 }, source_stamp, v4_idsig, posture, warnings })
}

#[cfg(test)]
mod tests {
    use super::*;
    use breakitdown_testkit::android as fx;

    #[test]
    fn inspects_v2_v3_and_v4_idsig_and_survives_mutations() {
        let apk = fx::signed_apk(false);
        let rep = inspect_apk(&apk, None).expect("valid signed APK");
        assert!(rep.schemes.v2.present);
        assert!(rep.schemes.v3.present);
        assert_eq!(rep.posture.strongest_scheme, Some("v3"));
        assert!(!rep.posture.v1_only);
        assert!(rep.schemes.v2.signers[0].certificate.is_some());
        let subj = rep.schemes.v2.signers[0].certificate.as_ref().unwrap().subject.as_deref().unwrap_or("");
        assert!(subj.contains("Craft Signer"), "{subj}");

        // Standalone v4 .idsig
        let lp = |b: &[u8]| -> Vec<u8> {
            let mut v = (b.len() as u32).to_le_bytes().to_vec();
            v.extend_from_slice(b);
            v
        };
        let mut hinfo = 1u32.to_le_bytes().to_vec();
        hinfo.push(12);
        hinfo.extend_from_slice(&lp(b"salt"));
        hinfo.extend_from_slice(&lp(&[0xaa; 32]));
        let mut sinfo = lp(&[0xbb; 32]);
        sinfo.extend_from_slice(&lp(&fx::certificate_der("V4 Signer", "Org")));
        sinfo.extend_from_slice(&lp(b""));
        sinfo.extend_from_slice(&lp(&[0xcc; 16]));
        sinfo.extend_from_slice(&0x0103u32.to_le_bytes());
        sinfo.extend_from_slice(&lp(&[0xdd; 32]));
        let mut idsig = 2u32.to_le_bytes().to_vec();
        idsig.extend_from_slice(&lp(&hinfo));
        idsig.extend_from_slice(&lp(&sinfo));

        let v4_rep = inspect_apk(&apk, Some(&idsig)).expect("valid APK + idsig");
        assert!(v4_rep.posture.v4_present);
        assert_eq!(v4_rep.posture.strongest_scheme, Some("v4"));
        assert_eq!(v4_rep.v4_idsig.as_ref().map(|v| v.log2_blocksize), Some(12));

        for m in breakitdown_testkit::mutations(&apk).into_iter().step_by(12) {
            let _ = inspect_apk(&m, None);
        }
    }

    #[test]
    fn cryptographically_verified_is_false_when_block_signer_fails_even_if_v1_present() {
        let mut apk = fx::signed_apk(false);
        // Flip a byte inside the APK payload (covered by v2/v3 block digest) so block verification fails.
        if let Some(pos) = apk.windows(4).position(|w| w == b"PK\x03\x04") {
            let flip = pos + 35;
            if flip < apk.len() {
                apk[flip] ^= 0xff;
            }
        }
        let rep = inspect_apk(&apk, None).expect("report still builds");
        assert!(rep.schemes.v2.present || rep.schemes.v3.present);
        assert!(!rep.posture.cryptographically_verified, "must fail closed when any block signer fails verification");
    }

    #[test]
    fn v1_duplicate_entries_and_unsigned_payloads_fail_verification() {
        fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
            let mut out = Vec::new();
            let mut cd = Vec::new();
            for (name, body) in entries {
                let off = out.len() as u32;
                let nb = name.as_bytes();
                let crc = crate::zip::crc32(body);
                out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
                out.extend_from_slice(&20u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&crc.to_le_bytes());
                out.extend_from_slice(&(body.len() as u32).to_le_bytes());
                out.extend_from_slice(&(body.len() as u32).to_le_bytes());
                out.extend_from_slice(&(nb.len() as u16).to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(nb);
                out.extend_from_slice(body);

                cd.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
                cd.extend_from_slice(&20u16.to_le_bytes());
                cd.extend_from_slice(&20u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&crc.to_le_bytes());
                cd.extend_from_slice(&(body.len() as u32).to_le_bytes());
                cd.extend_from_slice(&(body.len() as u32).to_le_bytes());
                cd.extend_from_slice(&(nb.len() as u16).to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u16.to_le_bytes());
                cd.extend_from_slice(&0u32.to_le_bytes());
                cd.extend_from_slice(&off.to_le_bytes());
                cd.extend_from_slice(nb);
            }
            let cd_off = out.len() as u32;
            let cd_sz = cd.len() as u32;
            out.extend_from_slice(&cd);
            out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
            out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
            out.extend_from_slice(&cd_sz.to_le_bytes());
            out.extend_from_slice(&cd_off.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out
        }

        let dup_zip = stored_zip(&[
            ("classes.dex", b"good"),
            ("classes.dex", b"evil"),
            ("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\r\n"),
            ("META-INF/CERT.SF", b"Signature-Version: 1.0\r\n"),
            ("META-INF/CERT.RSA", b"not-a-valid-pkcs7"),
        ]);
        let rep = inspect_apk(&dup_zip, None).unwrap();
        assert!(rep.warnings.iter().any(|w| w.contains("duplicate ZIP entry")), "expected dup warning: {:?}", rep.warnings);
        assert!(rep.warnings.iter().any(|w| w.contains("unsigned by v1 manifest")), "expected unsigned warning: {:?}", rep.warnings);
        assert!(!rep.posture.cryptographically_verified);
        assert!(rep.schemes.v1.signers.iter().all(|s| !s.signature_verified));
    }

    #[test]
    fn per_digest_matches_apk_checks_each_digest_independently() {
        let apk = fx::signed_apk(false);
        let rep = inspect_apk(&apk, None).expect("valid signed APK");
        let block = crate::apk_sign::parse(&apk).expect("signing block");
        assert!(!rep.schemes.v2.signers.is_empty());
        for d in &rep.schemes.v2.signers[0].digests {
            let expected = match d.signature_algorithm_id {
                0x0101 | 0x0103 | 0x0201 | 0x0301 => {
                    verify::apk_content_digest(&apk, block.offset, verify::Digest::Sha256).is_some_and(|c| hex_lower(&c) == d.declared_digest_hex)
                }
                0x0102 | 0x0104 | 0x0202 => {
                    verify::apk_content_digest(&apk, block.offset, verify::Digest::Sha512).is_some_and(|c| hex_lower(&c) == d.declared_digest_hex)
                }
                _ => false,
            };
            assert_eq!(d.matches_apk, expected, "digest {:?} mismatch", d);
        }

        // Flip a payload byte: every non-verity digest flag must turn false independently.
        let mut tampered = apk.clone();
        if let Some(pos) = tampered.windows(4).position(|w| w == b"PK\x03\x04") {
            let flip = pos + 35;
            if flip < tampered.len() {
                tampered[flip] ^= 0xaa;
            }
        }
        let trep = inspect_apk(&tampered, None).expect("tampered APK still parses");
        assert!(trep.schemes.v2.signers[0].digests.iter().all(|d| !d.matches_apk));
    }
}
