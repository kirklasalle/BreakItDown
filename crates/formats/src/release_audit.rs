//! Pure-Rust static release exposure auditor across directories, `.app` bundles, ASARs,
//! ZIP/APK archives, and native/packed executables. Evaluates 15 deterministic check IDs with
//! honest `exposed` / `hardened` / `not_observed` / `unknown` / `not_assessed` statuses and
//! strict secret redaction (`text.credential_markers` never echoes secret values).
//!
//! Pure memory, bounded, zero-`unsafe`, zero-panic, and `wasm32-unknown-unknown`-safe.

use crate::asar;
use crate::axml;
use crate::common::find_bytes;
use crate::devicetree::sha256_lower;
use crate::go;
use crate::hardening::{self, HardeningLimits, MitigationStatus};
use crate::packed;
use crate::rust_bin;
use crate::sourcemap;
use crate::unwind_debug::{self, UnwindDebugOptions};
use crate::zip;
use serde::Serialize;

const ELECTRON_FUSE_SENTINEL: &[u8] = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX";
const MAX_EXPANDED_MEMBERS: usize = 2_048;
const MAX_EXPANDED_BYTES: usize = 64 << 20;
const MAX_TEXT_SCAN_BYTES: usize = 262_144;
const MAX_MAPS: usize = 32;
const MAX_MAP_BYTES: usize = 1 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditTargetKind {
    Directory,
    AppBundle,
    Asar,
    Archive,
    Executable,
    File,
}

#[derive(Debug, Clone)]
pub struct AuditMember {
    pub rel_path: String,
    pub display_path: String,
    pub bytes: Vec<u8>,
    pub is_sibling_companion: bool,
}

#[derive(Debug, Clone)]
pub struct AuditInput {
    pub selected_path: String,
    pub kind: AuditTargetKind,
    pub root_sha256: Option<String>,
    pub has_unpacked_electron_app_dir: bool,
    pub members: Vec<AuditMember>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReleaseCheck {
    pub id: &'static str,
    pub status: &'static str,
    pub severity: Option<&'static str>,
    pub confidence: &'static str,
    pub observation: String,
    pub samples: Vec<String>,
    pub remediation: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReleaseAuditCoverage {
    pub examined_members: usize,
    pub inapplicable_checks: Vec<&'static str>,
    pub omitted: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReleaseAuditSummary {
    pub exposed_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub hardened_count: usize,
    pub unknown_count: usize,
    pub not_observed_count: usize,
    pub not_assessed_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReleaseAuditReport {
    pub selected_path: String,
    pub kind: AuditTargetKind,
    pub root_sha256: Option<String>,
    pub summary: ReleaseAuditSummary,
    pub checks: Vec<ReleaseCheck>,
    pub coverage: ReleaseAuditCoverage,
}

fn is_native_magic(b: &[u8]) -> bool {
    b.starts_with(b"\x7fELF")
        || (b.starts_with(b"MZ") && b.len() >= 0x40)
        || matches!(
            b.get(..4),
            Some([0xfe, 0xed, 0xfa, 0xce])
                | Some([0xfe, 0xed, 0xfa, 0xcf])
                | Some([0xce, 0xfa, 0xed, 0xfe])
                | Some([0xcf, 0xfa, 0xed, 0xfe])
                | Some([0xca, 0xfe, 0xba, 0xbe])
        )
}

fn is_macho_magic(b: &[u8]) -> bool {
    matches!(
        b.get(..4),
        Some([0xfe, 0xed, 0xfa, 0xce])
            | Some([0xfe, 0xed, 0xfa, 0xcf])
            | Some([0xce, 0xfa, 0xed, 0xfe])
            | Some([0xcf, 0xfa, 0xed, 0xfe])
            | Some([0xca, 0xfe, 0xba, 0xbe])
    )
}

fn is_pe_magic(b: &[u8]) -> bool {
    b.starts_with(b"MZ") && b.len() >= 0x40
}

fn is_text_like(b: &[u8]) -> bool {
    let prefix = b.get(..b.len().min(4096)).unwrap_or(&[]);
    !prefix.is_empty() && !prefix.contains(&0)
}

fn find_credential_marker(rel: &str, bytes: &[u8]) -> Option<&'static str> {
    let lower = rel.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    let is_env_file = (base == ".env" || base.starts_with(".env.")) && !matches!(base, ".env.example" | ".env.sample" | ".env.template" | ".env.dist");
    let slice = bytes.get(..bytes.len().min(MAX_TEXT_SCAN_BYTES)).unwrap_or(&[]);
    let Ok(text) = std::str::from_utf8(slice) else {
        return is_env_file.then_some("env-file");
    };

    if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
        return Some("private-key-pem");
    }
    if text.contains("ghp_") && text.len() > 20 {
        return Some("github-token-marker");
    }
    if text.contains("github_pat_") {
        return Some("github-pat-marker");
    }
    if text.contains("sk_live_") {
        return Some("stripe-live-key-marker");
    }
    if text.contains("xoxb-") || text.contains("xoxp-") || text.contains("xoxa-") {
        return Some("slack-token-marker");
    }
    // Check AWS access key pattern AKIA + 16 [A-Z0-9].
    if let Some(at) = find_bytes(slice, b"AKIA", slice.len())
        && let Some(tail) = slice.get(at + 4..at + 20)
        && tail.iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return Some("aws-access-key-id");
    }
    if is_env_file {
        for line in text.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = t.split_once('=') {
                let ku = k.trim().to_ascii_uppercase();
                let val = v.trim().trim_matches(|c| c == '"' || c == '\'');
                let placeholder =
                    val.is_empty() || matches!(val.to_ascii_lowercase().as_str(), "changeme" | "example" | "your_key_here" | "xxx" | "todo" | "none" | "null");
                if !placeholder && (ku.contains("SECRET") || ku.contains("TOKEN") || ku.contains("API_KEY") || ku.contains("PASSWORD")) {
                    return Some("env-credential-assignment");
                }
            }
        }
    }
    None
}

/// Expand a single ASAR, ZIP/APK, executable, or plain file into an [`AuditInput`].
pub fn expand_single_artifact(selected_path: &str, bytes: &[u8], sibling_companions: Vec<AuditMember>) -> AuditInput {
    let sha = Some(sha256_lower(bytes));
    let mut members = Vec::new();
    let mut total_bytes = 0usize;

    let kind = if asar::looks_like_asar(bytes) {
        if let Ok(archive) = asar::parse(bytes, MAX_EXPANDED_MEMBERS) {
            for e in archive.entries.iter().take(MAX_EXPANDED_MEMBERS) {
                if e.kind != asar::AsarKind::File || e.unpacked {
                    continue;
                }
                if let Some(b) = asar::file_bytes(bytes, &archive, e)
                    && total_bytes.saturating_add(b.len()) <= MAX_EXPANDED_BYTES
                {
                    total_bytes += b.len();
                    members.push(AuditMember {
                        rel_path: e.path.clone(),
                        display_path: format!("{selected_path}/{}", e.path),
                        bytes: b.to_vec(),
                        is_sibling_companion: false,
                    });
                }
            }
        }
        AuditTargetKind::Asar
    } else if bytes.starts_with(b"PK\x03\x04") {
        if let Ok(z) = zip::parse(bytes, MAX_EXPANDED_MEMBERS) {
            for e in z.entries.iter().take(MAX_EXPANDED_MEMBERS) {
                if e.is_dir || total_bytes >= MAX_EXPANDED_BYTES {
                    continue;
                }
                let cap = (MAX_EXPANDED_BYTES - total_bytes).min(4 << 20) as u64;
                if let Ok(b) = zip::read_entry(bytes, e, cap) {
                    total_bytes += b.len();
                    members.push(AuditMember {
                        rel_path: e.name.clone(),
                        display_path: format!("{selected_path}!/{}", e.name),
                        bytes: b,
                        is_sibling_companion: false,
                    });
                }
            }
        }
        AuditTargetKind::Archive
    } else if is_native_magic(bytes) {
        let name = selected_path.rsplit(['/', '\\']).next().unwrap_or(selected_path).to_string();
        members.push(AuditMember { rel_path: name, display_path: selected_path.to_string(), bytes: bytes.to_vec(), is_sibling_companion: false });
        AuditTargetKind::Executable
    } else {
        let name = selected_path.rsplit(['/', '\\']).next().unwrap_or(selected_path).to_string();
        members.push(AuditMember { rel_path: name, display_path: selected_path.to_string(), bytes: bytes.to_vec(), is_sibling_companion: false });
        AuditTargetKind::File
    };

    members.extend(sibling_companions);
    AuditInput { selected_path: selected_path.to_string(), kind, root_sha256: sha, has_unpacked_electron_app_dir: false, members }
}

/// Evaluate all 15 static release exposure checks over `input`.
pub fn audit(input: &AuditInput) -> ReleaseAuditReport {
    let mut checks = Vec::new();
    let mut inapplicable = Vec::new();
    let mut omitted = Vec::new();

    let mut maps_with_sources = Vec::new();
    let mut maps_without_sources = Vec::new();
    let mut maps_seen = 0usize;
    let mut js_seen = false;
    let mut has_asar = input.kind == AuditTargetKind::Asar;
    let mut fuse_bytes: Option<(String, Vec<u8>)> = None;
    let mut extractable_samples = Vec::new();
    let mut debug_companions = Vec::new();
    let mut pdb_samples = Vec::new();
    let mut go_samples = Vec::new();
    let mut rust_samples = Vec::new();
    let mut weak_hardening_samples = Vec::new();
    let mut macho_unhardened_samples = Vec::new();
    let mut credential_samples = Vec::new();
    let mut native_count = 0usize;
    let mut pe_count = 0usize;
    let mut macho_count = 0usize;
    let mut native_inspected = 0usize;
    let mut android_manifest_bytes: Option<(String, Vec<u8>)> = None;

    for m in &input.members {
        let lower = m.rel_path.to_ascii_lowercase();
        if m.is_sibling_companion {
            if lower.ends_with(".pdb") || lower.ends_with(".dsym") || lower.ends_with(".debug") || lower.ends_with(".map") {
                debug_companions.push(m.display_path.clone());
            }
            continue;
        }
        if lower.ends_with(".js") || lower.ends_with(".mjs") || lower.ends_with(".cjs") || lower == "package.json" {
            js_seen = true;
        }
        if lower.ends_with(".asar") || asar::looks_like_asar(&m.bytes) {
            has_asar = true;
            extractable_samples.push(m.display_path.clone());
        } else if packed::detect(&m.bytes).is_some() {
            extractable_samples.push(m.display_path.clone());
        }
        if lower.ends_with(".pdb") || lower.ends_with(".dsym") || lower.ends_with(".debug") {
            debug_companions.push(m.display_path.clone());
        }
        if lower == "androidmanifest.xml" || lower.ends_with("/androidmanifest.xml") {
            android_manifest_bytes = Some((m.display_path.clone(), m.bytes.clone()));
        }

        // Source maps (.map files)
        if lower.ends_with(".map") && maps_seen < MAX_MAPS {
            maps_seen += 1;
            let slice = m.bytes.get(..m.bytes.len().min(MAX_MAP_BYTES)).unwrap_or(&[]);
            let has_sources_content = if let Ok(v) = serde_json::from_slice::<serde_json::Value>(slice) {
                v.get("sourcesContent").and_then(serde_json::Value::as_array).is_some_and(|arr| arr.iter().any(|x| x.as_str().is_some_and(|s| !s.is_empty())))
            } else {
                slice.windows(16).any(|w| w == b"\"sourcesContent\"")
            };
            if has_sources_content {
                maps_with_sources.push(m.display_path.clone());
            } else {
                maps_without_sources.push(m.display_path.clone());
            }
        }

        // Inline data: sourceMappingURL
        if (lower.ends_with(".js") || lower.ends_with(".mjs") || lower.ends_with(".cjs"))
            && let Ok(text) = std::str::from_utf8(m.bytes.get(..m.bytes.len().min(MAX_TEXT_SCAN_BYTES)).unwrap_or(&[]))
            && let Some(url) = sourcemap::find_source_mapping_url(text)
            && url.starts_with("data:")
            && let Some(decoded) = sourcemap::decode_data_url(&url)
            && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&decoded)
            && v.get("sourcesContent").is_some()
        {
            maps_with_sources.push(format!("{} (inline data URL)", m.display_path));
        }

        // Native binary inspections (bounded to 4 images).
        if is_native_magic(&m.bytes) {
            native_count += 1;
            if is_pe_magic(&m.bytes) {
                pe_count += 1;
            }
            if is_macho_magic(&m.bytes) {
                macho_count += 1;
            }
            if fuse_bytes.is_none()
                && let Some(at) = find_bytes(&m.bytes, ELECTRON_FUSE_SENTINEL, m.bytes.len())
            {
                let start = at + ELECTRON_FUSE_SENTINEL.len();
                let wire = m.bytes.get(start..start.saturating_add(16).min(m.bytes.len())).unwrap_or(&[]);
                fuse_bytes = Some((m.display_path.clone(), wire.to_vec()));
            }
            if native_inspected < 4 {
                native_inspected += 1;
                if let Ok(h) = hardening::inspect(&m.bytes, &HardeningLimits::default()) {
                    for s in &h.slices {
                        let weak = s.mitigations.pie_aslr.status == MitigationStatus::Disabled
                            || s.mitigations.nx_dep.status == MitigationStatus::Disabled
                            || s.mitigations.control_flow_guard.status == MitigationStatus::Disabled
                            || !s.rwx_regions.is_empty();
                        if weak {
                            weak_hardening_samples.push(format!("{} ({})", m.display_path, s.architecture));
                        }
                        if matches!(h.container.as_str(), "macho" | "macho-universal")
                            && (s.mitigations.code_signing.status == MitigationStatus::Disabled
                                || s.macho_signing.as_ref().and_then(|ms| ms.hardened_runtime) != Some(true))
                        {
                            macho_unhardened_samples.push(format!("{} ({})", m.display_path, s.architecture));
                        }
                    }
                }
                if let Ok(ud) = unwind_debug::inspect(&m.bytes, &UnwindDebugOptions::default()) {
                    if let Some(cv) = ud.pe_debug_info.as_ref()
                        && let Some(pdb) = cv.pdb_path.as_deref()
                    {
                        pdb_samples.push(format!("{}: {pdb}", m.display_path));
                    }
                    if ud.dwarf.as_ref().is_some_and(|d| d.unit_count > 0) || ud.elf_debug_link.as_ref().is_some_and(|l| l.debuglink_file.is_some()) {
                        debug_companions.push(m.display_path.clone());
                    }
                    if ud.go_summary.is_some() || go::inspect(&m.bytes, None).is_ok_and(|g| g.is_go) {
                        go_samples.push(m.display_path.clone());
                    }
                    if ud.rust_summary.is_some() || rust_bin::inspect(&m.bytes, None).is_rust {
                        rust_samples.push(m.display_path.clone());
                    }
                }
            } else if omitted.len() < 16 {
                omitted.push(format!("native scan limit reached; skipped {}", m.display_path));
            }
        }

        // Credential markers (strictly redacted — never emit matched text).
        if (is_text_like(&m.bytes) || lower.ends_with(".env"))
            && let Some(marker) = find_credential_marker(&m.rel_path, &m.bytes)
            && credential_samples.len() < 16
        {
            credential_samples.push(format!("{} ({marker})", m.display_path));
        }
    }

    // 1. javascript.source_map_sources
    checks.push(ReleaseCheck {
        id: "javascript.source_map_sources",
        status: if !maps_with_sources.is_empty() { "exposed" } else { "not_observed" },
        severity: (!maps_with_sources.is_empty()).then_some("high"),
        confidence: "observed",
        observation: format!("{} source map(s) with embedded sourcesContent.", maps_with_sources.len()),
        samples: maps_with_sources.clone(),
        remediation: "Ship the release without sourcesContent. Remove source maps or strip sourcesContent before publishing.",
    });

    // 2. javascript.source_maps
    checks.push(ReleaseCheck {
        id: "javascript.source_maps",
        status: if !maps_without_sources.is_empty() { "exposed" } else { "not_observed" },
        severity: (!maps_without_sources.is_empty()).then_some("medium"),
        confidence: "observed",
        observation: format!("{} source map(s) without embedded sourcesContent ({} with sourcesContent).", maps_without_sources.len(), maps_with_sources.len()),
        samples: if !maps_without_sources.is_empty() { maps_without_sources } else { maps_with_sources },
        remediation: "Do not ship source maps beside the release.",
    });

    // 3-6. Electron fuses (check indices 0, 4, 5, 2/3 in fuse v1 wire).
    let fuse_byte = |idx: usize| -> Option<u8> {
        let (_, wire) = fuse_bytes.as_ref()?;
        if wire.first() != Some(&1) {
            return None;
        }
        wire.get(2 + idx).copied()
    };
    let fuse_check = |id: &'static str, status: &'static str, sev: Option<&'static str>, obs: String, rem: &'static str| ReleaseCheck {
        id,
        status,
        severity: sev,
        confidence: if fuse_bytes.is_some() { "observed" } else { "inferred" },
        observation: obs,
        samples: fuse_bytes.as_ref().map(|(p, _)| vec![p.clone()]).unwrap_or_default(),
        remediation: rem,
    };

    if has_asar || js_seen || fuse_bytes.is_some() || input.kind == AuditTargetKind::Directory {
        checks.push(match fuse_byte(0) {
            Some(b'1') => fuse_check(
                "electron.run_as_node",
                "exposed",
                Some("high"),
                "RunAsNode fuse is enabled.".into(),
                "Disable Electron RunAsNode fuse in production builds.",
            ),
            Some(b'0') => fuse_check(
                "electron.run_as_node",
                "hardened",
                None,
                "RunAsNode fuse is disabled.".into(),
                "Disable Electron RunAsNode fuse in production builds.",
            ),
            _ => fuse_check(
                "electron.run_as_node",
                "unknown",
                None,
                "No Electron fuse wire found.".into(),
                "Disable Electron RunAsNode fuse in production builds.",
            ),
        });
        checks.push(match fuse_byte(4) {
            Some(b'0') => fuse_check(
                "electron.asar_integrity",
                "exposed",
                Some("medium"),
                "EnableEmbeddedAsarIntegrityValidation fuse is disabled.".into(),
                "Enable embedded ASAR integrity validation.",
            ),
            Some(b'1') => fuse_check(
                "electron.asar_integrity",
                "hardened",
                None,
                "EnableEmbeddedAsarIntegrityValidation fuse is enabled.".into(),
                "Enable embedded ASAR integrity validation.",
            ),
            _ => fuse_check("electron.asar_integrity", "unknown", None, "No Electron fuse wire found.".into(), "Enable embedded ASAR integrity validation."),
        });
        checks.push(match (fuse_byte(5), input.has_unpacked_electron_app_dir) {
            (Some(b'0'), _) | (_, true) => fuse_check(
                "electron.only_load_from_asar",
                "exposed",
                Some("medium"),
                "OnlyLoadAppFromAsar is disabled or unpacked app/ directory exists.".into(),
                "Enable OnlyLoadAppFromAsar and remove unpacked app directories.",
            ),
            (Some(b'1'), false) => fuse_check(
                "electron.only_load_from_asar",
                "hardened",
                None,
                "OnlyLoadAppFromAsar fuse is enabled.".into(),
                "Enable OnlyLoadAppFromAsar and remove unpacked app directories.",
            ),
            _ => fuse_check(
                "electron.only_load_from_asar",
                "unknown",
                None,
                "No Electron fuse wire found.".into(),
                "Enable OnlyLoadAppFromAsar and remove unpacked app directories.",
            ),
        });
        checks.push(match (fuse_byte(2), fuse_byte(3)) {
            (Some(b'1'), _) | (_, Some(b'1')) => fuse_check(
                "electron.node_cli_inspect",
                "exposed",
                Some("high"),
                "NODE_OPTIONS or --inspect CLI flags are enabled.".into(),
                "Disable EnableNodeOptionsEnvironmentVariable and EnableNodeCliInspectArguments.",
            ),
            (Some(b'0'), Some(b'0')) => fuse_check(
                "electron.node_cli_inspect",
                "hardened",
                None,
                "NODE_OPTIONS and --inspect CLI flags are disabled.".into(),
                "Disable EnableNodeOptionsEnvironmentVariable and EnableNodeCliInspectArguments.",
            ),
            _ => fuse_check(
                "electron.node_cli_inspect",
                "unknown",
                None,
                "No Electron fuse wire found.".into(),
                "Disable EnableNodeOptionsEnvironmentVariable and EnableNodeCliInspectArguments.",
            ),
        });
    } else {
        inapplicable.extend(["electron.run_as_node", "electron.asar_integrity", "electron.only_load_from_asar", "electron.node_cli_inspect"]);
    }

    // 7. packaging.extractable_payload
    checks.push(ReleaseCheck {
        id: "packaging.extractable_payload",
        status: if !extractable_samples.is_empty() { "exposed" } else { "not_observed" },
        severity: (!extractable_samples.is_empty()).then_some("low"),
        confidence: "observed",
        observation: format!("{} extractable ASAR or single-file bundle payload(s) found.", extractable_samples.len()),
        samples: extractable_samples,
        remediation: "Treat shipped ASAR/single-file JS/Python/.NET bundles as inspectable by users; never embed secrets.",
    });

    // 8. native.debug_companions
    checks.push(ReleaseCheck {
        id: "native.debug_companions",
        status: if !debug_companions.is_empty() { "exposed" } else { "not_observed" },
        severity: (!debug_companions.is_empty()).then_some("medium"),
        confidence: "observed",
        observation: format!("{} debug companion(s) or embedded DWARF/debuglink entries found.", debug_companions.len()),
        samples: debug_companions,
        remediation: "Remove .pdb/.dSYM/.debug companions and strip debug sections before shipping.",
    });

    // 9. native.pdb_path
    if pe_count > 0 {
        checks.push(ReleaseCheck {
            id: "native.pdb_path",
            status: if !pdb_samples.is_empty() { "exposed" } else { "not_observed" },
            severity: (!pdb_samples.is_empty()).then_some("low"),
            confidence: "observed",
            observation: format!("{} PE CodeView PDB path(s) recorded.", pdb_samples.len()),
            samples: pdb_samples,
            remediation: "Build with deterministic/stripped PDB paths (e.g. /PDBALTPATH:%_PDB%).",
        });
    } else {
        inapplicable.push("native.pdb_path");
    }

    // 10-12. go.build_paths, rust.dependency_metadata, native.hardening
    if native_count > 0 {
        checks.push(ReleaseCheck {
            id: "go.build_paths",
            status: if !go_samples.is_empty() { "exposed" } else { "not_observed" },
            severity: (!go_samples.is_empty()).then_some("low"),
            confidence: "observed",
            observation: format!("{} Go binary(ies) with embedded build/module metadata.", go_samples.len()),
            samples: go_samples,
            remediation: "Pass -trimpath and -ldflags=\"-s -w\" to strip build paths and symbols.",
        });
        checks.push(ReleaseCheck {
            id: "rust.dependency_metadata",
            status: if !rust_samples.is_empty() { "exposed" } else { "not_observed" },
            severity: (!rust_samples.is_empty()).then_some("low"),
            confidence: "observed",
            observation: format!("{} Rust binary(ies) with embedded crate/toolchain metadata.", rust_samples.len()),
            samples: rust_samples,
            remediation: "Strip symbols and remap local source paths with --remap-path-prefix.",
        });
        checks.push(ReleaseCheck {
            id: "native.hardening",
            status: if !weak_hardening_samples.is_empty() {
                "exposed"
            } else if native_count > native_inspected {
                "partial"
            } else {
                "hardened"
            },
            severity: (!weak_hardening_samples.is_empty()).then_some("medium"),
            confidence: "observed",
            observation: format!("{} native slice(s) missing PIE/NX/CFG or containing RWX regions.", weak_hardening_samples.len()),
            samples: weak_hardening_samples,
            remediation: "Enable ASLR/PIE, NX/DEP, Control Flow Guard, and eliminate RWX mappings.",
        });
    } else {
        inapplicable.extend(["go.build_paths", "rust.dependency_metadata", "native.hardening"]);
    }

    // 13. macho.hardened_runtime
    if macho_count > 0 {
        checks.push(ReleaseCheck {
            id: "macho.hardened_runtime",
            status: if !macho_unhardened_samples.is_empty() {
                "exposed"
            } else if native_count > native_inspected {
                "partial"
            } else {
                "hardened"
            },
            severity: (!macho_unhardened_samples.is_empty()).then_some("medium"),
            confidence: "observed",
            observation: format!("{} Mach-O slice(s) without code signing / Hardened Runtime.", macho_unhardened_samples.len()),
            samples: macho_unhardened_samples,
            remediation: "Sign macOS binaries with Hardened Runtime enabled.",
        });
    } else {
        inapplicable.push("macho.hardened_runtime");
    }

    // 14. text.credential_markers (always redacted)
    checks.push(ReleaseCheck {
        id: "text.credential_markers",
        status: if !credential_samples.is_empty() { "exposed" } else { "not_observed" },
        severity: (!credential_samples.is_empty()).then_some("high"),
        confidence: "observed",
        observation: format!("{} file(s) with credential/secret markers (values redacted).", credential_samples.len()),
        samples: credential_samples,
        remediation: "Remove secrets, .env files, and private keys from release artifacts and rotate exposed credentials.",
    });

    // 15. android.manifest
    if let Some((path, bytes)) = android_manifest_bytes {
        let mut flags = Vec::new();
        if let Ok(doc) = axml::parse(&bytes) {
            let mf = axml::manifest(&doc);
            if mf.application.debuggable == Some(true) {
                flags.push("debuggable=true");
            }
            if mf.application.allow_backup == Some(true) {
                flags.push("allowBackup=true");
            }
            if mf.application.uses_cleartext_traffic == Some(true) {
                flags.push("usesCleartextTraffic=true");
            }
        }
        checks.push(ReleaseCheck {
            id: "android.manifest",
            status: if !flags.is_empty() { "exposed" } else { "not_observed" },
            severity: (!flags.is_empty()).then_some("medium"),
            confidence: "observed",
            observation: if flags.is_empty() {
                "AndroidManifest.xml checked; no debuggable/allowBackup/cleartext exposure observed.".into()
            } else {
                format!("AndroidManifest.xml exposes: {}.", flags.join(", "))
            },
            samples: vec![path],
            remediation: "Disable debuggable, allowBackup, and cleartext traffic in release builds.",
        });
    } else {
        checks.push(ReleaseCheck {
            id: "android.manifest",
            status: "not_assessed",
            severity: None,
            confidence: "observed",
            observation: "No AndroidManifest.xml found in artifact.".into(),
            samples: Vec::new(),
            remediation: "Disable debuggable, allowBackup, and cleartext traffic in release builds.",
        });
    }

    let summary = ReleaseAuditSummary {
        exposed_count: checks.iter().filter(|c| c.status == "exposed").count(),
        high_count: checks.iter().filter(|c| c.severity == Some("high")).count(),
        medium_count: checks.iter().filter(|c| c.severity == Some("medium")).count(),
        low_count: checks.iter().filter(|c| c.severity == Some("low")).count(),
        hardened_count: checks.iter().filter(|c| c.status == "hardened").count(),
        unknown_count: checks.iter().filter(|c| c.status == "unknown").count(),
        not_observed_count: checks.iter().filter(|c| c.status == "not_observed").count(),
        not_assessed_count: checks.iter().filter(|c| c.status == "not_assessed").count(),
    };

    ReleaseAuditReport {
        selected_path: input.selected_path.clone(),
        kind: input.kind,
        root_sha256: input.root_sha256.clone(),
        summary,
        checks,
        coverage: ReleaseAuditCoverage { examined_members: input.members.len(), inapplicable_checks: inapplicable, omitted },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audits_source_maps_and_redacts_secrets() {
        let secret = "SUPER_SECRET_TOKEN_VALUE_987654";
        let input = AuditInput {
            selected_path: "/rel".into(),
            kind: AuditTargetKind::Directory,
            root_sha256: None,
            has_unpacked_electron_app_dir: false,
            members: vec![
                AuditMember {
                    rel_path: "app.js.map".into(),
                    display_path: "/rel/app.js.map".into(),
                    bytes: br#"{"version":3,"sources":["src/app.ts"],"sourcesContent":["const x = 1;"],"names":[],"mappings":"AAAA"}"#.to_vec(),
                    is_sibling_companion: false,
                },
                AuditMember {
                    rel_path: ".env".into(),
                    display_path: "/rel/.env".into(),
                    bytes: format!("API_SECRET={secret}\n").into_bytes(),
                    is_sibling_companion: false,
                },
            ],
        };
        let rep = audit(&input);
        let serialized = serde_json::to_string(&rep).unwrap();
        assert!(!serialized.contains(secret), "secret value must never appear in audit report!");
        assert_eq!(rep.checks.iter().find(|c| c.id == "javascript.source_map_sources").unwrap().status, "exposed");
        assert_eq!(rep.checks.iter().find(|c| c.id == "text.credential_markers").unwrap().status, "exposed");
        assert!(rep.coverage.inapplicable_checks.contains(&"native.pdb_path"));
    }

    #[test]
    fn detects_electron_fuses_and_survives_single_file_expansion() {
        let (mut elf, _) = breakitdown_testkit::elf64(breakitdown_testkit::ElfArch::X86_64, true);
        elf.extend_from_slice(ELECTRON_FUSE_SENTINEL);
        elf.extend_from_slice(&[1, 6, b'1', b'1', b'1', b'1', b'0', b'0']);
        let input = expand_single_artifact("/app/electron", &elf, Vec::new());
        let rep = audit(&input);
        assert_eq!(rep.checks.iter().find(|c| c.id == "electron.run_as_node").unwrap().status, "exposed");
        assert_eq!(rep.checks.iter().find(|c| c.id == "electron.asar_integrity").unwrap().status, "exposed");
        assert_eq!(rep.checks.iter().find(|c| c.id == "electron.only_load_from_asar").unwrap().status, "exposed");
        assert_eq!(rep.checks.iter().find(|c| c.id == "electron.node_cli_inspect").unwrap().status, "exposed");
    }

    #[test]
    fn audits_macho_binaries_and_reports_partial_when_native_cap_reached() {
        let macho = breakitdown_testkit::macho64();
        let members: Vec<AuditMember> = (0..6)
            .map(|i| AuditMember {
                rel_path: format!("bin/tool{i}"),
                display_path: format!("/rel/bin/tool{i}"),
                bytes: macho.clone(),
                is_sibling_companion: false,
            })
            .collect();
        let input =
            AuditInput { selected_path: "/rel".into(), kind: AuditTargetKind::Directory, root_sha256: None, has_unpacked_electron_app_dir: false, members };
        let rep = audit(&input);
        let signing = rep.checks.iter().find(|c| c.id == "macho.hardened_runtime").unwrap();
        assert_ne!(signing.status, "not_observed", "Mach-O binaries must be audited");
        assert!(matches!(signing.status, "exposed" | "partial"), "unexpected status: {signing:?}");
        assert!(!rep.coverage.omitted.is_empty(), "capped native scan (>4 binaries) must record omitted entries");
    }
}
