//! Canonical capability registry reconciling BreakItDown's built-in Rust engine tools
//! (`craft-anything` v0.7.0) with the external `rea-agents@7.2.0` MCP provider catalog.
//!
//! Every advertised `rea-agents@7.2.0` tool (288 full-profile tools plus the hot-cold
//! `discover_tools` meta-tool = 289 audited entries) has an explicit, deterministic
//! disposition:
//! - [`Disposition::ExposedUnique`]: exposed under the `rea` toolset with honest verification
//!   status and host/provider requirements.
//! - [`Disposition::RetainedDistinct`]: exposed alongside a related built-in tool because its
//!   container/format coverage or REA provider-session behavior differs materially.
//! - [`Disposition::SuppressedDuplicate`]: suppressed by default so overlapping operations route
//!   to one canonical built-in tool (set `plugins.rea_expose_overlaps = true` to inspect them).

use breakitdown_engines::mcp_client::RemoteTool;
use serde::Serialize;

/// Pinned upstream REA package version whose catalog this registry audits.
pub const REA_VERSION: &str = "7.2.0";
/// Pinned Craft Anything baseline version.
pub const CRAFT_ANYTHING_VERSION: &str = "v0.7.0";

/// Honest verification tier for an external REA tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationTier {
    Verified,
    Partial,
    Unverified,
}

impl VerificationTier {
    pub fn label(self) -> &'static str {
        match self {
            VerificationTier::Verified => "verified",
            VerificationTier::Partial => "partial",
            VerificationTier::Unverified => "unverified",
        }
    }
}

/// How a REA tool is routed in BreakItDown's combined capability registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Disposition {
    /// Unique capability with no built-in equivalent; exposed in the `rea` toolset.
    ExposedUnique,
    /// Related to a built-in tool but materially distinct in coverage or session semantics.
    RetainedDistinct { related_builtin: &'static str, distinction: &'static str },
    /// 1:1 overlap with a canonical built-in tool; suppressed unless `rea_expose_overlaps` is true.
    SuppressedDuplicate { canonical_tool: &'static str, reason: &'static str },
}

/// One audited `rea-agents@7.2.0` tool entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ReaToolEntry {
    pub rea_name: &'static str,
    pub family: &'static str,
    pub verification: VerificationTier,
    pub requirements: &'static str,
    pub disposition: Disposition,
}

impl ReaToolEntry {
    pub fn is_exposed_by_default(self) -> bool {
        !matches!(self.disposition, Disposition::SuppressedDuplicate { .. })
    }

    /// Metadata suffix appended to the tool summary so status and requirements are visible
    /// across the UI, CLI, MCP `tools/list`, and AI prompts.
    pub fn summary_badge(self) -> String {
        let mut badge = format!("[REA {} · {} · Requires: {}]", self.family, self.verification.label(), self.requirements);
        if let Disposition::RetainedDistinct { related_builtin, distinction } = self.disposition {
            badge.push_str(&format!(" [Distinct from {related_builtin}: {distinction}]"));
        }
        badge
    }
}

/// Summary counts for the combined BreakItDown capability registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RegistryCounts {
    pub rea_total_audited: usize,
    pub rea_exposed_unique: usize,
    pub rea_retained_distinct: usize,
    pub rea_suppressed_duplicates: usize,
}

/// Exact `RemoteTool` definitions captured from live `rea-agents@7.2.0 --mcp` (`tools/list`)
/// for all `ExposedUnique` and `RetainedDistinct` entries.
const REA_CATALOG_SEED: &str = include_str!("rea_catalog_seed.json");

/// All 289 audited `rea-agents@7.2.0` tool entries, sorted by `rea_name`.
pub const REA_CATALOG_AUDIT: &[ReaToolEntry] = &[
    ReaToolEntry {
        rea_name: "act_on_build_computer",
        family: "application",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + build environment / capture host",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "address_name",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_name_show", reason: "Covered by built-in native_name_show" },
    },
    ReaToolEntry {
        rea_name: "address_to_file_offset",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_address_offset_show",
            reason: "Covered by built-in native_address_offset_show",
        },
    },
    ReaToolEntry {
        rea_name: "analyze_function",
        family: "enhanced",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_function_study", reason: "Covered by built-in native_function_study" },
    },
    ReaToolEntry {
        rea_name: "analyze_javascript_application",
        family: "electron",
        verification: VerificationTier::Partial,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Electron/debuggable JS target",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "js_app_map", reason: "Covered by built-in js_app_map" },
    },
    ReaToolEntry {
        rea_name: "analyze_swift_types",
        family: "enhanced",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "apple_swift_types_list", reason: "Covered by built-in apple_swift_types_list" },
    },
    ReaToolEntry {
        rea_name: "analyze_web_bundle",
        family: "browser",
        verification: VerificationTier::Partial,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Chromium CDP endpoint",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "web_page_js_analyze", reason: "Covered by built-in web_page_js_analyze" },
    },
    ReaToolEntry {
        rea_name: "annotate_native_function",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_function_label", reason: "Covered by built-in native_function_label" },
    },
    ReaToolEntry {
        rea_name: "audit_release_exposure",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "security_release_audit",
            reason: "Graduated to pure-Rust built-in security_release_audit (Stage S3 Wave 3)",
        },
    },
    ReaToolEntry {
        rea_name: "batch_decompile",
        family: "enhanced",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_functions_decompile",
            reason: "Covered by built-in native_functions_decompile",
        },
    },
    ReaToolEntry {
        rea_name: "binary_overview",
        family: "enhanced",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "core_overview_show", reason: "Covered by built-in core_overview_show" },
    },
    ReaToolEntry {
        rea_name: "binary_session",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::RetainedDistinct {
            related_builtin: "core_session_show",
            distinction: "Reports REA provider binding, catalog identity, and live REA tool availability",
        },
    },
    ReaToolEntry {
        rea_name: "build_call_path",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "app_call_path_find", reason: "Covered by built-in app_call_path_find" },
    },
    ReaToolEntry {
        rea_name: "build_reconstruction_obligation_ledger",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "app_ledger_build", reason: "Covered by built-in app_ledger_build" },
    },
    ReaToolEntry {
        rea_name: "capture_adb_screen",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_screenshot_take", reason: "Covered by built-in adb_screenshot_take" },
    },
    ReaToolEntry {
        rea_name: "capture_browser_scenario",
        family: "browser",
        verification: VerificationTier::Partial,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Chromium CDP endpoint",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "web_walkthrough_record", reason: "Covered by built-in web_walkthrough_record" },
    },
    ReaToolEntry {
        rea_name: "capture_electron_scenario",
        family: "electron",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Electron/debuggable JS target",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "js_electron_walkthrough_record",
            reason: "Covered by built-in js_electron_walkthrough_record",
        },
    },
    ReaToolEntry {
        rea_name: "capture_native_ui_scenario",
        family: "native",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + OS UI automation helper",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "runtime_ui_walkthrough_record",
            reason: "Covered by built-in runtime_ui_walkthrough_record",
        },
    },
    ReaToolEntry {
        rea_name: "capture_process_scenario",
        family: "session",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 on Windows x64",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "runtime_walkthrough_record",
            reason: "Covered by built-in runtime_walkthrough_record",
        },
    },
    ReaToolEntry {
        rea_name: "capture_web_screenshot",
        family: "browser",
        verification: VerificationTier::Partial,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Chromium CDP endpoint",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "web_page_screenshot_take", reason: "Covered by built-in web_page_screenshot_take" },
    },
    ReaToolEntry {
        rea_name: "check_build_task",
        family: "application",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + build environment / capture host",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "close_binary",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::RetainedDistinct {
            related_builtin: "core_target_close",
            distinction: "Closes REA active target and its external decompiler provider session",
        },
    },
    ReaToolEntry {
        rea_name: "close_build_computer",
        family: "application",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + build environment / capture host",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "close_frida_session",
        family: "frida",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Frida",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "frida_session_end", reason: "Covered by built-in frida_session_end" },
    },
    ReaToolEntry {
        rea_name: "close_gdb_session",
        family: "native",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + GDB",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_gdb_session_end", reason: "Covered by built-in native_gdb_session_end" },
    },
    ReaToolEntry {
        rea_name: "close_rizin_debug_session",
        family: "native",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Rizin",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_rizin_session_end", reason: "Covered by built-in native_rizin_session_end" },
    },
    ReaToolEntry {
        rea_name: "cluster_artifacts",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "collect_adb_bugreport",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_bugreport_save", reason: "Covered by built-in adb_bugreport_save" },
    },
    ReaToolEntry {
        rea_name: "comment",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_comment_read", reason: "Covered by built-in native_comment_read" },
    },
    ReaToolEntry {
        rea_name: "compare_application_versions",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "app_graphs_compare", reason: "Covered by built-in app_graphs_compare" },
    },
    ReaToolEntry {
        rea_name: "compare_artifacts",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::RetainedDistinct {
            related_builtin: "core_archives_compare",
            distinction: "Compares REA artifact Evidence graphs across Bun/Deno/SWF/Hunk/ar/container scopes",
        },
    },
    ReaToolEntry {
        rea_name: "compare_bundles",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "core_evidence_exports_compare",
            reason: "Covered by built-in core_evidence_exports_compare",
        },
    },
    ReaToolEntry {
        rea_name: "compare_functions",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "app_function_versions_compare",
            reason: "Covered by built-in app_function_versions_compare",
        },
    },
    ReaToolEntry {
        rea_name: "compare_javascript_export_shapes",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "js_exports_compare", reason: "Covered by built-in js_exports_compare" },
    },
    ReaToolEntry {
        rea_name: "compare_managed_members",
        family: "managed",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "managed_assemblies_compare",
            reason: "Covered by built-in managed_assemblies_compare",
        },
    },
    ReaToolEntry {
        rea_name: "compare_process_captures",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "runtime_captures_compare", reason: "Covered by built-in runtime_captures_compare" },
    },
    ReaToolEntry {
        rea_name: "compare_source_to_bundle",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "js_source_bundle_compare", reason: "Covered by built-in js_source_bundle_compare" },
    },
    ReaToolEntry {
        rea_name: "compare_static_and_observed_endpoints",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "compare_wasm_interfaces",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "formats_wasm_compare", reason: "Covered by built-in formats_wasm_compare" },
    },
    ReaToolEntry {
        rea_name: "compare_web_captures",
        family: "browser",
        verification: VerificationTier::Partial,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Chromium CDP endpoint",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "web_snapshots_compare", reason: "Covered by built-in web_snapshots_compare" },
    },
    ReaToolEntry {
        rea_name: "compare_web_screenshots",
        family: "browser",
        verification: VerificationTier::Partial,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Chromium CDP endpoint",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "web_pixels_compare", reason: "Covered by built-in web_pixels_compare" },
    },
    ReaToolEntry {
        rea_name: "correlate_static_and_runtime",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "app_runtime_correlate", reason: "Covered by built-in app_runtime_correlate" },
    },
    ReaToolEntry {
        rea_name: "current_address",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_cursor_address_show",
            reason: "Covered by built-in native_cursor_address_show",
        },
    },
    ReaToolEntry {
        rea_name: "current_document",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_document_show", reason: "Covered by built-in native_document_show" },
    },
    ReaToolEntry {
        rea_name: "current_procedure",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_cursor_function_show",
            reason: "Covered by built-in native_cursor_function_show",
        },
    },
    ReaToolEntry {
        rea_name: "cutter_command",
        family: "native",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Cutter HTTP session",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_cutter_command_run", reason: "Covered by built-in native_cutter_command_run" },
    },
    ReaToolEntry {
        rea_name: "decode_android_resources",
        family: "apktool",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Apktool + Java",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "android_resources_read", reason: "Covered by built-in android_resources_read" },
    },
    ReaToolEntry {
        rea_name: "decode_interface_builder",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "apple_nib_decode", reason: "Covered by built-in apple_nib_decode" },
    },
    ReaToolEntry {
        rea_name: "decode_signal_recording",
        family: "artifact",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + rtl_433",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "radio_recording_decode", reason: "Covered by built-in radio_recording_decode" },
    },
    ReaToolEntry {
        rea_name: "decompile_all",
        family: "enhanced",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_source_folder_write",
            reason: "Covered by built-in native_source_folder_write",
        },
    },
    ReaToolEntry {
        rea_name: "decompile_jeb_item",
        family: "jeb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + JEB MCP server",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "android_jeb_decompile", reason: "Covered by built-in android_jeb_decompile" },
    },
    ReaToolEntry {
        rea_name: "define_native_data_types",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "demangle_swift",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "apple_swift_symbols_demangle",
            reason: "Covered by built-in apple_swift_symbols_demangle",
        },
    },
    ReaToolEntry {
        rea_name: "discover_tools",
        family: "meta",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "list_toolsets",
            reason: "BreakItDown uses built-in progressive toolset discovery (list_toolsets / enable_toolset)",
        },
    },
    ReaToolEntry {
        rea_name: "discover_webmcp_tools",
        family: "browser",
        verification: VerificationTier::Partial,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Chromium CDP endpoint",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "web_mcp_tools_list", reason: "Covered by built-in web_mcp_tools_list" },
    },
    ReaToolEntry {
        rea_name: "evaluate_reconstruction_coverage",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "app_coverage_evaluate", reason: "Covered by built-in app_coverage_evaluate" },
    },
    ReaToolEntry {
        rea_name: "execute_rizin_command",
        family: "native",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Rizin",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_rizin_command_run", reason: "Covered by built-in native_rizin_command_run" },
    },
    ReaToolEntry {
        rea_name: "export_build_environment",
        family: "application",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + build environment / capture host",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "export_environment_bundle",
        family: "application",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + build environment / capture host",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "export_evidence_bundle",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::RetainedDistinct {
            related_builtin: "core_evidence_export",
            distinction: "Exports REA-native retained Evidence bundles for REA comparison and view tools",
        },
    },
    ReaToolEntry {
        rea_name: "export_web_scripts",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "web_scripts_save", reason: "Covered by built-in web_scripts_save" },
    },
    ReaToolEntry {
        rea_name: "extract_artifact",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::RetainedDistinct {
            related_builtin: "core_archive_extract",
            distinction: "Adds Bun/Deno standalone executables, Flash SWF, Amiga Hunk, Unix ar, and .NET .resources extraction",
        },
    },
    ReaToolEntry {
        rea_name: "extract_firmware",
        family: "firmware",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + binwalk/unblob",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "firmware_image_extract", reason: "Covered by built-in firmware_image_extract" },
    },
    ReaToolEntry {
        rea_name: "extract_uefi_firmware",
        family: "uefi",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "firmware_uefi_extract",
            reason: "Graduated to pure-Rust built-in firmware_uefi_extract (Stage S3 Wave 2)",
        },
    },
    ReaToolEntry {
        rea_name: "find_changed_behavior",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "app_changes_summarize", reason: "Covered by built-in app_changes_summarize" },
    },
    ReaToolEntry {
        rea_name: "find_xrefs_to_name",
        family: "enhanced",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_name_xrefs_list", reason: "Covered by built-in native_name_xrefs_list" },
    },
    ReaToolEntry {
        rea_name: "frida_session_status",
        family: "frida",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Frida",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "frida_session_show", reason: "Covered by built-in frida_session_show" },
    },
    ReaToolEntry {
        rea_name: "gdb_console",
        family: "native",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + GDB",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_gdb_command_run", reason: "Covered by built-in native_gdb_command_run" },
    },
    ReaToolEntry {
        rea_name: "gdb_session_status",
        family: "native",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + GDB",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_gdb_session_show", reason: "Covered by built-in native_gdb_session_show" },
    },
    ReaToolEntry {
        rea_name: "get_call_graph",
        family: "enhanced",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_call_graph_show", reason: "Covered by built-in native_call_graph_show" },
    },
    ReaToolEntry {
        rea_name: "get_evidence_bundle",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::RetainedDistinct {
            related_builtin: "core_evidence_show",
            distinction: "Reads REA-native retained Evidence bundle records in the active REA session",
        },
    },
    ReaToolEntry {
        rea_name: "get_navigation_context",
        family: "session",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_cursor_show", reason: "Covered by built-in native_cursor_show" },
    },
    ReaToolEntry {
        rea_name: "get_objc_classes",
        family: "enhanced",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "apple_objc_classes_list", reason: "Covered by built-in apple_objc_classes_list" },
    },
    ReaToolEntry {
        rea_name: "get_objc_protocols",
        family: "enhanced",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "apple_objc_protocols_list", reason: "Covered by built-in apple_objc_protocols_list" },
    },
    ReaToolEntry {
        rea_name: "goto_address",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_cursor_goto", reason: "Covered by built-in native_cursor_goto" },
    },
    ReaToolEntry {
        rea_name: "guided_workflows",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "identify_flutter_build",
        family: "flutter",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "android_flutter_identify", reason: "Covered by built-in android_flutter_identify" },
    },
    ReaToolEntry {
        rea_name: "identify_native_toolchain",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "import_evidence_bundle",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::RetainedDistinct {
            related_builtin: "core_evidence_import",
            distinction: "Imports REA-native authenticated Evidence bundles into the active REA session",
        },
    },
    ReaToolEntry {
        rea_name: "import_managed_reconstruction",
        family: "managed",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "managed_reconstruction_check",
            reason: "Covered by built-in managed_reconstruction_check",
        },
    },
    ReaToolEntry {
        rea_name: "inline_comment",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_inline_comment_read",
            reason: "Covered by built-in native_inline_comment_read",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_adb_client",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "engines_adb_check", reason: "Covered by built-in engines_adb_check" },
    },
    ReaToolEntry {
        rea_name: "inspect_adb_device",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_device_show", reason: "Covered by built-in adb_device_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_adb_display",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_display_show", reason: "Covered by built-in adb_display_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_adb_package",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_app_show", reason: "Covered by built-in adb_app_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_adb_window",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_window_show", reason: "Covered by built-in adb_window_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_address_context",
        family: "session",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_address_show", reason: "Covered by built-in native_address_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_analysis_settings",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::RetainedDistinct {
            related_builtin: "settings_show",
            distinction: "Reads REA provider-side runtime analysis settings (timeouts, budgets, limits)",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_analysis_view",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::RetainedDistinct {
            related_builtin: "core_evidence_browse",
            distinction: "Pages REA-retained ev_... dossiers across native, inventory, capture, API, and trace views",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_android_class",
        family: "android",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "android_class_show", reason: "Covered by built-in android_class_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_android_jni_bindings",
        family: "android",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_android_method",
        family: "android",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "android_method_show", reason: "Covered by built-in android_method_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_android_package",
        family: "android",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "android_package_show", reason: "Covered by built-in android_package_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_api_contract",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "api_contract_show",
            reason: "Graduated to pure-Rust built-in api_contract_show (Stage S3 Wave 3)",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_apk_signature",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "mobile_apk_signing_show",
            reason: "Graduated to pure-Rust built-in mobile_apk_signing_show (Stage S3 Wave 3)",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_apktool_client",
        family: "apktool",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Apktool + Java",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "engines_apktool_check", reason: "Covered by built-in engines_apktool_check" },
    },
    ReaToolEntry {
        rea_name: "inspect_apple_ips",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_artifact",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::RetainedDistinct {
            related_builtin: "core_archive_show",
            distinction: "Adds Bun/Deno standalone executables, Flash SWF, Amiga Hunk, Unix ar, and .NET .resources inventory",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_asset_catalog",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "apple_assets_list", reason: "Covered by built-in apple_assets_list" },
    },
    ReaToolEntry {
        rea_name: "inspect_baml",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_binary_hardening",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_hardening_show",
            reason: "Graduated to built-in pure-Rust native_hardening_show (Stage S3 Wave 1)",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_binary_layout",
        family: "native",
        verification: VerificationTier::Partial,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + pwntools on Linux x64",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_layout_show", reason: "Covered by built-in pure-Rust native_layout_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_byte_entropy",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "core_entropy_show",
            reason: "Graduated to built-in pure-Rust core_entropy_show (Stage S3 Wave 1)",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_dart_aot",
        family: "flutter",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "android_dart_snapshot_show",
            reason: "Covered by built-in android_dart_snapshot_show",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_deb_package",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_desktop_application",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "app_folder_explain", reason: "Covered by built-in app_folder_explain" },
    },
    ReaToolEntry {
        rea_name: "inspect_devicetree",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "firmware_devicetree_show",
            reason: "Graduated to pure-Rust built-in firmware_devicetree_show (Stage S3 Wave 2)",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_dwarf_units",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_unwind_and_debug_show",
            reason: "Graduated to built-in pure-Rust native_unwind_and_debug_show (Stage S3 Wave 1)",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_electron_fuses",
        family: "electron",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "js_electron_fuses_show", reason: "Covered by built-in js_electron_fuses_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_electron_page",
        family: "electron",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Electron/debuggable JS target",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "js_electron_page_show", reason: "Covered by built-in js_electron_page_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_elf_debug_link",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_unwind_and_debug_show",
            reason: "Graduated to built-in pure-Rust native_unwind_and_debug_show (Stage S3 Wave 1)",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_elf_dependencies",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_elf_notes",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_elf_unwind_ranges",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_unwind_and_debug_show",
            reason: "Graduated to built-in pure-Rust native_unwind_and_debug_show (Stage S3 Wave 1)",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_erlang_beam",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "runtime_bundle_show",
            reason: "Graduated to pure-Rust built-in runtime_bundle_show (Stage S3 Wave 3)",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_esp_nvs",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "firmware_container_show",
            reason: "Graduated to pure-Rust built-in firmware_container_show (Stage S3 Wave 2)",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_evm_interface",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "formats_evm_interface_show",
            reason: "Covered by built-in formats_evm_interface_show",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_evtx_archive",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_file_strings",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_strings_browse", reason: "Covered by built-in native_strings_browse" },
    },
    ReaToolEntry {
        rea_name: "inspect_firmware_architecture_candidates",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_firmware_mmio",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_firmware_regions",
        family: "firmware",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "firmware_regions_list", reason: "Covered by built-in firmware_regions_list" },
    },
    ReaToolEntry {
        rea_name: "inspect_firmware_vector_table",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_go_binary",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_go_binary_show", reason: "Covered by built-in native_go_binary_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_gpu_code_objects",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_il2cpp_metadata",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "game_unity_code_names_show",
            reason: "Covered by built-in game_unity_code_names_show",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_jeb_client",
        family: "jeb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + JEB MCP server",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "engines_jeb_check", reason: "Covered by built-in engines_jeb_check" },
    },
    ReaToolEntry {
        rea_name: "inspect_kernel_build_config",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "firmware_container_show",
            reason: "Graduated to pure-Rust built-in firmware_container_show (Stage S3 Wave 2)",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_kernel_module",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "firmware_container_show",
            reason: "Graduated to pure-Rust built-in firmware_container_show (Stage S3 Wave 2)",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_keyed_archive",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "apple_archive_decode", reason: "Covered by built-in apple_archive_decode" },
    },
    ReaToolEntry {
        rea_name: "inspect_labview_artifact",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_macho",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "apple_macho_show", reason: "Covered by built-in apple_macho_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_macho_function_starts",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_unwind_and_debug_show",
            reason: "Graduated to built-in pure-Rust native_unwind_and_debug_show (Stage S3 Wave 1)",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_managed_artifact",
        family: "managed",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "managed_assembly_show", reason: "Covered by built-in managed_assembly_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_managed_members",
        family: "managed",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "managed_members_list", reason: "Covered by built-in managed_members_list" },
    },
    ReaToolEntry {
        rea_name: "inspect_managed_native_boundaries",
        family: "managed",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "managed_native_calls_list", reason: "Covered by built-in managed_native_calls_list" },
    },
    ReaToolEntry {
        rea_name: "inspect_maven_gradle_metadata",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_model_artifact",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "formats_ai_weights_show", reason: "Covered by built-in formats_ai_weights_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_native_api",
        family: "enhanced",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_api_show", reason: "Covered by built-in native_api_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_native_data_type",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_native_dispatch_metadata",
        family: "enhanced",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "apple_dispatch_show", reason: "Covered by built-in apple_dispatch_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_native_exports",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_offered_symbols_list",
            reason: "Covered by built-in native_offered_symbols_list",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_native_initializers",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_native_instruction",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_instruction_show", reason: "Covered by built-in native_instruction_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_native_load_image",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_ntfs_journal",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_nuget_nupkg",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_oci_image_layout",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_packet_capture",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "packets_capture_show", reason: "Covered by built-in pure-Rust packets_capture_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_packet_fields",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "packets_fields_show", reason: "Covered by built-in pure-Rust packets_fields_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_pcap_capture",
        family: "pcap",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + tshark/Wireshark",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "packets_inventory_show", reason: "Covered by built-in packets_inventory_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_pcap_client",
        family: "pcap",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + tshark/Wireshark",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "engines_tshark_check", reason: "Covered by built-in engines_tshark_check" },
    },
    ReaToolEntry {
        rea_name: "inspect_pe_certificates",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_publisher_show", reason: "Covered by built-in native_publisher_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_pe_imports",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_library_calls_list", reason: "Covered by built-in native_library_calls_list" },
    },
    ReaToolEntry {
        rea_name: "inspect_pe_load_config",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_hardening_show",
            reason: "Graduated to built-in pure-Rust native_hardening_show (Stage S3 Wave 1)",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_pe_overlay",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "core_entropy_show",
            reason: "Graduated to built-in pure-Rust core_entropy_show (Stage S3 Wave 1)",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_pe_resources",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_pe_resources_list", reason: "Covered by built-in native_pe_resources_list" },
    },
    ReaToolEntry {
        rea_name: "inspect_pe_unwind_ranges",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_unwind_and_debug_show",
            reason: "Graduated to built-in pure-Rust native_unwind_and_debug_show (Stage S3 Wave 1)",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_playwright_trace",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_plist",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "apple_plist_show", reason: "Covered by built-in apple_plist_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_procedure_hardware_instructions",
        family: "enhanced",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_python_pyc",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "formats_bytecode_show", reason: "Covered by built-in formats_bytecode_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_python_wheel",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_recorded_crash",
        family: "native",
        verification: VerificationTier::Partial,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_crash_show", reason: "Covered by built-in native_crash_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_rust_binary",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_rust_binary_show", reason: "Covered by built-in native_rust_binary_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_signal_decoders",
        family: "artifact",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + rtl_433",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "radio_decoders_list", reason: "Covered by built-in radio_decoders_list" },
    },
    ReaToolEntry {
        rea_name: "inspect_signature",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "apple_signature_show", reason: "Covered by built-in apple_signature_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_sqlite_database",
        family: "artifact",
        verification: VerificationTier::Partial,
        requirements: "Node.js >=24.22.1 or >=26.12.1 + rea-agents@7.2.0 (unavailable on Node 22)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "db_sqlite_show",
            reason: "Covered by built-in pure-Rust db_sqlite_show (also works without Node 24+)",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_uefi_firmware",
        family: "uefi",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "firmware_uefi_show",
            reason: "Graduated to pure-Rust built-in firmware_uefi_show (Stage S3 Wave 2)",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_uefi_nvram",
        family: "uefi",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "firmware_uefi_show",
            reason: "Graduated to pure-Rust built-in firmware_uefi_show (Stage S3 Wave 2)",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_uniffi_library",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_v8_code_cache",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "runtime_bundle_show",
            reason: "Graduated to pure-Rust built-in runtime_bundle_show (Stage S3 Wave 3)",
        },
    },
    ReaToolEntry {
        rea_name: "inspect_vsix_package",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_wasm_artifact",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "formats_wasm_module_show", reason: "Covered by built-in formats_wasm_module_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_web_event_listeners",
        family: "browser",
        verification: VerificationTier::Partial,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Chromium CDP endpoint",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "web_listeners_list", reason: "Covered by built-in web_listeners_list" },
    },
    ReaToolEntry {
        rea_name: "inspect_web_network_capture",
        family: "browser",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "web_recording_show", reason: "Covered by built-in web_recording_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_web_page",
        family: "browser",
        verification: VerificationTier::Partial,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Chromium CDP endpoint",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "web_page_show", reason: "Covered by built-in web_page_show" },
    },
    ReaToolEntry {
        rea_name: "inspect_windows_shortcut",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "inspect_with_objdump",
        family: "native",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + objdump",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_objdump_run", reason: "Covered by built-in native_objdump_run" },
    },
    ReaToolEntry {
        rea_name: "inspect_yara_matches",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "install_adb_package",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_app_install", reason: "Covered by built-in adb_app_install" },
    },
    ReaToolEntry {
        rea_name: "instrument_with_frida",
        family: "frida",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Frida",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "frida_instrument_run", reason: "Covered by built-in frida_instrument_run" },
    },
    ReaToolEntry {
        rea_name: "inventory_managed_features",
        family: "managed",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "list_adb_devices",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_devices_find", reason: "Covered by built-in adb_devices_find" },
    },
    ReaToolEntry {
        rea_name: "list_adb_directory",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_folder_list", reason: "Covered by built-in adb_folder_list" },
    },
    ReaToolEntry {
        rea_name: "list_adb_features",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_device_features_list", reason: "Covered by built-in adb_device_features_list" },
    },
    ReaToolEntry {
        rea_name: "list_adb_packages",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_apps_list", reason: "Covered by built-in adb_apps_list" },
    },
    ReaToolEntry {
        rea_name: "list_adb_processes",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "adb_running_processes_list",
            reason: "Covered by built-in adb_running_processes_list",
        },
    },
    ReaToolEntry {
        rea_name: "list_adb_services",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_system_services_list", reason: "Covered by built-in adb_system_services_list" },
    },
    ReaToolEntry {
        rea_name: "list_architectures",
        family: "native",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "apple_slices_list", reason: "Covered by built-in apple_slices_list" },
    },
    ReaToolEntry {
        rea_name: "list_bookmarks",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_bookmarks_show", reason: "Covered by built-in native_bookmarks_show" },
    },
    ReaToolEntry {
        rea_name: "list_browser_targets",
        family: "browser",
        verification: VerificationTier::Partial,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Chromium CDP endpoint",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "web_pages_list", reason: "Covered by built-in web_pages_list" },
    },
    ReaToolEntry {
        rea_name: "list_cutter_sessions",
        family: "native",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Cutter HTTP session",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_cutter_sessions_list",
            reason: "Covered by built-in native_cutter_sessions_list",
        },
    },
    ReaToolEntry {
        rea_name: "list_documents",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_open_documents_list",
            reason: "Covered by built-in native_open_documents_list",
        },
    },
    ReaToolEntry {
        rea_name: "list_electron_targets",
        family: "electron",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Electron/debuggable JS target",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "js_electron_pages_list", reason: "Covered by built-in js_electron_pages_list" },
    },
    ReaToolEntry {
        rea_name: "list_frida_devices",
        family: "frida",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Frida",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "frida_devices_find", reason: "Covered by built-in frida_devices_find" },
    },
    ReaToolEntry {
        rea_name: "list_frida_processes",
        family: "frida",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Frida",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "frida_targets_list", reason: "Covered by built-in frida_targets_list" },
    },
    ReaToolEntry {
        rea_name: "list_javascript_runtime_targets",
        family: "javascript-runtime",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Electron/debuggable JS target",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "js_runtimes_list", reason: "Covered by built-in js_runtimes_list" },
    },
    ReaToolEntry {
        rea_name: "list_jeb_units",
        family: "jeb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + JEB MCP server",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "android_jeb_units_browse", reason: "Covered by built-in android_jeb_units_browse" },
    },
    ReaToolEntry {
        rea_name: "list_names",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_named_addresses_list",
            reason: "Covered by built-in native_named_addresses_list",
        },
    },
    ReaToolEntry {
        rea_name: "list_procedures",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_functions_list", reason: "Covered by built-in native_functions_list" },
    },
    ReaToolEntry {
        rea_name: "list_segments",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_sections_list", reason: "Covered by built-in native_sections_list" },
    },
    ReaToolEntry {
        rea_name: "list_strings",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_strings_browse", reason: "Covered by built-in native_strings_browse" },
    },
    ReaToolEntry {
        rea_name: "list_unknowns",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "core_unknowns_show", reason: "Covered by built-in core_unknowns_show" },
    },
    ReaToolEntry {
        rea_name: "load_frida_script",
        family: "frida",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Frida",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "frida_script_run", reason: "Covered by built-in frida_script_run" },
    },
    ReaToolEntry {
        rea_name: "mark_build_checkpoint",
        family: "application",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + build environment / capture host",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "match_native_functions",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "app_builds_line_up", reason: "Covered by built-in app_builds_line_up" },
    },
    ReaToolEntry {
        rea_name: "measure_build_task",
        family: "application",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + build environment / capture host",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "next_address",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_cursor_forward", reason: "Covered by built-in native_cursor_forward" },
    },
    ReaToolEntry {
        rea_name: "observe_javascript_runtime",
        family: "javascript-runtime",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Electron/debuggable JS target",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "js_runtime_watch", reason: "Covered by built-in js_runtime_watch" },
    },
    ReaToolEntry {
        rea_name: "observe_native_calls",
        family: "native",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 on macOS",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "apple_calls_observe", reason: "Covered by built-in apple_calls_observe" },
    },
    ReaToolEntry {
        rea_name: "observe_native_ui",
        family: "native",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + OS UI automation helper",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "runtime_ui_read", reason: "Covered by built-in runtime_ui_read" },
    },
    ReaToolEntry {
        rea_name: "observe_web_execution",
        family: "browser",
        verification: VerificationTier::Partial,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Chromium CDP endpoint",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "web_coverage_measure", reason: "Covered by built-in web_coverage_measure" },
    },
    ReaToolEntry {
        rea_name: "observe_web_session",
        family: "browser",
        verification: VerificationTier::Partial,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Chromium CDP endpoint",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "web_page_watch", reason: "Covered by built-in web_page_watch" },
    },
    ReaToolEntry {
        rea_name: "open_binary",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::RetainedDistinct {
            related_builtin: "core_target_open",
            distinction: "Opens a target in REA with explicit external provider binding (Ghidra/Hopper/IDA/Kuna)",
        },
    },
    ReaToolEntry {
        rea_name: "open_bundle_resources",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::RetainedDistinct {
            related_builtin: "core_archive_show",
            distinction: "Opens bundle resources inside REA provider session for cross-tool resource queries",
        },
    },
    ReaToolEntry {
        rea_name: "open_jeb_project",
        family: "jeb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + JEB MCP server",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "android_jeb_open", reason: "Covered by built-in android_jeb_open" },
    },
    ReaToolEntry {
        rea_name: "prev_address",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_cursor_back", reason: "Covered by built-in native_cursor_back" },
    },
    ReaToolEntry {
        rea_name: "procedure_address",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_function_address_show",
            reason: "Covered by built-in native_function_address_show",
        },
    },
    ReaToolEntry {
        rea_name: "procedure_assembly",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_function_disassemble",
            reason: "Covered by built-in native_function_disassemble",
        },
    },
    ReaToolEntry {
        rea_name: "procedure_callees",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_function_callees_list",
            reason: "Covered by built-in native_function_callees_list",
        },
    },
    ReaToolEntry {
        rea_name: "procedure_callers",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_function_callers_list",
            reason: "Covered by built-in native_function_callers_list",
        },
    },
    ReaToolEntry {
        rea_name: "procedure_info",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_function_show", reason: "Covered by built-in native_function_show" },
    },
    ReaToolEntry {
        rea_name: "procedure_pseudo_code",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_function_pseudocode",
            reason: "Covered by built-in native_function_pseudocode",
        },
    },
    ReaToolEntry {
        rea_name: "procedure_references",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_function_references_list",
            reason: "Covered by built-in native_function_references_list",
        },
    },
    ReaToolEntry {
        rea_name: "project_android_application_graph",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "android_app_graph_build", reason: "Covered by built-in android_app_graph_build" },
    },
    ReaToolEntry {
        rea_name: "project_apple_application_graph",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "apple_app_graph_build", reason: "Covered by built-in apple_app_graph_build" },
    },
    ReaToolEntry {
        rea_name: "project_harmony_application_graph",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "harmony_app_graph_build", reason: "Covered by built-in harmony_app_graph_build" },
    },
    ReaToolEntry {
        rea_name: "project_managed_application_graph",
        family: "managed",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "managed_app_graph_build", reason: "Covered by built-in managed_app_graph_build" },
    },
    ReaToolEntry {
        rea_name: "pull_adb_file",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_file_download", reason: "Covered by built-in adb_file_download" },
    },
    ReaToolEntry {
        rea_name: "pull_adb_package",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_app_download", reason: "Covered by built-in adb_app_download" },
    },
    ReaToolEntry {
        rea_name: "push_adb_file",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_file_upload", reason: "Covered by built-in adb_file_upload" },
    },
    ReaToolEntry {
        rea_name: "read_adb_logcat",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_log_read", reason: "Covered by built-in adb_log_read" },
    },
    ReaToolEntry {
        rea_name: "read_adb_setting",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_setting_get", reason: "Covered by built-in adb_setting_get" },
    },
    ReaToolEntry {
        rea_name: "read_bytes",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_bytes_show", reason: "Covered by built-in native_bytes_show" },
    },
    ReaToolEntry {
        rea_name: "read_function_instructions",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_function_instructions_list",
            reason: "Covered by built-in native_function_instructions_list",
        },
    },
    ReaToolEntry {
        rea_name: "read_guidance_section",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "reconcile_javascript_runtime",
        family: "electron",
        verification: VerificationTier::Partial,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Electron/debuggable JS target",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "js_runtime_code_match", reason: "Covered by built-in js_runtime_code_match" },
    },
    ReaToolEntry {
        rea_name: "record_build_consent",
        family: "application",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + build environment / capture host",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "record_unknown",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "core_unknown_add", reason: "Covered by built-in core_unknown_add" },
    },
    ReaToolEntry {
        rea_name: "recover_javascript_sources",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "js_sources_restore", reason: "Covered by built-in js_sources_restore" },
    },
    ReaToolEntry {
        rea_name: "recover_protobuf_descriptors",
        family: "managed",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "reset_investigation",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "core_target_close",
            reason: "Resets REA-internal investigation state independently of BreakItDown session",
        },
    },
    ReaToolEntry {
        rea_name: "resolve_adb_packages",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_apps_find", reason: "Covered by built-in adb_apps_find" },
    },
    ReaToolEntry {
        rea_name: "resolve_containing_procedure",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_function_find", reason: "Covered by built-in native_function_find" },
    },
    ReaToolEntry {
        rea_name: "resolve_native_call_targets",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_call_site_resolve", reason: "Covered by built-in native_call_site_resolve" },
    },
    ReaToolEntry {
        rea_name: "resume_frida_session",
        family: "frida",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Frida",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "frida_session_continue", reason: "Covered by built-in frida_session_continue" },
    },
    ReaToolEntry {
        rea_name: "rizin_debug_command",
        family: "native",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Rizin",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_rizin_session_command_run",
            reason: "Covered by built-in native_rizin_session_command_run",
        },
    },
    ReaToolEntry {
        rea_name: "rizin_debug_session_status",
        family: "native",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Rizin",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_rizin_session_show", reason: "Covered by built-in native_rizin_session_show" },
    },
    ReaToolEntry {
        rea_name: "sample_windows_process",
        family: "native",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 on Windows x64",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "search_android_classes",
        family: "android",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "android_classes_find", reason: "Covered by built-in android_classes_find" },
    },
    ReaToolEntry {
        rea_name: "search_bytes",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_bytes_find", reason: "Covered by built-in native_bytes_find" },
    },
    ReaToolEntry {
        rea_name: "search_guidance",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "search_instructions",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "search_procedures",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_functions_search", reason: "Covered by built-in native_functions_search" },
    },
    ReaToolEntry {
        rea_name: "search_strings",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_strings_find", reason: "Covered by built-in native_strings_find" },
    },
    ReaToolEntry {
        rea_name: "set_address_name",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_name_set", reason: "Covered by built-in native_name_set" },
    },
    ReaToolEntry {
        rea_name: "set_addresses_names",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_names_set", reason: "Covered by built-in native_names_set" },
    },
    ReaToolEntry {
        rea_name: "set_bookmark",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_bookmark_add", reason: "Covered by built-in native_bookmark_add" },
    },
    ReaToolEntry {
        rea_name: "set_comment",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_comment_write", reason: "Covered by built-in native_comment_write" },
    },
    ReaToolEntry {
        rea_name: "set_inline_comment",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_inline_comment_write",
            reason: "Covered by built-in native_inline_comment_write",
        },
    },
    ReaToolEntry {
        rea_name: "start_adb_activity",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_activity_open", reason: "Covered by built-in adb_activity_open" },
    },
    ReaToolEntry {
        rea_name: "start_adb_app",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_app_launch", reason: "Covered by built-in adb_app_launch" },
    },
    ReaToolEntry {
        rea_name: "start_build_capture",
        family: "application",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + build environment / capture host",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "start_build_computer",
        family: "application",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + build environment / capture host",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "start_frida_session",
        family: "frida",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Frida",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "frida_session_begin", reason: "Covered by built-in frida_session_begin" },
    },
    ReaToolEntry {
        rea_name: "start_gdb_session",
        family: "native",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + GDB",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_gdb_session_begin", reason: "Covered by built-in native_gdb_session_begin" },
    },
    ReaToolEntry {
        rea_name: "start_rizin_debug_session",
        family: "native",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Rizin",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "native_rizin_session_begin",
            reason: "Covered by built-in native_rizin_session_begin",
        },
    },
    ReaToolEntry {
        rea_name: "stop_adb_app",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_app_force_stop", reason: "Covered by built-in adb_app_force_stop" },
    },
    ReaToolEntry {
        rea_name: "stop_build_capture",
        family: "application",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + build environment / capture host",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "trace_android_references",
        family: "android",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "android_class_users_find", reason: "Covered by built-in android_class_users_find" },
    },
    ReaToolEntry {
        rea_name: "trace_application_feature",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "app_feature_follow", reason: "Covered by built-in app_feature_follow" },
    },
    ReaToolEntry {
        rea_name: "trace_call_path",
        family: "enhanced",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_call_path_find", reason: "Covered by built-in native_call_path_find" },
    },
    ReaToolEntry {
        rea_name: "trace_dylib_resolution",
        family: "artifact",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "apple_dylibs_resolve", reason: "Covered by built-in apple_dylibs_resolve" },
    },
    ReaToolEntry {
        rea_name: "trace_feature",
        family: "enhanced",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "core_feature_find", reason: "Covered by built-in core_feature_find" },
    },
    ReaToolEntry {
        rea_name: "trace_javascript_semantics",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::ExposedUnique,
    },
    ReaToolEntry {
        rea_name: "trace_native_ui_action",
        family: "enhanced",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "apple_ui_action_trace", reason: "Covered by built-in apple_ui_action_trace" },
    },
    ReaToolEntry {
        rea_name: "trace_native_values",
        family: "enhanced",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_value_flow_show", reason: "Covered by built-in native_value_flow_show" },
    },
    ReaToolEntry {
        rea_name: "trace_web_module_imports",
        family: "application",
        verification: VerificationTier::Partial,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Chromium CDP endpoint",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "web_modules_trace", reason: "Covered by built-in web_modules_trace" },
    },
    ReaToolEntry {
        rea_name: "trace_web_source_location",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "js_source_locate", reason: "Covered by built-in js_source_locate" },
    },
    ReaToolEntry {
        rea_name: "uninstall_adb_package",
        family: "adb",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + adb + connected Android device",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "adb_app_remove", reason: "Covered by built-in adb_app_remove" },
    },
    ReaToolEntry {
        rea_name: "unload_frida_script",
        family: "frida",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + Frida",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "frida_script_forget", reason: "Covered by built-in frida_script_forget" },
    },
    ReaToolEntry {
        rea_name: "unset_bookmark",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_bookmark_remove", reason: "Covered by built-in native_bookmark_remove" },
    },
    ReaToolEntry {
        rea_name: "update_analysis_settings",
        family: "application",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::RetainedDistinct {
            related_builtin: "settings_set",
            distinction: "Updates REA provider-side runtime analysis settings (timeouts, budgets, limits)",
        },
    },
    ReaToolEntry {
        rea_name: "update_unknown",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "core_unknown_edit", reason: "Covered by built-in core_unknown_edit" },
    },
    ReaToolEntry {
        rea_name: "verify_managed_native_boundaries",
        family: "managed",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate {
            canonical_tool: "managed_native_calls_verify",
            reason: "Covered by built-in managed_native_calls_verify",
        },
    },
    ReaToolEntry {
        rea_name: "verify_reconstruction",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "app_rebuild_claim_check", reason: "Covered by built-in app_rebuild_claim_check" },
    },
    ReaToolEntry {
        rea_name: "verify_unknown_resolution",
        family: "session",
        verification: VerificationTier::Verified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 (static, cross-platform)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "core_unknown_verify", reason: "Covered by built-in core_unknown_verify" },
    },
    ReaToolEntry {
        rea_name: "xrefs",
        family: "direct",
        verification: VerificationTier::Unverified,
        requirements: "Node.js >=22.23.4 + rea-agents@7.2.0 + deep native provider (Ghidra/Hopper/IDA/Kuna)",
        disposition: Disposition::SuppressedDuplicate { canonical_tool: "native_xrefs_list", reason: "Covered by built-in native_xrefs_list" },
    },
];

/// Look up the audit entry for a REA tool by its remote MCP name.
pub fn entry(rea_name: &str) -> Option<&'static ReaToolEntry> {
    REA_CATALOG_AUDIT.binary_search_by_key(&rea_name, |e| e.rea_name).ok().and_then(|i| REA_CATALOG_AUDIT.get(i))
}

/// Whether a REA tool should be exposed given `expose_overlaps`.
/// Unknown names (e.g. from a newer user-refreshed REA release) remain exposed so new tools are never silently hidden.
pub fn should_expose(rea_name: &str, expose_overlaps: bool) -> bool {
    expose_overlaps || entry(rea_name).is_none_or(|e| e.is_exposed_by_default())
}

/// Aggregate counts across [`REA_CATALOG_AUDIT`].
pub fn counts() -> RegistryCounts {
    let (mut rea_exposed_unique, mut rea_retained_distinct, mut rea_suppressed_duplicates) = (0usize, 0usize, 0usize);
    for e in REA_CATALOG_AUDIT {
        match e.disposition {
            Disposition::ExposedUnique => rea_exposed_unique += 1,
            Disposition::RetainedDistinct { .. } => rea_retained_distinct += 1,
            Disposition::SuppressedDuplicate { .. } => rea_suppressed_duplicates += 1,
        }
    }
    RegistryCounts { rea_total_audited: REA_CATALOG_AUDIT.len(), rea_exposed_unique, rea_retained_distinct, rea_suppressed_duplicates }
}

/// Whether a REA tool may return untrusted target-derived content (per REA's `returnsTargetContent` contract).
pub fn returns_target_content(rea_name: &str) -> bool {
    !matches!(
        rea_name,
        "inspect_analysis_settings"
            | "update_analysis_settings"
            | "export_evidence_bundle"
            | "record_unknown"
            | "guided_workflows"
            | "search_guidance"
            | "read_guidance_section"
    )
}

/// Load the seeded `rea-agents@7.2.0` non-duplicate `RemoteTool` definitions.
pub fn seeded_rea_tools() -> Vec<RemoteTool> {
    serde_json::from_str(REA_CATALOG_SEED).unwrap_or_else(|e| {
        log::error!("failed to parse embedded rea_catalog_seed.json: {e}");
        Vec::new()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn audit_covers_all_289_rea_7_2_0_tools_sorted_and_unique() {
        assert_eq!(REA_CATALOG_AUDIT.len(), 289);
        let mut prev = "";
        for e in REA_CATALOG_AUDIT {
            assert!(prev < e.rea_name, "REA_CATALOG_AUDIT must be strictly sorted and unique: {prev} >= {}", e.rea_name);
            prev = e.rea_name;
            assert_eq!(entry(e.rea_name), Some(e));
            assert!(!e.family.is_empty() && !e.requirements.is_empty());
        }
        let c = counts();
        assert_eq!(c.rea_exposed_unique + c.rea_retained_distinct + c.rea_suppressed_duplicates, 289);
    }

    #[test]
    fn every_builtin_reference_exists_in_engine_registry() {
        let r = crate::Registry::with_all_tools();
        for e in REA_CATALOG_AUDIT {
            let builtin = match e.disposition {
                Disposition::ExposedUnique => continue,
                Disposition::RetainedDistinct { related_builtin, .. } => related_builtin,
                Disposition::SuppressedDuplicate { canonical_tool, .. } => canonical_tool,
            };
            assert!(r.get(builtin).is_some() || builtin == "list_toolsets", "{} references unknown built-in tool {builtin}", e.rea_name);
        }
    }

    #[test]
    fn seed_matches_exposed_and_distinct_entries_exactly() {
        let seed = seeded_rea_tools();
        let expected: BTreeSet<&str> = REA_CATALOG_AUDIT.iter().filter(|e| e.is_exposed_by_default()).map(|e| e.rea_name).collect();
        let actual: BTreeSet<&str> = seed.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(actual, expected);
        assert_eq!(seed.len(), expected.len());
        for t in &seed {
            assert!(t.input_schema.is_object(), "{} input_schema must be an object", t.name);
        }
    }

    #[test]
    fn duplicate_suppression_policy_is_deterministic() {
        assert!(!should_expose("inspect_sqlite_database", false));
        assert!(should_expose("inspect_sqlite_database", true));
        assert!(!should_expose("inspect_binary_hardening", false));
        assert!(should_expose("inspect_binary_hardening", true));
        assert!(!should_expose("inspect_byte_entropy", false));
        assert!(should_expose("inspect_byte_entropy", true));
        assert!(!should_expose("inspect_devicetree", false));
        assert!(should_expose("inspect_devicetree", true));
        assert!(!should_expose("inspect_api_contract", false));
        assert!(should_expose("inspect_api_contract", true));
        assert!(should_expose("inspect_maven_gradle_metadata", false));
        assert!(should_expose("inspect_artifact", false));
        assert!(should_expose("future_unseen_rea_tool", false));
    }
}
