//! Harness 3: Desktop & Interactive App Differential Verifier.
//!
//! Compares cross-platform accessibility trees (`AXButton` / `Button` / `ControlType.Button`),
//! scripted walkthrough step state transitions, and multi-size rendered frames (rejecting blank
//! single-color frames and honestly grading missing captures as `Partial` or `Unverified`).

use crate::{CaseOutcome, CaseResult, FieldDiff, VerificationReport, VerifierSurface, push_diff, round2};
use breakitdown_platform::fs::read_file_capped;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Instant;

const MAX_IMAGE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_IMAGE_PIXELS: u64 = 4096 * 4096;
const MAX_TREE_BYTES: u64 = 8 * 1024 * 1024;
const GRID_SIZE: usize = 64;

/// Normalized accessibility node representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct A11yNodeSpec {
    #[serde(default)]
    pub depth: usize,
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

/// One scripted walkthrough step verification record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct WalkthroughStepCheck {
    pub step_id: String,
    pub action: String,
    pub target_element: String,
    #[serde(default = "default_true")]
    pub expected_dispatched: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_after_tree: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_after_tree: Option<Value>,
}

/// One multi-size screenshot frame pair to compare.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FramePairSpec {
    pub label: String,
    pub width: u32,
    pub height: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_image_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_image_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_similarity: Option<f64>,
}

fn default_true() -> bool {
    true
}

fn default_visual_threshold() -> f64 {
    85.0
}

/// Request payload for Desktop & Interactive App differential verification.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DesktopVerifyRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_tree: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_tree_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_tree: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_tree_path: Option<PathBuf>,
    #[serde(default)]
    pub walkthrough_steps: Vec<WalkthroughStepCheck>,
    #[serde(default)]
    pub frames: Vec<FramePairSpec>,
    #[serde(default = "default_visual_threshold")]
    pub visual_threshold: f64,
    #[serde(default = "default_true")]
    pub require_all_interactive_controls: bool,
}

/// Canonicalize macOS AX, Windows UIA, and generic accessibility roles.
pub fn canonical_role(raw: &str) -> &'static str {
    let lower = raw.trim().to_ascii_lowercase();
    let stripped = lower.strip_prefix("controltype.").or_else(|| lower.strip_prefix("ax")).unwrap_or(&lower);
    match stripped {
        "button" | "pushbutton" | "togglebutton" | "splitbutton" => "button",
        "textfield" | "textarea" | "edit" | "document" | "textbox" | "searchfield" => "textbox",
        "checkbox" | "check" => "checkbox",
        "radiobutton" | "radio" => "radio",
        "combobox" | "popupbutton" | "dropdown" | "select" => "combobox",
        "menuitem" | "menuitemcheckbox" | "menuitemradio" => "menuitem",
        "slider" | "range" => "slider",
        "tabgroup" | "tab" | "tabitem" => "tab",
        "statictext" | "text" | "label" => "label",
        "window" | "dialog" | "sheet" => "window",
        "list" | "table" | "outline" | "tree" => "collection",
        _ => "other",
    }
}

fn is_interactive_role(role: &str) -> bool {
    matches!(role, "button" | "textbox" | "checkbox" | "radio" | "combobox" | "menuitem" | "slider" | "tab")
}

/// Flatten either a `{"nodes": [...]}` list or a nested `{"children": [...]}` tree into
/// normalized nodes.
pub fn parse_a11y_tree(value: &Value) -> Vec<A11yNodeSpec> {
    let mut out = Vec::new();
    if let Some(nodes) = value.get("nodes").and_then(Value::as_array) {
        for n in nodes {
            if let Some(node) = parse_node(n, n.get("depth").and_then(Value::as_u64).unwrap_or(0) as usize) {
                out.push(node);
            }
        }
        return out;
    }
    if let Some(arr) = value.as_array() {
        for n in arr {
            if let Some(node) = parse_node(n, n.get("depth").and_then(Value::as_u64).unwrap_or(0) as usize) {
                out.push(node);
            }
        }
        return out;
    }
    walk_nested(value, 0, &mut out);
    out
}

fn walk_nested(v: &Value, depth: usize, out: &mut Vec<A11yNodeSpec>) {
    if depth > 64 || out.len() >= 10_000 {
        return;
    }
    if let Some(node) = parse_node(v, depth) {
        out.push(node);
    }
    if let Some(children) = v.get("children").and_then(Value::as_array) {
        for child in children {
            walk_nested(child, depth + 1, out);
        }
    }
}

fn parse_node(v: &Value, depth: usize) -> Option<A11yNodeSpec> {
    let role_raw = v.get("role").or_else(|| v.get("control_type")).and_then(Value::as_str)?;
    Some(A11yNodeSpec {
        depth,
        role: canonical_role(role_raw).to_string(),
        title: v.get("title").or_else(|| v.get("name")).and_then(Value::as_str).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        identifier: v.get("identifier").or_else(|| v.get("id")).and_then(Value::as_str).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        value: v.get("value").and_then(Value::as_str).map(String::from),
        enabled: v.get("enabled").and_then(Value::as_bool),
    })
}

fn control_key(n: &A11yNodeSpec) -> Option<(String, String)> {
    if !is_interactive_role(&n.role) {
        return None;
    }
    let label = n.title.as_deref().or(n.identifier.as_deref())?.to_ascii_lowercase();
    if label.is_empty() {
        return None;
    }
    Some((n.role.clone(), label))
}

/// Run the desktop & accessibility verifier and return an honestly graded report.
pub fn verify_desktop_a11y(req: &DesktopVerifyRequest) -> VerificationReport {
    let cases = run_desktop_cases(req);
    VerificationReport::build(VerifierSurface::DesktopA11y, req.visual_threshold, true, None, cases)
}

/// Run individual desktop/a11y verification cases for reuse by [`crate::suite`].
pub fn run_desktop_cases(req: &DesktopVerifyRequest) -> Vec<CaseResult> {
    let mut results = Vec::new();
    let base_tree = load_tree(&req.baseline_tree, &req.baseline_tree_path);
    let cand_tree = load_tree(&req.candidate_tree, &req.candidate_tree_path);

    if req.baseline_tree.is_some() || req.baseline_tree_path.is_some() || req.candidate_tree.is_some() || req.candidate_tree_path.is_some() {
        results.push(compare_trees("a11y-tree", "Accessibility tree structural equivalence", base_tree, cand_tree, req.require_all_interactive_controls));
    }

    for step in &req.walkthrough_steps {
        results.push(verify_walkthrough_step(step, req.require_all_interactive_controls));
    }

    for frame in &req.frames {
        results.push(compare_frame(frame, req.visual_threshold));
    }

    results
}

fn load_tree(inline: &Option<Value>, path: &Option<PathBuf>) -> Result<Option<Vec<A11yNodeSpec>>, String> {
    if let Some(v) = inline {
        return Ok(Some(parse_a11y_tree(v)));
    }
    if let Some(p) = path {
        let bytes = read_file_capped(p, MAX_TREE_BYTES).map_err(|e| format!("cannot read UI tree {}: {e}", p.display()))?;
        let v: Value = serde_json::from_slice(&bytes).map_err(|e| format!("invalid UI tree JSON {}: {e}", p.display()))?;
        return Ok(Some(parse_a11y_tree(&v)));
    }
    Ok(None)
}

fn compare_trees(
    id: &str,
    title: &str,
    base_res: Result<Option<Vec<A11yNodeSpec>>, String>,
    cand_res: Result<Option<Vec<A11yNodeSpec>>, String>,
    require_all: bool,
) -> CaseResult {
    let start = Instant::now();
    let (base_opt, cand_opt) = match (base_res, cand_res) {
        (Ok(b), Ok(c)) => (b, c),
        (Err(e), _) | (_, Err(e)) => {
            return CaseResult {
                id: id.into(),
                title: title.into(),
                surface: VerifierSurface::DesktopA11y,
                outcome: CaseOutcome::Failed,
                score: Some(0.0),
                duration_ms: start.elapsed().as_millis() as u64,
                diffs: vec![FieldDiff::new("ui_tree", "read_error", "readable UI tree JSON", e)],
                limitations: Vec::new(),
                backing_clause_id: None,
            };
        }
    };
    let (Some(base), Some(cand)) = (base_opt, cand_opt) else {
        return CaseResult {
            id: id.into(),
            title: title.into(),
            surface: VerifierSurface::DesktopA11y,
            outcome: CaseOutcome::Unverified,
            score: None,
            duration_ms: start.elapsed().as_millis() as u64,
            diffs: Vec::new(),
            limitations: vec!["Both baseline and candidate accessibility trees are required.".into()],
            backing_clause_id: None,
        };
    };

    let (score, diffs) = diff_a11y_nodes(&base, &cand, require_all);
    let outcome = if diffs.is_empty() { CaseOutcome::Passed } else { CaseOutcome::Failed };
    CaseResult {
        id: id.into(),
        title: title.into(),
        surface: VerifierSurface::DesktopA11y,
        outcome,
        score: Some(score),
        duration_ms: start.elapsed().as_millis() as u64,
        diffs,
        limitations: Vec::new(),
        backing_clause_id: None,
    }
}

fn diff_a11y_nodes(base: &[A11yNodeSpec], cand: &[A11yNodeSpec], require_all: bool) -> (f64, Vec<FieldDiff>) {
    let mut diffs = Vec::new();
    let struct_bag = |nodes: &[A11yNodeSpec]| {
        let mut map: BTreeMap<(usize, String, bool), usize> = BTreeMap::new();
        for n in nodes {
            let has_label = n.title.is_some() || n.identifier.is_some();
            *map.entry((n.depth.min(8), n.role.clone(), has_label)).or_default() += 1;
        }
        map
    };
    let b_bag = struct_bag(base);
    let c_bag = struct_bag(cand);
    let keys: BTreeSet<_> = b_bag.keys().chain(c_bag.keys()).collect();
    let mut inter = 0usize;
    let mut union = 0usize;
    for k in keys {
        let bc = *b_bag.get(k).unwrap_or(&0);
        let cc = *c_bag.get(k).unwrap_or(&0);
        inter += bc.min(cc);
        union += bc.max(cc);
    }
    let jaccard = if union == 0 { 100.0 } else { (inter as f64 / union as f64) * 100.0 };

    let mut base_ctrls: BTreeMap<(String, String), Option<bool>> = BTreeMap::new();
    let mut cand_ctrls: BTreeMap<(String, String), Option<bool>> = BTreeMap::new();
    for n in base {
        if let Some(k) = control_key(n) {
            base_ctrls.insert(k, n.enabled);
        }
    }
    for n in cand {
        if let Some(k) = control_key(n) {
            cand_ctrls.insert(k, n.enabled);
        }
    }

    let mut matched = 0usize;
    for ((role, label), exp_enabled) in &base_ctrls {
        match cand_ctrls.get(&(role.clone(), label.clone())) {
            Some(act_enabled) => {
                if let (Some(e), Some(a)) = (exp_enabled, act_enabled)
                    && e != a
                {
                    push_diff(&mut diffs, FieldDiff::new(format!("{role}:{label}"), "enabled_mismatch", e.to_string(), a.to_string()));
                } else {
                    matched += 1;
                }
            }
            None => {
                if require_all {
                    push_diff(&mut diffs, FieldDiff::new(format!("{role}:{label}"), "missing_control", "present", "absent"));
                }
            }
        }
    }

    let recall = if base_ctrls.is_empty() { 100.0 } else { (matched as f64 / base_ctrls.len() as f64) * 100.0 };
    let score = round2(if base_ctrls.is_empty() { jaccard } else { (recall * 0.7) + (jaccard * 0.3) });
    (score, diffs)
}

fn verify_walkthrough_step(step: &WalkthroughStepCheck, require_all: bool) -> CaseResult {
    let id = format!("walkthrough-{}", step.step_id);
    let title = format!("{} `{}`", step.action, step.target_element);
    let (Some(base_v), Some(cand_v)) = (&step.baseline_after_tree, &step.candidate_after_tree) else {
        return CaseResult {
            id,
            title,
            surface: VerifierSurface::DesktopA11y,
            outcome: CaseOutcome::Unverified,
            score: None,
            duration_ms: 0,
            diffs: Vec::new(),
            limitations: vec!["Walkthrough step lacks baseline or candidate post-action UI tree.".into()],
            backing_clause_id: None,
        };
    };
    let start = Instant::now();
    let base_nodes = parse_a11y_tree(base_v);
    let cand_nodes = parse_a11y_tree(cand_v);
    let (score, mut diffs) = diff_a11y_nodes(&base_nodes, &cand_nodes, require_all);

    // Also compare observable values on matched named controls after the action.
    let base_vals: BTreeMap<(String, String), String> = base_nodes.iter().filter_map(|n| Some((control_key(n)?, n.value.clone()?))).collect();
    let cand_vals: BTreeMap<(String, String), String> = cand_nodes.iter().filter_map(|n| Some((control_key(n)?, n.value.clone()?))).collect();
    for (k, bv) in &base_vals {
        if let Some(cv) = cand_vals.get(k)
            && cv != bv
        {
            push_diff(&mut diffs, FieldDiff::new(format!("{}:{}.value", k.0, k.1), "state_value_mismatch", bv.as_str(), cv.as_str()));
        }
    }
    let outcome = if diffs.is_empty() { CaseOutcome::Passed } else { CaseOutcome::Failed };
    CaseResult {
        id,
        title,
        surface: VerifierSurface::DesktopA11y,
        outcome,
        score: Some(if diffs.is_empty() { score } else { score.min(99.0) }),
        duration_ms: start.elapsed().as_millis() as u64,
        diffs,
        limitations: Vec::new(),
        backing_clause_id: None,
    }
}

struct RgbaImage {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
}

fn decode_image(path: &Path) -> Result<RgbaImage, String> {
    let bytes = read_file_capped(path, MAX_IMAGE_BYTES).map_err(|e| format!("cannot read image {}: {e}", path.display()))?;
    let format = match craft_image_codecs::detect(&bytes) {
        Some(f @ (craft_image_codecs::Format::Png | craft_image_codecs::Format::Jpeg | craft_image_codecs::Format::WebP | craft_image_codecs::Format::Gif)) => {
            f
        }
        Some(other) => return Err(format!("unsupported image format {other:?} in {}", path.display())),
        None => return Err(format!("unrecognised image format in {}", path.display())),
    };
    let limits = craft_image_codecs::Limits { max_alloc: MAX_IMAGE_PIXELS.saturating_mul(4), ..Default::default() };
    let opts = craft_image_codecs::DecodeOptions { limits, keep_orientation: true };
    let img = craft_image_codecs::decode_as_with(format, &bytes, &opts).map_err(|e| format!("cannot decode image {}: {e}", path.display()))?;
    let (width, height) = img.dimensions();
    let pixels = u64::from(width).saturating_mul(u64::from(height));
    if width == 0 || height == 0 || pixels > MAX_IMAGE_PIXELS {
        return Err(format!("image {} dimensions {width}x{height} exceed bounds", path.display()));
    }
    let rgba = img.into_rgba8(&opts.limits).map_err(|e| format!("cannot convert image {} to RGBA8: {e}", path.display()))?;
    Ok(RgbaImage { width, height, rgba })
}

fn is_blank(img: &RgbaImage) -> bool {
    let chunks = img.rgba.as_chunks::<4>().0;
    if chunks.is_empty() {
        return true;
    }
    let mut sum = 0.0f64;
    let mut sum_sq = 0.0f64;
    let mut alpha_sum = 0.0f64;
    for px in chunks {
        let luma = 0.299 * f64::from(px[0]) + 0.587 * f64::from(px[1]) + 0.114 * f64::from(px[2]);
        sum += luma;
        sum_sq += luma * luma;
        alpha_sum += f64::from(px[3]);
    }
    let n = chunks.len() as f64;
    let mean = sum / n;
    let var = (sum_sq / n - mean * mean).max(0.0);
    // Reject solid or near-constant frames (including 1-bit compression noise) and fully transparent frames.
    var.sqrt() < 1.0 || (alpha_sum / n) < 1.0
}

fn downsample_luma(img: &RgbaImage, size: usize) -> Vec<f64> {
    let mut out = vec![0.0f64; size * size];
    let w = img.width as usize;
    let h = img.height as usize;
    for gy in 0..size {
        let y0 = gy * h / size;
        let y1 = ((gy + 1) * h / size).max(y0 + 1).min(h);
        for gx in 0..size {
            let x0 = gx * w / size;
            let x1 = ((gx + 1) * w / size).max(x0 + 1).min(w);
            let mut sum = 0.0f64;
            let mut count = 0usize;
            for y in y0..y1 {
                for x in x0..x1 {
                    let off = (y * w + x) * 4;
                    if let Some(px) = img.rgba.get(off..off + 4) {
                        sum += 0.299 * f64::from(px[0]) + 0.587 * f64::from(px[1]) + 0.114 * f64::from(px[2]);
                        count += 1;
                    }
                }
            }
            out[gy * size + gx] = if count > 0 { sum / count as f64 } else { 0.0 };
        }
    }
    out
}

fn frame_similarity(base: &RgbaImage, cand: &RgbaImage) -> f64 {
    let b = downsample_luma(base, GRID_SIZE);
    let c = downsample_luma(cand, GRID_SIZE);
    let n = b.len() as f64;
    let mut mae = 0.0f64;
    let mut edge_sim = 0.0f64;
    let mut edges = 0usize;
    for i in 0..b.len() {
        mae += (b[i] - c[i]).abs();
    }
    let pixel_score = ((255.0 - (mae / n)) / 255.0).clamp(0.0, 1.0) * 100.0;

    for y in 0..(GRID_SIZE - 1) {
        for x in 0..(GRID_SIZE - 1) {
            let idx = y * GRID_SIZE + x;
            let bg = (b[idx + 1] - b[idx]).abs() + (b[idx + GRID_SIZE] - b[idx]).abs();
            let cg = (c[idx + 1] - c[idx]).abs() + (c[idx + GRID_SIZE] - c[idx]).abs();
            edge_sim += 1.0 - ((bg - cg).abs() / 510.0).clamp(0.0, 1.0);
            edges += 1;
        }
    }
    let grad_score = if edges > 0 { (edge_sim / edges as f64) * 100.0 } else { pixel_score };
    round2((pixel_score * 0.6) + (grad_score * 0.4))
}

fn compare_frame(frame: &FramePairSpec, default_threshold: f64) -> CaseResult {
    let start = Instant::now();
    let id = format!("frame-{}", frame.label.to_ascii_lowercase().replace(' ', "-"));
    let title = format!("Frame {} ({}x{})", frame.label, frame.width, frame.height);
    let threshold = frame.min_similarity.unwrap_or(default_threshold).clamp(0.0, 100.0);

    let (Some(base_p), Some(cand_p)) = (&frame.baseline_image_path, &frame.candidate_image_path) else {
        return CaseResult {
            id,
            title,
            surface: VerifierSurface::DesktopA11y,
            outcome: CaseOutcome::Partial,
            score: None,
            duration_ms: start.elapsed().as_millis() as u64,
            diffs: Vec::new(),
            limitations: vec!["Frame pair missing baseline or candidate image path.".into()],
            backing_clause_id: None,
        };
    };
    if !base_p.is_file() || !cand_p.is_file() {
        return CaseResult {
            id,
            title,
            surface: VerifierSurface::DesktopA11y,
            outcome: CaseOutcome::Partial,
            score: None,
            duration_ms: start.elapsed().as_millis() as u64,
            diffs: Vec::new(),
            limitations: vec![format!("Frame image missing on disk (baseline_exists={}, candidate_exists={}).", base_p.is_file(), cand_p.is_file())],
            backing_clause_id: None,
        };
    }

    let (base, cand) = match (decode_image(base_p), decode_image(cand_p)) {
        (Ok(b), Ok(c)) => (b, c),
        (Err(e), _) | (_, Err(e)) => {
            return CaseResult {
                id,
                title,
                surface: VerifierSurface::DesktopA11y,
                outcome: CaseOutcome::Failed,
                score: Some(0.0),
                duration_ms: start.elapsed().as_millis() as u64,
                diffs: vec![FieldDiff::new("frame", "decode_error", "valid PNG/JPEG/WebP/GIF", e)],
                limitations: Vec::new(),
                backing_clause_id: None,
            };
        }
    };

    if is_blank(&cand) {
        return CaseResult {
            id,
            title,
            surface: VerifierSurface::DesktopA11y,
            outcome: CaseOutcome::Failed,
            score: Some(0.0),
            duration_ms: start.elapsed().as_millis() as u64,
            diffs: vec![FieldDiff::new("frame", "blank_frame", "rendered content", "candidate frame is blank (single solid color)")],
            limitations: Vec::new(),
            backing_clause_id: None,
        };
    }

    let sim = frame_similarity(&base, &cand);
    let mut diffs = Vec::new();
    if sim < threshold {
        push_diff(&mut diffs, FieldDiff::new("frame.similarity", "visual_mismatch", format!(">= {threshold:.1}%"), format!("{sim:.2}%")));
    }
    CaseResult {
        id,
        title,
        surface: VerifierSurface::DesktopA11y,
        outcome: if diffs.is_empty() { CaseOutcome::Passed } else { CaseOutcome::Failed },
        score: Some(sim),
        duration_ms: start.elapsed().as_millis() as u64,
        diffs,
        limitations: Vec::new(),
        backing_clause_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VerificationGrade;
    use serde_json::json;

    fn write_png(path: &Path, w: u32, h: u32, paint: impl Fn(u32, u32) -> [u8; 4]) {
        let mut data = Vec::with_capacity((w * h * 4) as usize);
        for y in 0..h {
            for x in 0..w {
                data.extend_from_slice(&paint(x, y));
            }
        }
        let file = std::fs::File::create(path).unwrap();
        let mut enc = png::Encoder::new(file, w, h);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().unwrap();
        writer.write_image_data(&data).unwrap();
    }

    #[test]
    fn canonicalizes_cross_platform_roles_and_verifies_walkthrough_and_frames() {
        let tmp = tempfile::tempdir().unwrap();
        let base_png = tmp.path().join("base.png");
        let cand_png = tmp.path().join("cand.png");
        let blank_png = tmp.path().join("blank.png");
        write_png(&base_png, 64, 64, |x, y| if x < 32 { [40, 80, 200, 255] } else { [240, y as u8 * 3, 240, 255] });
        write_png(&cand_png, 64, 64, |x, y| if x < 32 { [42, 82, 198, 255] } else { [238, y as u8 * 3, 238, 255] });
        write_png(&blank_png, 64, 64, |_, _| [255, 255, 255, 255]);

        let base_tree = json!({
            "nodes": [
                {"depth": 0, "role": "AXWindow", "title": "Main"},
                {"depth": 1, "role": "AXButton", "title": "Save", "enabled": true},
                {"depth": 1, "role": "AXTextField", "identifier": "name", "value": "alice"}
            ]
        });
        let cand_tree = json!({
            "nodes": [
                {"depth": 0, "role": "Window", "title": "Main"},
                {"depth": 1, "role": "ControlType.Button", "title": "Save", "enabled": true},
                {"depth": 1, "role": "Edit", "identifier": "name", "value": "alice"}
            ]
        });

        let report = verify_desktop_a11y(&DesktopVerifyRequest {
            baseline_tree: Some(base_tree.clone()),
            candidate_tree: Some(cand_tree.clone()),
            walkthrough_steps: vec![WalkthroughStepCheck {
                step_id: "s1".into(),
                action: "press".into(),
                target_element: "Save".into(),
                expected_dispatched: true,
                baseline_after_tree: Some(base_tree),
                candidate_after_tree: Some(cand_tree),
            }],
            frames: vec![FramePairSpec {
                label: "desktop".into(),
                width: 64,
                height: 64,
                baseline_image_path: Some(base_png.clone()),
                candidate_image_path: Some(cand_png),
                min_similarity: Some(90.0),
            }],
            ..Default::default()
        });
        assert_eq!(report.grade, VerificationGrade::VerifiedPass);
        assert_eq!(report.cases_passed, 3);

        // Blank frame must fail outright.
        let blank_rep = verify_desktop_a11y(&DesktopVerifyRequest {
            frames: vec![FramePairSpec {
                label: "blank".into(),
                width: 64,
                height: 64,
                baseline_image_path: Some(base_png),
                candidate_image_path: Some(blank_png),
                min_similarity: Some(50.0),
            }],
            ..Default::default()
        });
        assert_eq!(blank_rep.grade, VerificationGrade::VerifiedFail);
        assert_eq!(blank_rep.cases[0].diffs[0].kind, "blank_frame");

        // Missing candidate image grades honestly as Partial (or Unverified when alone).
        let partial_rep = verify_desktop_a11y(&DesktopVerifyRequest {
            baseline_tree: Some(json!({"nodes": [{"depth": 0, "role": "Button", "title": "OK"}]})),
            candidate_tree: Some(json!({"nodes": [{"depth": 0, "role": "AXButton", "title": "OK"}]})),
            frames: vec![FramePairSpec {
                label: "missing".into(),
                width: 64,
                height: 64,
                baseline_image_path: None,
                candidate_image_path: None,
                min_similarity: None,
            }],
            ..Default::default()
        });
        assert_eq!(partial_rep.grade, VerificationGrade::Partial);
    }
}
