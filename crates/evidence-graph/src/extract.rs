//! Cross-layer fact extractors turning BreakItDown `Evidence` and `Unknown` records into
//! deterministic typed nodes, evidence-backed edges, and unresolved references.

use crate::{EdgeKind, GraphBuilder, GraphConfidence, GraphLocation, NodeKind, truncate_str};
use breakitdown_evidence::{Evidence, Unknown};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Hard cap per array facet inside a single `Evidence` record to bound memory and runtime.
const MAX_ITEMS_PER_FACET: usize = 1_024;

/// Normalize an HTTP method and URL/path into `(canonical_key, display_label)`.
///
/// Template segments (`{id}`, `:id`) and numeric/UUID-like segments collapse to `{}` in the
/// canonical key so OpenAPI operations, JS `fetch()` calls, and HAR requests converge on the same
/// `Endpoint` node ID.
pub fn normalize_http_endpoint(method: &str, raw_url_or_path: &str) -> (String, String) {
    let m = method.trim().to_ascii_uppercase();
    let method_norm = if m.is_empty() { "GET" } else { m.as_str() };
    let path_only = extract_url_path(raw_url_or_path);
    let mut display_segs = Vec::new();
    let mut key_segs = Vec::new();
    for seg in path_only.split('/').filter(|s| !s.is_empty()) {
        display_segs.push(seg);
        if is_dynamic_segment(seg) {
            key_segs.push("{}");
        } else {
            key_segs.push(seg);
        }
    }
    let display_path = format!("/{}", display_segs.join("/"));
    let key_path = format!("/{}", key_segs.join("/"));
    let key = format!("endpoint:http:{method_norm}:{key_path}");
    let label = format!("{method_norm} {display_path}");
    (truncate_str(&key, 512), truncate_str(&label, 256))
}

fn extract_url_path(raw: &str) -> &str {
    let trimmed = raw.trim();
    let without_scheme = if let Some(rest) = trimmed.strip_prefix("https://").or_else(|| trimmed.strip_prefix("http://")) {
        rest.find('/').and_then(|i| rest.get(i..)).unwrap_or("/")
    } else if let Some(rest) = trimmed.strip_prefix("wss://").or_else(|| trimmed.strip_prefix("ws://")) {
        rest.find('/').and_then(|i| rest.get(i..)).unwrap_or("/")
    } else {
        trimmed
    };
    let no_frag = without_scheme.split('#').next().unwrap_or(without_scheme);
    no_frag.split('?').next().unwrap_or(no_frag)
}

fn is_dynamic_segment(seg: &str) -> bool {
    if (seg.starts_with('{') && seg.ends_with('}')) || (seg.starts_with(':') && seg.len() > 1) {
        return true;
    }
    if seg.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    // UUID v4-like (8-4-4-4-12 hex/dash) or long hex IDs (>= 16 hex chars).
    let hex_count = seg.bytes().filter(u8::is_ascii_hexdigit).count();
    let only_hex_dash = seg.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    (seg.len() == 36 && only_hex_dash && seg.bytes().filter(|b| *b == b'-').count() == 4) || (seg.len() >= 16 && hex_count == seg.len())
}

fn slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    for ch in raw.chars().take(128) {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/' | ':' | '#') {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    out.trim_matches('_').to_string()
}

fn attr_str(key: &str, val: &str) -> (String, Value) {
    (key.to_string(), Value::String(truncate_str(val, 256)))
}

fn loc_list(ev: &Evidence) -> Vec<GraphLocation> {
    ev.locations.iter().take(16).map(GraphLocation::from).collect()
}

fn single_loc(kind: &str, value: &str, label: Option<&str>) -> Vec<GraphLocation> {
    let mut l = GraphLocation::new(kind, truncate_str(value, 256));
    if let Some(lbl) = label {
        l = l.with_label(truncate_str(lbl, 128));
    }
    vec![l]
}

fn capability_family_for_import(name: &str) -> Option<&'static str> {
    let l = name.to_ascii_lowercase();
    if l.contains("socket") || l.contains("connect") || l.contains("winhttp") || l.contains("curl") || l.contains("getaddrinfo") || l.contains("inet_") {
        Some("network")
    } else if l.contains("createfile") || l.contains("writefile") || l.contains("readfile") || l.contains("fopen") || l.contains("unlink") {
        Some("filesystem")
    } else if l.contains("createprocess") || l.contains("execve") || l.contains("posix_spawn") || l.contains("shellexecute") || l.contains("system") {
        Some("process")
    } else if l.contains("crypt") || l.contains("bcrypt") || l.contains("evp_") || l.contains("ssl_") {
        Some("crypto")
    } else if l.contains("regopen") || l.contains("regset") || l.contains("regquery") {
        Some("registry")
    } else if l.contains("sqlite3_") {
        Some("sqlite")
    } else {
        None
    }
}

/// Extract typed nodes, edges, and unresolved references from one [`Evidence`] record.
pub fn extract_evidence(b: &mut GraphBuilder, ev: &Evidence) {
    let conf = GraphConfidence::from(ev.confidence);
    let taint = ev.carries_target_content;
    let eid = ev.id.as_str();
    let sha = ev.subject.sha256.as_deref();
    let locs = loc_list(ev);

    let subj_key = match sha {
        Some(s) if !s.is_empty() => format!("artifact:sha256:{}", s.to_ascii_lowercase()),
        _ => {
            let name_or_op = ev.subject.name.as_deref().unwrap_or(ev.operation.as_str());
            format!("artifact:{}:{}", slug(&ev.subject.kind), slug(name_or_op))
        }
    };
    let subj_label = ev.subject.name.as_deref().unwrap_or(ev.subject.kind.as_str());
    let mut subj_attrs = BTreeMap::new();
    subj_attrs.insert("subject_kind".into(), Value::String(ev.subject.kind.clone()));
    subj_attrs.insert("engine".into(), Value::String(ev.environment.engine.clone()));
    let subj_id = b.upsert_node(NodeKind::Artifact, &subj_key, subj_label, "artifact", conf, eid, sha, &locs, subj_attrs, taint);

    let op = ev.operation.as_str();
    let res = &ev.result;
    let mut specialized = false;

    match op {
        "web_site_capture" | "web_page_states_capture" | "web_page_show" | "runtime_ui_read" | "native_window_capture" => {
            extract_ui_capture(b, &subj_id, res, conf, eid, sha, &locs, taint);
            specialized = true;
        }
        "js_app_map" | "app_feature_follow" | "js_function_explain" => {
            extract_js_app_graph(b, &subj_id, res, conf, eid, sha, taint);
            specialized = true;
        }
        "api_contract_show" | "web_openapi_infer" | "web_har_show" => {
            extract_api_contract(b, &subj_id, op, res, conf, eid, sha, taint);
            specialized = true;
        }
        "db_sqlite_show" => {
            extract_sqlite(b, &subj_id, res, conf, eid, sha, taint);
            specialized = true;
        }
        "native_functions_list" | "native_function_study" | "native_call_graph_show" | "native_imports_list" | "native_exports_list" => {
            extract_native(b, &subj_id, res, conf, eid, sha, taint);
            specialized = true;
        }
        "native_hardening_show"
        | "runtime_bundle_show"
        | "mobile_apk_signing_show"
        | "android_manifest_show"
        | "firmware_devicetree_show"
        | "firmware_uefi_show"
        | "firmware_container_show"
        | "security_release_audit" => {
            extract_capability_and_security(b, &subj_id, op, res, conf, eid, sha, taint);
            specialized = true;
        }
        _ => {}
    }

    if !specialized {
        extract_generic_or_rea(b, &subj_id, res, conf, eid, sha, &locs, taint);
    }
}

/// Extract an [`Unknown`] node and connect it to any graph node backed by its evidence lists.
pub fn extract_unknown(b: &mut GraphBuilder, u: &Unknown) {
    let key = format!("unknown:{}", u.id);
    let mut attrs = BTreeMap::new();
    attrs.insert("unknown_id".into(), Value::String(u.id.clone()));
    attrs.insert("domain".into(), Value::String(u.domain.clone()));
    attrs.insert("severity".into(), json!(u.severity));
    attrs.insert("status".into(), json!(u.status));
    attrs.insert("revision".into(), json!(u.revision));
    if let Some(res) = &u.resolution {
        attrs.insert("resolution".into(), Value::String(truncate_str(res, 256)));
    }
    let unk_id = b.upsert_node(NodeKind::Unknown, &key, &u.question, "epistemic", GraphConfidence::Inferred, &u.id, None, &[], attrs, false);

    for ref_eid in u.evidence_for.iter().chain(u.evidence_against.iter()) {
        for target in b.nodes_for_evidence(ref_eid) {
            if target != unk_id {
                b.upsert_edge(&unk_id, &target, EdgeKind::DependsOn, GraphConfidence::Inferred, &u.id, &[], false);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_ui_capture(
    b: &mut GraphBuilder,
    subj_id: &str,
    res: &Value,
    conf: GraphConfidence,
    eid: &str,
    sha: Option<&str>,
    locs: &[GraphLocation],
    taint: bool,
) {
    let mut page_node = None;
    if let Some(url) = res.get("url").and_then(Value::as_str) {
        let path = extract_url_path(url);
        let key = format!("ui:route:{path}");
        let lbl = res.get("title").and_then(Value::as_str).filter(|t| !t.is_empty()).unwrap_or(path);
        let mut attrs = BTreeMap::new();
        attrs.insert(attr_str("url", url).0, attr_str("url", url).1);
        let uid = b.upsert_node(NodeKind::UiState, &key, lbl, "ui", conf, eid, sha, locs, attrs, taint);
        b.upsert_edge(subj_id, &uid, EdgeKind::RendersState, conf, eid, locs, taint);
        page_node = Some(uid);
    }

    for arr_key in ["routes", "states", "controls"] {
        if let Some(items) = res.get(arr_key).and_then(Value::as_array) {
            for item in items.iter().take(MAX_ITEMS_PER_FACET) {
                let (key, label, url_after) = if let Some(s) = item.as_str() {
                    (format!("ui:{arr_key}:{}", slug(s)), s.to_string(), None)
                } else if let Some(obj) = item.as_object() {
                    let lbl = obj
                        .get("label")
                        .or_else(|| obj.get("name"))
                        .or_else(|| obj.get("title"))
                        .or_else(|| obj.get("path"))
                        .or_else(|| obj.get("route"))
                        .and_then(Value::as_str)
                        .unwrap_or("state");
                    let k = if arr_key == "routes" { format!("ui:route:{}", extract_url_path(lbl)) } else { format!("ui:{arr_key}:{}", slug(lbl)) };
                    let after = obj.get("url_after").or_else(|| obj.get("url")).and_then(Value::as_str);
                    (k, lbl.to_string(), after)
                } else {
                    continue;
                };
                let mut attrs = BTreeMap::new();
                attrs.insert("facet".into(), Value::String(arr_key.into()));
                let st_id = b.upsert_node(NodeKind::UiState, &key, &label, "ui", conf, eid, sha, &[], attrs, taint);
                let parent = page_node.as_deref().unwrap_or(subj_id);
                b.upsert_edge(parent, &st_id, EdgeKind::RendersState, conf, eid, &[], taint);

                if let Some(after) = url_after {
                    let (ep_key, ep_lbl) = normalize_http_endpoint("GET", after);
                    let ep_id = b.upsert_node(NodeKind::Endpoint, &ep_key, &ep_lbl, "network", conf, eid, sha, &[], BTreeMap::new(), taint);
                    b.upsert_edge(&st_id, &ep_id, EdgeKind::TriggersRequest, conf, eid, &[], taint);
                }
                if let Some(obj) = item.as_object() {
                    for req_key in ["requests", "endpoints"] {
                        if let Some(reqs) = obj.get(req_key).and_then(Value::as_array) {
                            for rq in reqs.iter().take(64) {
                                let method = rq.get("method").and_then(Value::as_str).unwrap_or("GET");
                                if let Some(u) = rq.get("url").or_else(|| rq.get("path")).and_then(Value::as_str).or_else(|| rq.as_str()) {
                                    let (ep_key, ep_lbl) = normalize_http_endpoint(method, u);
                                    let ep_id = b.upsert_node(NodeKind::Endpoint, &ep_key, &ep_lbl, "network", conf, eid, sha, &[], BTreeMap::new(), taint);
                                    b.upsert_edge(&st_id, &ep_id, EdgeKind::TriggersRequest, conf, eid, &[], taint);
                                }
                            }
                        }
                    }
                    if let Some(act) = obj.get("action").and_then(Value::as_str) {
                        let sym_id =
                            b.upsert_node(NodeKind::Symbol, &format!("symbol:ui:action:{}", slug(act)), act, "js", conf, eid, sha, &[], BTreeMap::new(), taint);
                        b.upsert_edge(&st_id, &sym_id, EdgeKind::Calls, conf, eid, &[], taint);
                    }
                }
            }
        }
    }
}

fn extract_js_app_graph(b: &mut GraphBuilder, subj_id: &str, res: &Value, conf: GraphConfidence, eid: &str, sha: Option<&str>, taint: bool) {
    let root = res.get("graph").filter(|v| v.is_object()).unwrap_or(res);
    let mut first_module: Option<String> = None;

    if let Some(mods) = root.get("modules").and_then(Value::as_array) {
        for m in mods.iter().take(MAX_ITEMS_PER_FACET) {
            let Some(path) = m.get("path").and_then(Value::as_str) else { continue };
            let m_id = b.upsert_node(NodeKind::Symbol, &format!("symbol:js:module:{path}"), path, "js", conf, eid, sha, &[], BTreeMap::new(), taint);
            if first_module.is_none() {
                first_module = Some(m_id.clone());
            }
            b.upsert_edge(subj_id, &m_id, EdgeKind::DependsOn, conf, eid, &[], taint);
            if let Some(fns) = m.get("functions").and_then(Value::as_array) {
                for f in fns.iter().take(64) {
                    let Some(fname) = f.as_str().or_else(|| f.get("name").and_then(Value::as_str)) else { continue };
                    let f_id = b.upsert_node(
                        NodeKind::Symbol,
                        &format!("symbol:js:fn:{path}#{fname}"),
                        &format!("{path}::{fname}"),
                        "js",
                        conf,
                        eid,
                        sha,
                        &[],
                        BTreeMap::new(),
                        taint,
                    );
                    b.upsert_edge(&m_id, &f_id, EdgeKind::DependsOn, conf, eid, &[], taint);
                }
            }
        }
    }

    if let Some(routes) = root.get("routes").and_then(Value::as_array) {
        for r in routes.iter().take(MAX_ITEMS_PER_FACET) {
            let path = r.as_str().or_else(|| r.get("path").or_else(|| r.get("route")).and_then(Value::as_str));
            let Some(path) = path else { continue };
            let norm = extract_url_path(path);
            let ui_id = b.upsert_node(NodeKind::UiState, &format!("ui:route:{norm}"), norm, "ui", conf, eid, sha, &[], BTreeMap::new(), taint);
            let owner = r
                .get("module")
                .and_then(Value::as_str)
                .map(|m| b.upsert_node(NodeKind::Symbol, &format!("symbol:js:module:{m}"), m, "js", conf, eid, sha, &[], BTreeMap::new(), taint))
                .or_else(|| first_module.clone());
            if let Some(ref mid) = owner {
                b.upsert_edge(mid, &ui_id, EdgeKind::RendersState, conf, eid, &[], taint);
                b.upsert_edge(&ui_id, mid, EdgeKind::Calls, conf, eid, &[], taint);
            } else {
                b.upsert_edge(subj_id, &ui_id, EdgeKind::RendersState, conf, eid, &[], taint);
            }
        }
    }

    if let Some(ipcs) = root.get("ipc").and_then(Value::as_array) {
        for ipc in ipcs.iter().take(MAX_ITEMS_PER_FACET) {
            let Some(ch) = ipc.get("channel").and_then(Value::as_str) else { continue };
            let ep_id =
                b.upsert_node(NodeKind::Endpoint, &format!("endpoint:ipc:{ch}"), &format!("ipc:{ch}"), "ipc", conf, eid, sha, &[], BTreeMap::new(), taint);

            for inv_key in ["invokers", "senders"] {
                if let Some(sites) = ipc.get(inv_key).and_then(Value::as_array) {
                    for s in sites.iter().take(64) {
                        if let Some(m) = s.get("module").and_then(Value::as_str) {
                            let line = s
                                .get("line")
                                .and_then(Value::as_u64)
                                .map(|l| single_loc("line", &format!("{m}:{l}"), s.get("method").and_then(Value::as_str)))
                                .unwrap_or_default();
                            let m_id =
                                b.upsert_node(NodeKind::Symbol, &format!("symbol:js:module:{m}"), m, "js", conf, eid, sha, &line, BTreeMap::new(), taint);
                            b.upsert_edge(&m_id, &ep_id, EdgeKind::TriggersRequest, conf, eid, &line, taint);
                        }
                    }
                }
            }
            for h_key in ["handlers", "main_listeners"] {
                if let Some(sites) = ipc.get(h_key).and_then(Value::as_array) {
                    for s in sites.iter().take(64) {
                        if let Some(m) = s.get("module").and_then(Value::as_str) {
                            let line = s
                                .get("line")
                                .and_then(Value::as_u64)
                                .map(|l| single_loc("line", &format!("{m}:{l}"), s.get("method").and_then(Value::as_str)))
                                .unwrap_or_default();
                            let m_id =
                                b.upsert_node(NodeKind::Symbol, &format!("symbol:js:module:{m}"), m, "js", conf, eid, sha, &line, BTreeMap::new(), taint);
                            b.upsert_edge(&ep_id, &m_id, EdgeKind::Calls, conf, eid, &line, taint);
                            b.upsert_edge(&m_id, &ep_id, EdgeKind::ExposesEndpoint, conf, eid, &line, taint);
                        }
                    }
                }
            }
            if ipc.get("paired").and_then(Value::as_bool) == Some(false) {
                b.upsert_unresolved(&ep_id, "unpaired_ipc_channel", ch, "ipc", &format!("IPC channel '{ch}' has only one side observed."), eid, &[], taint);
            }
        }
    }

    for ep_key_name in ["endpoints", "api_operations"] {
        if let Some(eps) = root.get(ep_key_name).and_then(Value::as_array) {
            for ep in eps.iter().take(MAX_ITEMS_PER_FACET) {
                let raw = ep.get("url").or_else(|| ep.get("path")).or_else(|| ep.get("name")).and_then(Value::as_str).or_else(|| ep.as_str());
                let Some(raw) = raw else { continue };
                let method = ep.get("method").and_then(Value::as_str).unwrap_or("GET");
                let (key, label) = normalize_http_endpoint(method, raw);
                let ep_conf = if ep_key_name == "api_operations" { GraphConfidence::Inferred } else { conf };
                let ep_id = b.upsert_node(NodeKind::Endpoint, &key, &label, "network", ep_conf, eid, sha, &[], BTreeMap::new(), taint);
                let caller = ep
                    .get("module")
                    .and_then(Value::as_str)
                    .map(|m| b.upsert_node(NodeKind::Symbol, &format!("symbol:js:module:{m}"), m, "js", conf, eid, sha, &[], BTreeMap::new(), taint))
                    .or_else(|| first_module.clone());
                b.upsert_edge(caller.as_deref().unwrap_or(subj_id), &ep_id, EdgeKind::TriggersRequest, ep_conf, eid, &[], taint);
            }
        }
    }

    if let Some(st) = root.get("storage").and_then(Value::as_array) {
        for s in st.iter().take(MAX_ITEMS_PER_FACET) {
            let kind = s.get("kind").and_then(Value::as_str).unwrap_or("store");
            let skey = s.get("key").or_else(|| s.get("name")).and_then(Value::as_str).unwrap_or("default");
            let ds_id = b.upsert_node(
                NodeKind::DataSchema,
                &format!("schema:storage:{}:{}", slug(kind), slug(skey)),
                &format!("{kind}:{skey}"),
                "storage",
                conf,
                eid,
                sha,
                &[],
                BTreeMap::new(),
                taint,
            );
            let owner = s
                .get("module")
                .and_then(Value::as_str)
                .map(|m| b.upsert_node(NodeKind::Symbol, &format!("symbol:js:module:{m}"), m, "js", conf, eid, sha, &[], BTreeMap::new(), taint))
                .or_else(|| first_module.clone());
            b.upsert_edge(owner.as_deref().unwrap_or(subj_id), &ds_id, EdgeKind::ReadsSchema, conf, eid, &[], taint);
        }
    }

    if let Some(nms) = root.get("native_modules").and_then(Value::as_array) {
        for nm in nms.iter().take(MAX_ITEMS_PER_FACET) {
            let Some(name) = nm.as_str().or_else(|| nm.get("name").and_then(Value::as_str)) else { continue };
            let art_id = b.upsert_node(
                NodeKind::Artifact,
                &format!("artifact:native_addon:{}", slug(name)),
                name,
                "native",
                conf,
                eid,
                sha,
                &[],
                BTreeMap::new(),
                taint,
            );
            b.upsert_edge(first_module.as_deref().unwrap_or(subj_id), &art_id, EdgeKind::DependsOn, conf, eid, &[], taint);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_api_contract(b: &mut GraphBuilder, subj_id: &str, op: &str, res: &Value, conf: GraphConfidence, eid: &str, sha: Option<&str>, taint: bool) {
    let rep = res.get("report").filter(|v| v.is_object()).unwrap_or(res);

    // Component schemas (OpenAPI / JSON Schema)
    let mut schema_nodes: Vec<(String, String)> = Vec::new();
    if let Some(schemas) = rep.get("schemas").and_then(Value::as_array) {
        for s in schemas.iter().take(MAX_ITEMS_PER_FACET) {
            let Some(name) = s.get("name").and_then(Value::as_str).or_else(|| s.as_str()) else { continue };
            let mut attrs = BTreeMap::new();
            attrs.insert("source".into(), Value::String(op.into()));
            let ds_id =
                b.upsert_node(NodeKind::DataSchema, &format!("schema:data:{}", name.to_ascii_lowercase()), name, "api", conf, eid, sha, &[], attrs, taint);
            schema_nodes.push((name.to_ascii_lowercase(), ds_id));
        }
    }

    // OpenAPI / HAR operations & endpoints
    for arr_key in ["operations", "endpoints", "requests"] {
        if let Some(ops) = rep.get(arr_key).and_then(Value::as_array) {
            for item in ops.iter().take(MAX_ITEMS_PER_FACET) {
                let raw_path = item.get("path").or_else(|| item.get("url")).or_else(|| item.get("channel")).and_then(Value::as_str);
                let Some(raw_path) = raw_path else { continue };
                let method = item.get("method").or_else(|| item.get("action")).and_then(Value::as_str).unwrap_or("GET");
                let (ep_key, ep_label) = if op == "api_contract_show" && rep.get("asyncapi").is_some() {
                    (format!("endpoint:async:{}", slug(raw_path)), format!("{method} {raw_path}"))
                } else {
                    normalize_http_endpoint(method, raw_path)
                };
                let locs = item.get("source_pointer").and_then(Value::as_str).map(|p| single_loc("json_pointer", p, None)).unwrap_or_default();
                let mut attrs = BTreeMap::new();
                if let Some(did) = item.get("declared_id").and_then(Value::as_str) {
                    attrs.insert(attr_str("declared_id", did).0, attr_str("declared_id", did).1);
                }
                let ep_id = b.upsert_node(NodeKind::Endpoint, &ep_key, &ep_label, "api", conf, eid, sha, &locs, attrs, taint);
                if op == "web_har_show" {
                    b.upsert_edge(subj_id, &ep_id, EdgeKind::TriggersRequest, conf, eid, &locs, taint);
                } else {
                    b.upsert_edge(subj_id, &ep_id, EdgeKind::ExposesEndpoint, conf, eid, &locs, taint);
                }
                if let Some(did) = item.get("declared_id").and_then(Value::as_str)
                    && !did.is_empty()
                {
                    let sym_id =
                        b.upsert_node(NodeKind::Symbol, &format!("symbol:api:op:{}", slug(did)), did, "api", conf, eid, sha, &locs, BTreeMap::new(), taint);
                    b.upsert_edge(&ep_id, &sym_id, EdgeKind::Calls, conf, eid, &locs, taint);
                    b.upsert_edge(&sym_id, &ep_id, EdgeKind::ExposesEndpoint, conf, eid, &locs, taint);
                }
                // Connect matching component schemas deterministically.
                let match_hay =
                    format!("{} {}", raw_path.to_ascii_lowercase(), item.get("declared_id").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase());
                let has_body = item.get("has_request_body").and_then(Value::as_bool).unwrap_or(false);
                for (sname, sid) in &schema_nodes {
                    if sname.len() >= 3 && match_hay.contains(sname.as_str()) {
                        let ek = if has_body { EdgeKind::ValidatesInput } else { EdgeKind::ReadsSchema };
                        b.upsert_edge(&ep_id, sid, ek, GraphConfidence::Derived, eid, &locs, taint);
                    }
                }
            }
        }
    }

    // AsyncAPI channels
    if let Some(chans) = rep.get("channels").and_then(Value::as_array) {
        for ch in chans.iter().take(MAX_ITEMS_PER_FACET) {
            let Some(name) = ch.get("name").or_else(|| ch.get("address")).and_then(Value::as_str) else { continue };
            let ep_id = b.upsert_node(NodeKind::Endpoint, &format!("endpoint:async:{}", slug(name)), name, "api", conf, eid, sha, &[], BTreeMap::new(), taint);
            b.upsert_edge(subj_id, &ep_id, EdgeKind::ExposesEndpoint, conf, eid, &[], taint);
        }
    }

    // GraphQL types & root fields
    if let Some(types) = rep.get("types").and_then(Value::as_array) {
        let q_root = rep.get("model_roots").and_then(|r| r.get("query")).and_then(Value::as_str).unwrap_or("Query");
        let m_root = rep.get("model_roots").and_then(|r| r.get("mutation")).and_then(Value::as_str).unwrap_or("Mutation");
        for t in types.iter().take(MAX_ITEMS_PER_FACET) {
            let Some(tname) = t.get("name").and_then(Value::as_str) else { continue };
            let ds_id = b.upsert_node(
                NodeKind::DataSchema,
                &format!("schema:graphql:{}", tname.to_ascii_lowercase()),
                tname,
                "api",
                conf,
                eid,
                sha,
                &[],
                BTreeMap::new(),
                taint,
            );
            if tname == q_root || tname == m_root {
                if let Some(fields) = t.get("fields").and_then(Value::as_array) {
                    for f in fields.iter().take(128) {
                        if let Some(fname) = f.get("name").and_then(Value::as_str).or_else(|| f.as_str()) {
                            let ep_id = b.upsert_node(
                                NodeKind::Endpoint,
                                &format!("endpoint:graphql:{tname}.{fname}"),
                                &format!("graphql {tname}.{fname}"),
                                "api",
                                conf,
                                eid,
                                sha,
                                &[],
                                BTreeMap::new(),
                                taint,
                            );
                            b.upsert_edge(subj_id, &ep_id, EdgeKind::ExposesEndpoint, conf, eid, &[], taint);
                            b.upsert_edge(&ep_id, &ds_id, EdgeKind::ReadsSchema, conf, eid, &[], taint);
                        }
                    }
                }
            } else {
                b.upsert_edge(subj_id, &ds_id, EdgeKind::ReadsSchema, conf, eid, &[], taint);
            }
        }
    }

    // JSON Schema root title + $defs + external refs
    if let Some(title) = rep.get("title").and_then(Value::as_str)
        && rep.get("$schema").is_some()
    {
        let root_id = b.upsert_node(
            NodeKind::DataSchema,
            &format!("schema:data:{}", title.to_ascii_lowercase()),
            title,
            "api",
            conf,
            eid,
            sha,
            &[],
            BTreeMap::new(),
            taint,
        );
        b.upsert_edge(subj_id, &root_id, EdgeKind::ReadsSchema, conf, eid, &[], taint);
        if let Some(refs) = rep.get("refs").and_then(Value::as_array) {
            for r in refs.iter().take(MAX_ITEMS_PER_FACET) {
                if r.get("external").and_then(Value::as_bool) == Some(true)
                    && let Some(target) = r.get("target").or_else(|| r.get("ref")).and_then(Value::as_str)
                {
                    b.upsert_unresolved(
                        &root_id,
                        "unresolved_schema_ref",
                        target,
                        "api",
                        "External JSON Schema $ref was not resolved locally.",
                        eid,
                        &[],
                        taint,
                    );
                }
            }
        }
    }

    // Protobuf / gRPC services & messages
    if let Some(svcs) = rep.get("services").and_then(Value::as_array) {
        for svc in svcs.iter().take(MAX_ITEMS_PER_FACET) {
            let sname = svc.get("full_name").or_else(|| svc.get("name")).and_then(Value::as_str).unwrap_or("Service");
            if let Some(methods) = svc.get("methods").and_then(Value::as_array) {
                for m in methods.iter().take(256) {
                    let Some(mname) = m.get("name").and_then(Value::as_str) else { continue };
                    let ep_id = b.upsert_node(
                        NodeKind::Endpoint,
                        &format!("endpoint:grpc:{sname}/{mname}"),
                        &format!("gRPC {sname}/{mname}"),
                        "api",
                        conf,
                        eid,
                        sha,
                        &[],
                        BTreeMap::new(),
                        taint,
                    );
                    b.upsert_edge(subj_id, &ep_id, EdgeKind::ExposesEndpoint, conf, eid, &[], taint);
                    if let Some(inp) = m.get("input_type").and_then(Value::as_str) {
                        let in_id = b.upsert_node(
                            NodeKind::DataSchema,
                            &format!("schema:data:{}", inp.trim_start_matches('.').to_ascii_lowercase()),
                            inp,
                            "api",
                            conf,
                            eid,
                            sha,
                            &[],
                            BTreeMap::new(),
                            taint,
                        );
                        b.upsert_edge(&ep_id, &in_id, EdgeKind::ValidatesInput, conf, eid, &[], taint);
                    }
                    if let Some(out) = m.get("output_type").and_then(Value::as_str) {
                        let out_id = b.upsert_node(
                            NodeKind::DataSchema,
                            &format!("schema:data:{}", out.trim_start_matches('.').to_ascii_lowercase()),
                            out,
                            "api",
                            conf,
                            eid,
                            sha,
                            &[],
                            BTreeMap::new(),
                            taint,
                        );
                        b.upsert_edge(&ep_id, &out_id, EdgeKind::ReadsSchema, conf, eid, &[], taint);
                    }
                }
            }
        }
    }

    // OpenAPI unresolved refs
    let mut emitted_ref = false;
    if let Some(unres) = rep.get("unresolved_refs").and_then(Value::as_array) {
        for r in unres.iter().take(64) {
            let hint = r.as_str().or_else(|| r.get("ref").and_then(Value::as_str)).unwrap_or("external $ref");
            b.upsert_unresolved(subj_id, "unresolved_schema_ref", hint, "api", "Contract contains an unresolved $ref.", eid, &[], taint);
            emitted_ref = true;
        }
    }
    if !emitted_ref
        && let Some(cnt) = rep.get("unresolved_ref_count").and_then(Value::as_u64)
        && cnt > 0
    {
        b.upsert_unresolved(
            subj_id,
            "unresolved_schema_ref",
            &format!("{cnt}_external_refs"),
            "api",
            &format!("API contract reported {cnt} unresolved $ref(s)."),
            eid,
            &[],
            taint,
        );
    }
}

fn extract_sqlite(b: &mut GraphBuilder, subj_id: &str, res: &Value, conf: GraphConfidence, eid: &str, sha: Option<&str>, taint: bool) {
    if let Some(tables) = res.get("tables").and_then(Value::as_array) {
        for t in tables.iter().take(MAX_ITEMS_PER_FACET) {
            let Some(name) = t.get("name").and_then(Value::as_str).or_else(|| t.as_str()) else { continue };
            let mut attrs = BTreeMap::new();
            attrs.insert("source".into(), Value::String("sqlite".into()));
            if let Some(cols) = t.get("columns").and_then(Value::as_array) {
                attrs.insert("column_count".into(), json!(cols.len()));
            }
            let ds_id =
                b.upsert_node(NodeKind::DataSchema, &format!("schema:data:{}", name.to_ascii_lowercase()), name, "storage", conf, eid, sha, &[], attrs, taint);
            b.upsert_edge(subj_id, &ds_id, EdgeKind::ReadsSchema, conf, eid, &[], taint);
        }
    }
}

fn extract_native(b: &mut GraphBuilder, subj_id: &str, res: &Value, conf: GraphConfidence, eid: &str, sha: Option<&str>, taint: bool) {
    let upsert_sym = |b: &mut GraphBuilder, name: &str, addr: Option<&str>| -> String {
        let key = addr.map(|a| format!("symbol:native:{a}")).unwrap_or_else(|| format!("symbol:native:{}", slug(name)));
        let locs = addr.map(|a| single_loc("address", a, Some(name))).unwrap_or_default();
        b.upsert_node(NodeKind::Symbol, &key, name, "native", conf, eid, sha, &locs, BTreeMap::new(), taint)
    };

    if let Some(f) = res.get("function").and_then(Value::as_object) {
        let addr = f.get("address").or_else(|| f.get("entry")).and_then(Value::as_str);
        let name = f.get("name").and_then(Value::as_str).or(addr).unwrap_or("function");
        let f_id = upsert_sym(b, name, addr);
        b.upsert_edge(subj_id, &f_id, EdgeKind::DependsOn, conf, eid, &[], taint);

        if let Some(callees) = res.get("callees").and_then(Value::as_array) {
            for c in callees.iter().take(MAX_ITEMS_PER_FACET) {
                let c_addr = c.get("address").or_else(|| c.get("target")).and_then(Value::as_str);
                let c_name = c.get("name").or_else(|| c.get("import")).and_then(Value::as_str).or(c_addr);
                if let Some(cn) = c_name {
                    let cid = upsert_sym(b, cn, c_addr);
                    b.upsert_edge(&f_id, &cid, EdgeKind::Calls, conf, eid, &[], taint);
                }
            }
        }
        if let Some(callers) = res.get("callers").and_then(Value::as_array) {
            for c in callers.iter().take(MAX_ITEMS_PER_FACET) {
                let c_addr = c.get("address").or_else(|| c.get("from")).and_then(Value::as_str);
                let c_name = c.get("name").and_then(Value::as_str).or(c_addr);
                if let Some(cn) = c_name {
                    let cid = upsert_sym(b, cn, c_addr);
                    b.upsert_edge(&cid, &f_id, EdgeKind::Calls, conf, eid, &[], taint);
                }
            }
        }
    }

    if let Some(fns) = res.get("functions").and_then(Value::as_array) {
        for f in fns.iter().take(MAX_ITEMS_PER_FACET) {
            let addr = f.get("address").or_else(|| f.get("entry")).and_then(Value::as_str);
            let name = f.get("name").and_then(Value::as_str).or(addr).unwrap_or("function");
            let f_id = upsert_sym(b, name, addr);
            b.upsert_edge(subj_id, &f_id, EdgeKind::DependsOn, conf, eid, &[], taint);
        }
    }

    if let Some(edges) = res.get("edges").and_then(Value::as_array) {
        for e in edges.iter().take(MAX_ITEMS_PER_FACET) {
            let Some(from_addr) = e.get("from").and_then(Value::as_str) else { continue };
            let from_id = upsert_sym(b, from_addr, Some(from_addr));
            let site_loc = e.get("site").and_then(Value::as_str).map(|s| single_loc("address", s, Some("call_site"))).unwrap_or_default();
            if let Some(to_addr) = e.get("to").and_then(Value::as_str) {
                let to_id = upsert_sym(b, to_addr, Some(to_addr));
                b.upsert_edge(&from_id, &to_id, EdgeKind::Calls, conf, eid, &site_loc, taint);
            } else if let Some(to_imp) = e.get("to_import").and_then(Value::as_str) {
                let to_id = upsert_sym(b, to_imp, None);
                b.upsert_edge(&from_id, &to_id, EdgeKind::Calls, conf, eid, &site_loc, taint);
                if let Some(cap) = capability_family_for_import(to_imp) {
                    let cap_id = b.upsert_node(
                        NodeKind::Capability,
                        &format!("capability:os:{cap}"),
                        cap,
                        "security",
                        GraphConfidence::Derived,
                        eid,
                        sha,
                        &site_loc,
                        BTreeMap::new(),
                        taint,
                    );
                    b.upsert_edge(&to_id, &cap_id, EdgeKind::DependsOn, GraphConfidence::Derived, eid, &site_loc, taint);
                }
            }
        }
    }

    if let Some(unres) = res.get("unresolved_calls").and_then(Value::as_array) {
        for u in unres.iter().take(64) {
            let site = u.get("site").and_then(Value::as_str).unwrap_or("indirect");
            b.upsert_unresolved(
                subj_id,
                "unresolved_indirect_call",
                site,
                "native",
                "Indirect call target could not be resolved statically.",
                eid,
                &single_loc("address", site, None),
                taint,
            );
        }
    }

    if let Some(exports) = res.get("exports").and_then(Value::as_array) {
        for ex in exports.iter().take(MAX_ITEMS_PER_FACET) {
            let Some(name) = ex.get("name").and_then(Value::as_str) else { continue };
            let addr = ex.get("address").and_then(Value::as_str);
            let sym_id = upsert_sym(b, name, addr);
            let ep_id = b.upsert_node(
                NodeKind::Endpoint,
                &format!("endpoint:export:{name}"),
                &format!("export:{name}"),
                "native",
                conf,
                eid,
                sha,
                &[],
                BTreeMap::new(),
                taint,
            );
            b.upsert_edge(subj_id, &ep_id, EdgeKind::ExposesEndpoint, conf, eid, &[], taint);
            b.upsert_edge(&ep_id, &sym_id, EdgeKind::Calls, conf, eid, &[], taint);
        }
    }

    if let Some(libs) = res.get("libraries").and_then(Value::as_array) {
        for lib in libs.iter().take(MAX_ITEMS_PER_FACET) {
            let Some(lname) = lib.as_str().or_else(|| lib.get("name").and_then(Value::as_str)) else { continue };
            let lib_id =
                b.upsert_node(NodeKind::Artifact, &format!("artifact:lib:{}", slug(lname)), lname, "native", conf, eid, sha, &[], BTreeMap::new(), taint);
            b.upsert_edge(subj_id, &lib_id, EdgeKind::DependsOn, conf, eid, &[], taint);
        }
    }

    if let Some(imports) = res.get("imports").and_then(Value::as_array) {
        for imp in imports.iter().take(MAX_ITEMS_PER_FACET) {
            let Some(name) = imp.get("name").and_then(Value::as_str) else { continue };
            let lib = imp.get("library").or_else(|| imp.get("module")).and_then(Value::as_str).unwrap_or("unknown");
            let sym_id = b.upsert_node(
                NodeKind::Symbol,
                &format!("symbol:import:{}!{name}", slug(lib)),
                &format!("{lib}!{name}"),
                "native",
                conf,
                eid,
                sha,
                &[],
                BTreeMap::new(),
                taint,
            );
            b.upsert_edge(subj_id, &sym_id, EdgeKind::DependsOn, conf, eid, &[], taint);
            if let Some(cap) = capability_family_for_import(name) {
                let cap_id = b.upsert_node(
                    NodeKind::Capability,
                    &format!("capability:os:{cap}"),
                    cap,
                    "security",
                    GraphConfidence::Derived,
                    eid,
                    sha,
                    &[],
                    BTreeMap::new(),
                    taint,
                );
                b.upsert_edge(&sym_id, &cap_id, EdgeKind::DependsOn, GraphConfidence::Derived, eid, &[], taint);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_capability_and_security(
    b: &mut GraphBuilder,
    subj_id: &str,
    op: &str,
    res: &Value,
    conf: GraphConfidence,
    eid: &str,
    sha: Option<&str>,
    taint: bool,
) {
    let rep = res.get("report").filter(|v| v.is_object()).unwrap_or(res);
    let layer = if op.starts_with("firmware_") { "firmware" } else { "security" };

    if op == "security_release_audit"
        && let Some(checks) = rep.get("checks").and_then(Value::as_array)
    {
        for c in checks.iter().take(64) {
            let Some(id) = c.get("id").and_then(Value::as_str) else { continue };
            let status = c.get("status").and_then(Value::as_str).unwrap_or("unknown");
            let mut attrs = BTreeMap::new();
            attrs.insert("status".into(), Value::String(status.into()));
            if let Some(sev) = c.get("severity").and_then(Value::as_str) {
                attrs.insert("severity".into(), Value::String(sev.into()));
            }
            let cap_id = b.upsert_node(
                NodeKind::Capability,
                &format!("capability:audit:{id}"),
                &format!("{id} ({status})"),
                "security",
                conf,
                eid,
                sha,
                &[],
                attrs,
                taint,
            );
            b.upsert_edge(subj_id, &cap_id, EdgeKind::DependsOn, conf, eid, &[], taint);
            if status == "exposed" {
                let obs = c.get("observation").and_then(Value::as_str).unwrap_or("Release exposure check reported exposed status.");
                b.upsert_unresolved(subj_id, "exposed_release_check", id, "security", obs, eid, &[], taint);
            }
        }
        return;
    }

    let cap_label = match op {
        "native_hardening_show" => "binary_hardening",
        "runtime_bundle_show" => rep.get("kind").and_then(Value::as_str).unwrap_or("runtime_bundle"),
        "mobile_apk_signing_show" => rep.get("posture").and_then(|p| p.get("strongest_scheme")).and_then(Value::as_str).unwrap_or("apk_signing"),
        "android_manifest_show" => "android_manifest",
        "firmware_devicetree_show" => "devicetree",
        "firmware_uefi_show" => "uefi_firmware",
        "firmware_container_show" => "firmware_container",
        _ => op,
    };
    let cap_id =
        b.upsert_node(NodeKind::Capability, &format!("capability:{op}:{}", slug(cap_label)), cap_label, layer, conf, eid, sha, &[], BTreeMap::new(), taint);
    b.upsert_edge(subj_id, &cap_id, EdgeKind::DependsOn, conf, eid, &[], taint);

    if op == "android_manifest_show"
        && let Some(perms) = rep.get("uses_permissions").and_then(Value::as_array)
    {
        for p in perms.iter().take(128) {
            if let Some(pname) = p.as_str() {
                let pid = b.upsert_node(
                    NodeKind::Capability,
                    &format!("capability:android:{}", slug(pname)),
                    pname,
                    "security",
                    conf,
                    eid,
                    sha,
                    &[],
                    BTreeMap::new(),
                    taint,
                );
                b.upsert_edge(subj_id, &pid, EdgeKind::DependsOn, conf, eid, &[], taint);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_generic_or_rea(
    b: &mut GraphBuilder,
    subj_id: &str,
    res: &Value,
    conf: GraphConfidence,
    eid: &str,
    sha: Option<&str>,
    locs: &[GraphLocation],
    taint: bool,
) {
    for loc in locs {
        match loc.kind.as_str() {
            "address" | "method" | "class" => {
                let lbl = loc.label.as_deref().unwrap_or(&loc.value);
                let sid = b.upsert_node(
                    NodeKind::Symbol,
                    &format!("symbol:loc:{}:{}", loc.kind, slug(&loc.value)),
                    lbl,
                    "native",
                    conf,
                    eid,
                    sha,
                    std::slice::from_ref(loc),
                    BTreeMap::new(),
                    taint,
                );
                b.upsert_edge(subj_id, &sid, EdgeKind::DependsOn, conf, eid, std::slice::from_ref(loc), taint);
            }
            "url" | "request" => {
                let (k, l) = normalize_http_endpoint("GET", &loc.value);
                let ep_id = b.upsert_node(NodeKind::Endpoint, &k, &l, "network", conf, eid, sha, std::slice::from_ref(loc), BTreeMap::new(), taint);
                b.upsert_edge(subj_id, &ep_id, EdgeKind::TriggersRequest, conf, eid, std::slice::from_ref(loc), taint);
            }
            _ => {}
        }
    }

    let root = res.get("normalized_result").filter(|v| v.is_object()).unwrap_or(res);
    for (arr_key, nkind, ekind, layer) in [
        ("procedures", NodeKind::Symbol, EdgeKind::DependsOn, "native"),
        ("functions", NodeKind::Symbol, EdgeKind::DependsOn, "native"),
        ("operations", NodeKind::Endpoint, EdgeKind::ExposesEndpoint, "api"),
        ("endpoints", NodeKind::Endpoint, EdgeKind::TriggersRequest, "network"),
        ("tables", NodeKind::DataSchema, EdgeKind::ReadsSchema, "storage"),
    ] {
        if let Some(items) = root.get(arr_key).and_then(Value::as_array) {
            for item in items.iter().take(128) {
                let name = item.get("name").or_else(|| item.get("path")).or_else(|| item.get("address")).and_then(Value::as_str).or_else(|| item.as_str());
                let Some(name) = name else { continue };
                let (key, label) = if nkind == NodeKind::Endpoint {
                    let m = item.get("method").and_then(Value::as_str).unwrap_or("GET");
                    normalize_http_endpoint(m, name)
                } else {
                    (format!("{}:{}:{}", nkind.as_str(), layer, slug(name)), name.to_string())
                };
                let nid = b.upsert_node(nkind, &key, &label, layer, conf, eid, sha, &[], BTreeMap::new(), taint);
                b.upsert_edge(subj_id, &nid, ekind, conf, eid, &[], taint);
            }
        }
    }
}
