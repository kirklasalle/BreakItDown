//! Pure-Rust API & schema contract inspector:
//! - OpenAPI 3.0 / 3.1 / 3.2 (and Swagger 2.0) JSON with same-document Path Item `$ref` JSON Pointer resolution
//! - AsyncAPI 2.x / 3.x JSON
//! - GraphQL SDL (`.graphql` / `.gql`) with optional executable `operations` field-binding resolution
//! - JSON Schema (Draft-04/07/2019-09/2020-12)
//! - Protobuf / gRPC binary `FileDescriptorSet` / `FileDescriptorProto` wire decoder & `.proto` IDL text parser
//!
//! Bounded, zero-`unsafe`, zero-panic, and `wasm32-unknown-unknown`-safe.

use crate::bytes::Reader;
use crate::common::FormatError;
use crate::devicetree::sha256_lower;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const DEFAULT_MAX_ENTRIES: usize = 4_096;
const MAX_PROTO_DEPTH: usize = 64;

/// Requested API/schema contract format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiContractFormat {
    #[default]
    Auto,
    OpenApi,
    AsyncApi,
    GraphqlSdl,
    JsonSchema,
    Protobuf,
}

/// Options for [`inspect`].
#[derive(Debug, Clone)]
pub struct ApiContractOptions {
    pub format: ApiContractFormat,
    /// Optional GraphQL executable operations document for field-binding resolution.
    pub operations_sdl: Option<Vec<u8>>,
    pub max_entries: usize,
}

impl Default for ApiContractOptions {
    fn default() -> Self {
        Self { format: ApiContractFormat::Auto, operations_sdl: None, max_entries: DEFAULT_MAX_ENTRIES }
    }
}

/// Unified report returned by [`inspect`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ApiContractReport {
    OpenApi(OpenApiReport),
    AsyncApi(AsyncApiReport),
    GraphqlContract(GraphqlReport),
    JsonSchema(JsonSchemaReport),
    Protobuf(ProtobufReport),
}

impl ApiContractReport {
    pub fn kind_name(&self) -> &'static str {
        match self {
            ApiContractReport::OpenApi(_) => "openapi",
            ApiContractReport::AsyncApi(_) => "asyncapi",
            ApiContractReport::GraphqlContract(_) => "graphql-contract",
            ApiContractReport::JsonSchema(_) => "json-schema",
            ApiContractReport::Protobuf(_) => "protobuf",
        }
    }
}

// ---------------------------------------------------------------------------------------------
// OpenAPI 3.0/3.1/3.2 & Swagger 2.0 JSON

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContractInfo {
    pub title: Option<String>,
    pub version: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpenApiOperation {
    pub method: String,
    pub path: String,
    pub declared_id: Option<String>,
    pub summary: Option<String>,
    pub deprecated: bool,
    pub parameter_count: usize,
    pub request_body_required: bool,
    pub response_codes: Vec<String>,
    pub source_pointer: String,
    pub state: &'static str,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PathItemRef {
    pub path: String,
    pub ref_target: String,
    pub resolved: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SchemaSummary {
    pub name: String,
    pub schema_type: Option<String>,
    pub property_count: usize,
    pub required_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpenApiReport {
    pub sha256: String,
    pub file_size: usize,
    pub format: &'static str,
    pub openapi: String,
    pub info: ContractInfo,
    pub servers: Vec<String>,
    pub operations: Vec<OpenApiOperation>,
    pub path_item_references: Vec<PathItemRef>,
    pub schemas: Vec<SchemaSummary>,
    pub unresolved_ref_count: usize,
}

fn escape_pointer_token(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}

fn unescape_pointer_token(s: &str) -> String {
    s.replace("~1", "/").replace("~0", "~")
}

fn resolve_same_doc_pointer<'a>(root: &'a Value, ptr: &str) -> Option<&'a Value> {
    if ptr == "#" {
        return Some(root);
    }
    let rest = ptr.strip_prefix("#/")?;
    let mut cur = root;
    for raw_tok in rest.split('/') {
        let tok = unescape_pointer_token(raw_tok);
        match cur {
            Value::Object(m) => cur = m.get(&tok)?,
            Value::Array(arr) => {
                let idx = tok.parse::<usize>().ok()?;
                cur = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(cur)
}

fn extract_info(root: &Value) -> ContractInfo {
    let info = root.get("info");
    ContractInfo {
        title: info.and_then(|i| i.get("title")).and_then(Value::as_str).map(String::from),
        version: info.and_then(|i| i.get("version")).and_then(Value::as_str).map(String::from),
        description: info.and_then(|i| i.get("description")).and_then(Value::as_str).map(String::from),
    }
}

fn summarize_schemas(map_val: Option<&Value>, max_entries: usize) -> Vec<SchemaSummary> {
    let mut out = Vec::new();
    let Some(obj) = map_val.and_then(Value::as_object) else { return out };
    for (name, val) in obj {
        if out.len() >= max_entries {
            break;
        }
        let schema_type = match val.get("type") {
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Array(a)) => {
                let parts: Vec<&str> = a.iter().filter_map(Value::as_str).collect();
                (!parts.is_empty()).then(|| parts.join("|"))
            }
            _ => None,
        };
        let property_count = val.get("properties").and_then(Value::as_object).map_or(0, serde_json::Map::len);
        let required_count = val.get("required").and_then(Value::as_array).map_or(0, Vec::len);
        out.push(SchemaSummary { name: name.clone(), schema_type, property_count, required_count });
    }
    out
}

fn parse_openapi(root: &Value, sha256: String, file_size: usize, opts: &ApiContractOptions) -> Result<OpenApiReport, FormatError> {
    let (format, version) = if let Some(v) = root.get("openapi").and_then(Value::as_str) {
        ("openapi-json", v.to_string())
    } else if let Some(v) = root.get("swagger").and_then(Value::as_str) {
        ("swagger-json", v.to_string())
    } else {
        return Err(FormatError::Malformed("missing openapi or swagger version field".into()));
    };

    let info = extract_info(root);
    let mut servers = Vec::new();
    if let Some(arr) = root.get("servers").and_then(Value::as_array) {
        for s in arr.iter().take(64) {
            if let Some(u) = s.get("url").and_then(Value::as_str) {
                servers.push(u.to_string());
            }
        }
    } else if let Some(host) = root.get("host").and_then(Value::as_str) {
        let base = root.get("basePath").and_then(Value::as_str).unwrap_or("");
        servers.push(format!("{host}{base}"));
    }

    const METHODS: &[&str] = &["get", "put", "post", "delete", "options", "head", "patch", "trace", "query"];
    let mut operations = Vec::new();
    let mut path_item_references = Vec::new();
    let mut unresolved_ref_count = 0usize;

    if let Some(paths) = root.get("paths").and_then(Value::as_object) {
        for (path_key, raw_item) in paths {
            let mut cur_val = raw_item;
            let mut effective_ptr = format!("/paths/{}", escape_pointer_token(path_key));
            let mut visited = BTreeSet::new();
            let mut ref_failed = false;

            for _ in 0..8 {
                let Some(ref_target) = cur_val.get("$ref").and_then(Value::as_str) else { break };
                if !visited.insert(ref_target.to_string()) {
                    path_item_references.push(PathItemRef { path: path_key.clone(), ref_target: ref_target.to_string(), resolved: false });
                    unresolved_ref_count += 1;
                    ref_failed = true;
                    break;
                }
                if let Some(resolved) = resolve_same_doc_pointer(root, ref_target) {
                    path_item_references.push(PathItemRef { path: path_key.clone(), ref_target: ref_target.to_string(), resolved: true });
                    effective_ptr = ref_target.strip_prefix('#').unwrap_or(ref_target).to_string();
                    cur_val = resolved;
                } else {
                    path_item_references.push(PathItemRef { path: path_key.clone(), ref_target: ref_target.to_string(), resolved: false });
                    unresolved_ref_count += 1;
                    ref_failed = true;
                    break;
                }
            }

            if ref_failed {
                continue;
            }
            let Some(item_obj) = cur_val.as_object() else { continue };
            let path_param_count = item_obj.get("parameters").and_then(Value::as_array).map_or(0, Vec::len);

            for &m in METHODS {
                let Some(op_obj) = item_obj.get(m).and_then(Value::as_object) else { continue };
                if operations.len() >= opts.max_entries {
                    break;
                }
                let op_param_count = op_obj.get("parameters").and_then(Value::as_array).map_or(0, Vec::len);
                let req_body_req = op_obj.get("requestBody").and_then(|rb| rb.get("required")).and_then(Value::as_bool).unwrap_or(false);
                let response_codes: Vec<String> = op_obj.get("responses").and_then(Value::as_object).map(|r| r.keys().cloned().collect()).unwrap_or_default();
                operations.push(OpenApiOperation {
                    method: m.to_ascii_uppercase(),
                    path: path_key.clone(),
                    declared_id: op_obj.get("operationId").and_then(Value::as_str).map(String::from),
                    summary: op_obj.get("summary").and_then(Value::as_str).map(String::from),
                    deprecated: op_obj.get("deprecated").and_then(Value::as_bool).unwrap_or(false),
                    parameter_count: path_param_count.saturating_add(op_param_count),
                    request_body_required: req_body_req,
                    response_codes,
                    source_pointer: format!("{effective_ptr}/{m}"),
                    state: "declared",
                    reason: None,
                });
            }
        }
    }

    let schemas_val = root.get("components").and_then(|c| c.get("schemas")).or_else(|| root.get("definitions"));
    let schemas = summarize_schemas(schemas_val, opts.max_entries);

    Ok(OpenApiReport { sha256, file_size, format, openapi: version, info, servers, operations, path_item_references, schemas, unresolved_ref_count })
}

// ---------------------------------------------------------------------------------------------
// AsyncAPI 2.x / 3.x JSON

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AsyncApiChannel {
    pub name: String,
    pub address: Option<String>,
    pub message_names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AsyncApiOperation {
    pub name: String,
    pub action: String,
    pub channel: Option<String>,
    pub summary: Option<String>,
    pub source_pointer: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AsyncApiReport {
    pub sha256: String,
    pub file_size: usize,
    pub asyncapi: String,
    pub info: ContractInfo,
    pub channels: Vec<AsyncApiChannel>,
    pub operations: Vec<AsyncApiOperation>,
}

fn parse_asyncapi(root: &Value, sha256: String, file_size: usize, opts: &ApiContractOptions) -> Result<AsyncApiReport, FormatError> {
    let version = root.get("asyncapi").and_then(Value::as_str).ok_or_else(|| FormatError::Malformed("missing asyncapi version field".into()))?.to_string();
    let info = extract_info(root);
    let mut channels = Vec::new();
    let mut operations = Vec::new();

    if let Some(ch_obj) = root.get("channels").and_then(Value::as_object) {
        for (name, ch) in ch_obj {
            if channels.len() >= opts.max_entries {
                break;
            }
            let address = ch.get("address").and_then(Value::as_str).map(String::from);
            let message_names = ch.get("messages").and_then(Value::as_object).map(|m| m.keys().cloned().collect()).unwrap_or_default();
            channels.push(AsyncApiChannel { name: name.clone(), address, message_names });

            for verb in ["publish", "subscribe"] {
                if let Some(op) = ch.get(verb).and_then(Value::as_object)
                    && operations.len() < opts.max_entries
                {
                    let op_name = op.get("operationId").and_then(Value::as_str).map(String::from).unwrap_or_else(|| format!("{verb}:{name}"));
                    operations.push(AsyncApiOperation {
                        name: op_name,
                        action: verb.to_string(),
                        channel: Some(name.clone()),
                        summary: op.get("summary").and_then(Value::as_str).map(String::from),
                        source_pointer: format!("/channels/{}/{verb}", escape_pointer_token(name)),
                    });
                }
            }
        }
    }

    if let Some(op_obj) = root.get("operations").and_then(Value::as_object) {
        for (name, op) in op_obj {
            if operations.len() >= opts.max_entries {
                break;
            }
            let action = op.get("action").and_then(Value::as_str).unwrap_or("unknown").to_string();
            let channel = op.get("channel").and_then(|c| c.get("$ref")).and_then(Value::as_str).map(String::from);
            operations.push(AsyncApiOperation {
                name: name.clone(),
                action,
                channel,
                summary: op.get("summary").and_then(Value::as_str).map(String::from),
                source_pointer: format!("/operations/{}", escape_pointer_token(name)),
            });
        }
    }

    Ok(AsyncApiReport { sha256, file_size, asyncapi: version, info, channels, operations })
}

// ---------------------------------------------------------------------------------------------
// JSON Schema

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JsonSchemaProperty {
    pub name: String,
    pub property_type: Option<String>,
    pub format: Option<String>,
    pub ref_target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SchemaRef {
    pub pointer: String,
    pub target: String,
    pub external: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JsonSchemaReport {
    pub sha256: String,
    pub file_size: usize,
    pub schema_uri: Option<String>,
    pub schema_id: Option<String>,
    pub title: Option<String>,
    pub root_type: Option<String>,
    pub required: Vec<String>,
    pub properties: Vec<JsonSchemaProperty>,
    pub definitions_count: usize,
    pub refs: Vec<SchemaRef>,
}

fn collect_refs(val: &Value, ptr: &str, out: &mut Vec<SchemaRef>, max_refs: usize, depth: usize) {
    if depth > 32 || out.len() >= max_refs {
        return;
    }
    match val {
        Value::Object(m) => {
            if let Some(target) = m.get("$ref").and_then(Value::as_str) {
                out.push(SchemaRef { pointer: ptr.to_string(), target: target.to_string(), external: !target.starts_with('#') });
            }
            for (k, v) in m {
                if out.len() >= max_refs {
                    break;
                }
                let child = format!("{ptr}/{}", escape_pointer_token(k));
                collect_refs(v, &child, out, max_refs, depth + 1);
            }
        }
        Value::Array(arr) => {
            for (i, v) in arr.iter().enumerate() {
                if out.len() >= max_refs {
                    break;
                }
                collect_refs(v, &format!("{ptr}/{i}"), out, max_refs, depth + 1);
            }
        }
        _ => {}
    }
}

fn parse_json_schema(root: &Value, sha256: String, file_size: usize, opts: &ApiContractOptions) -> Result<JsonSchemaReport, FormatError> {
    if !root.is_object() {
        return Err(FormatError::Malformed("JSON Schema root must be an object".into()));
    }
    let root_type = match root.get("type") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Array(a)) => {
            let parts: Vec<&str> = a.iter().filter_map(Value::as_str).collect();
            (!parts.is_empty()).then(|| parts.join("|"))
        }
        _ => None,
    };
    let required = root.get("required").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(String::from).collect()).unwrap_or_default();
    let mut properties = Vec::new();
    if let Some(props) = root.get("properties").and_then(Value::as_object) {
        for (name, pv) in props {
            if properties.len() >= opts.max_entries {
                break;
            }
            properties.push(JsonSchemaProperty {
                name: name.clone(),
                property_type: pv.get("type").and_then(Value::as_str).map(String::from),
                format: pv.get("format").and_then(Value::as_str).map(String::from),
                ref_target: pv.get("$ref").and_then(Value::as_str).map(String::from),
            });
        }
    }
    let defs_count = root.get("$defs").and_then(Value::as_object).map_or(0, serde_json::Map::len)
        + root.get("definitions").and_then(Value::as_object).map_or(0, serde_json::Map::len);
    let mut refs = Vec::new();
    collect_refs(root, "", &mut refs, opts.max_entries, 0);

    Ok(JsonSchemaReport {
        sha256,
        file_size,
        schema_uri: root.get("$schema").and_then(Value::as_str).map(String::from),
        schema_id: root.get("$id").or_else(|| root.get("id")).and_then(Value::as_str).map(String::from),
        title: root.get("title").and_then(Value::as_str).map(String::from),
        root_type,
        required,
        properties,
        definitions_count: defs_count,
        refs,
    })
}

// ---------------------------------------------------------------------------------------------
// GraphQL SDL + optional executable operations

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GraphqlModelRoots {
    pub query: Option<String>,
    pub mutation: Option<String>,
    pub subscription: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GraphqlArgDef {
    pub name: String,
    pub type_repr: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GraphqlFieldDef {
    pub name: String,
    pub type_repr: String,
    pub arguments: Vec<GraphqlArgDef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GraphqlTypeDef {
    pub name: String,
    pub kind: &'static str,
    pub extension: bool,
    pub interfaces: Vec<String>,
    pub members: Vec<String>,
    pub fields: Vec<GraphqlFieldDef>,
    pub line: usize,
    pub column: usize,
    pub start_utf16: usize,
    pub end_utf16: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GraphqlFieldBinding {
    pub operation_name: Option<String>,
    pub owner_type: Option<String>,
    pub field_name: String,
    pub alias: Option<String>,
    pub resolved_type: Option<String>,
    pub known_on_owner: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GraphqlFragmentSpread {
    pub operation_name: Option<String>,
    pub owner_type: Option<String>,
    pub fragment_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GraphqlReport {
    pub sha256: String,
    pub file_size: usize,
    pub offset_units: &'static str,
    pub model_roots: GraphqlModelRoots,
    pub types: Vec<GraphqlTypeDef>,
    pub directives: Vec<String>,
    pub field_bindings: Vec<GraphqlFieldBinding>,
    pub fragment_spreads: Vec<GraphqlFragmentSpread>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GqlTokKind {
    Name(String),
    Punct(&'static str),
    Str,
    Number,
}

#[derive(Debug, Clone)]
struct GqlTok {
    kind: GqlTokKind,
    start_utf16: usize,
    end_utf16: usize,
    line: usize,
    column: usize,
}

fn tokenize_graphql(src: &str) -> Result<Vec<GqlTok>, FormatError> {
    let mut toks = Vec::new();
    let mut chars = src.char_indices().peekable();
    let mut utf16 = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;

    let advance = |ch: char, utf16: &mut usize, line: &mut usize, col: &mut usize| {
        *utf16 += ch.len_utf16();
        if ch == '\n' {
            *line += 1;
            *col = 1;
        } else if ch != '\r' {
            *col += 1;
        }
    };

    while let Some(&(_, ch)) = chars.peek() {
        if ch.is_whitespace() || ch == ',' {
            chars.next();
            advance(ch, &mut utf16, &mut line, &mut col);
            continue;
        }
        if ch == '#' {
            while let Some(&(_, c)) = chars.peek() {
                chars.next();
                advance(c, &mut utf16, &mut line, &mut col);
                if c == '\n' {
                    break;
                }
            }
            continue;
        }
        let s_u16 = utf16;
        let s_line = line;
        let s_col = col;
        match ch {
            '!' | '$' | '&' | '(' | ')' | ':' | '=' | '@' | '[' | ']' | '{' | '|' | '}' => {
                chars.next();
                advance(ch, &mut utf16, &mut line, &mut col);
                let p = match ch {
                    '!' => "!",
                    '$' => "$",
                    '&' => "&",
                    '(' => "(",
                    ')' => ")",
                    ':' => ":",
                    '=' => "=",
                    '@' => "@",
                    '[' => "[",
                    ']' => "]",
                    '{' => "{",
                    '|' => "|",
                    _ => "}",
                };
                toks.push(GqlTok { kind: GqlTokKind::Punct(p), start_utf16: s_u16, end_utf16: utf16, line: s_line, column: s_col });
            }
            '.' => {
                for _ in 0..3 {
                    let Some((_, '.')) = chars.next() else {
                        return Err(FormatError::Malformed("expected '...' spread operator in GraphQL".into()));
                    };
                    advance('.', &mut utf16, &mut line, &mut col);
                }
                toks.push(GqlTok { kind: GqlTokKind::Punct("..."), start_utf16: s_u16, end_utf16: utf16, line: s_line, column: s_col });
            }
            '"' => {
                let Some((i0, _)) = chars.next() else { break };
                advance('"', &mut utf16, &mut line, &mut col);
                let rest = src.get(i0 + 1..).unwrap_or("");
                if rest.starts_with("\"\"") {
                    chars.next();
                    advance('"', &mut utf16, &mut line, &mut col);
                    chars.next();
                    advance('"', &mut utf16, &mut line, &mut col);
                    let mut closed = false;
                    while let Some((idx, c)) = chars.next() {
                        advance(c, &mut utf16, &mut line, &mut col);
                        if c == '"' && src.get(idx + 1..).is_some_and(|r| r.starts_with("\"\"")) {
                            chars.next();
                            advance('"', &mut utf16, &mut line, &mut col);
                            chars.next();
                            advance('"', &mut utf16, &mut line, &mut col);
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return Err(FormatError::Malformed("unterminated GraphQL block string".into()));
                    }
                } else {
                    let mut esc = false;
                    let mut closed = false;
                    for (_, c) in chars.by_ref() {
                        advance(c, &mut utf16, &mut line, &mut col);
                        if esc {
                            esc = false;
                        } else if c == '\\' {
                            esc = true;
                        } else if c == '"' {
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return Err(FormatError::Malformed("unterminated GraphQL string literal".into()));
                    }
                }
                toks.push(GqlTok { kind: GqlTokKind::Str, start_utf16: s_u16, end_utf16: utf16, line: s_line, column: s_col });
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let mut name = String::new();
                while let Some(&(_, nc)) = chars.peek() {
                    if nc.is_ascii_alphanumeric() || nc == '_' {
                        name.push(nc);
                        chars.next();
                        advance(nc, &mut utf16, &mut line, &mut col);
                    } else {
                        break;
                    }
                }
                toks.push(GqlTok { kind: GqlTokKind::Name(name), start_utf16: s_u16, end_utf16: utf16, line: s_line, column: s_col });
            }
            c if c.is_ascii_digit() || c == '-' => {
                chars.next();
                advance(c, &mut utf16, &mut line, &mut col);
                while let Some(&(_, nc)) = chars.peek() {
                    if nc.is_ascii_alphanumeric() || nc == '.' || nc == '+' || nc == '-' {
                        chars.next();
                        advance(nc, &mut utf16, &mut line, &mut col);
                    } else {
                        break;
                    }
                }
                toks.push(GqlTok { kind: GqlTokKind::Number, start_utf16: s_u16, end_utf16: utf16, line: s_line, column: s_col });
            }
            other => {
                return Err(FormatError::Malformed(format!("unexpected character {other:?} in GraphQL at line {line}:{col}")));
            }
        }
    }
    Ok(toks)
}

struct GqlCursor<'a> {
    toks: &'a [GqlTok],
    pos: usize,
}

impl<'a> GqlCursor<'a> {
    fn peek(&self) -> Option<&'a GqlTok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<&'a GqlTok> {
        let t = self.toks.get(self.pos)?;
        self.pos += 1;
        Some(t)
    }

    fn peek_name(&self) -> Option<&'a str> {
        match &self.peek()?.kind {
            GqlTokKind::Name(n) => Some(n.as_str()),
            _ => None,
        }
    }

    fn eat_punct(&mut self, p: &str) -> bool {
        if matches!(&self.peek().map(|t| &t.kind), Some(GqlTokKind::Punct(x)) if *x == p) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn eat_name(&mut self, name: &str) -> bool {
        if self.peek_name() == Some(name) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn take_name(&mut self) -> Option<String> {
        let n = self.peek_name()?.to_string();
        self.pos += 1;
        Some(n)
    }

    fn skip_strings(&mut self) {
        while matches!(self.peek().map(|t| &t.kind), Some(GqlTokKind::Str)) {
            self.pos += 1;
        }
    }

    fn skip_value(&mut self) {
        match self.next().map(|t| &t.kind) {
            Some(GqlTokKind::Punct("[")) => {
                let mut depth = 1usize;
                while depth > 0 {
                    match self.next().map(|t| &t.kind) {
                        Some(GqlTokKind::Punct("[")) => depth += 1,
                        Some(GqlTokKind::Punct("]")) => depth -= 1,
                        None => break,
                        _ => {}
                    }
                }
            }
            Some(GqlTokKind::Punct("{")) => {
                let mut depth = 1usize;
                while depth > 0 {
                    match self.next().map(|t| &t.kind) {
                        Some(GqlTokKind::Punct("{")) => depth += 1,
                        Some(GqlTokKind::Punct("}")) => depth -= 1,
                        None => break,
                        _ => {}
                    }
                }
            }
            Some(GqlTokKind::Punct("$")) => {
                let _ = self.take_name();
            }
            _ => {}
        }
    }

    fn skip_directives(&mut self) {
        while self.eat_punct("@") {
            let _ = self.take_name();
            if self.eat_punct("(") {
                let mut depth = 1usize;
                while depth > 0 {
                    match self.next().map(|t| &t.kind) {
                        Some(GqlTokKind::Punct("(")) => depth += 1,
                        Some(GqlTokKind::Punct(")")) => depth -= 1,
                        None => break,
                        _ => {}
                    }
                }
            }
        }
    }

    fn read_type_repr(&mut self) -> String {
        self.read_type_repr_depth(0)
    }

    fn read_type_repr_depth(&mut self, depth: usize) -> String {
        const MAX_GQL_TYPE_DEPTH: usize = 32;
        if depth >= MAX_GQL_TYPE_DEPTH {
            // Skip remaining nested brackets without recursing.
            while self.eat_punct("[") || self.eat_punct("]") || self.eat_punct("!") {}
            return String::new();
        }
        let mut s = if self.eat_punct("[") {
            let inner = self.read_type_repr_depth(depth + 1);
            let _ = self.eat_punct("]");
            format!("[{inner}]")
        } else {
            self.take_name().unwrap_or_default()
        };
        if self.eat_punct("!") {
            s.push('!');
        }
        s
    }

    fn read_args(&mut self) -> Vec<GraphqlArgDef> {
        let mut args = Vec::new();
        if !self.eat_punct("(") {
            return args;
        }
        while let Some(t) = self.peek() {
            if matches!(t.kind, GqlTokKind::Punct(")")) {
                self.pos += 1;
                break;
            }
            self.skip_strings();
            let Some(aname) = self.take_name() else {
                self.pos += 1;
                continue;
            };
            let _ = self.eat_punct(":");
            let type_repr = self.read_type_repr();
            if self.eat_punct("=") {
                self.skip_value();
            }
            self.skip_directives();
            args.push(GraphqlArgDef { name: aname, type_repr });
        }
        args
    }
}

fn unwrap_named_type(repr: &str) -> &str {
    repr.trim_matches(|c| matches!(c, '[' | ']' | '!'))
}

fn parse_graphql_sdl(data: &[u8], sha256: String, file_size: usize, opts: &ApiContractOptions) -> Result<GraphqlReport, FormatError> {
    let src = std::str::from_utf8(data).map_err(|_| FormatError::Malformed("GraphQL SDL must be UTF-8".into()))?;
    let toks = tokenize_graphql(src)?;
    let mut cur = GqlCursor { toks: &toks, pos: 0 };
    let mut roots = GraphqlModelRoots { query: None, mutation: None, subscription: None };
    let mut types = Vec::new();
    let mut directives = Vec::new();

    while cur.peek().is_some() {
        cur.skip_strings();
        let Some(start_tok) = cur.peek().cloned() else { break };
        let extension = cur.eat_name("extend");
        let Some(kw) = cur.take_name() else {
            cur.pos += 1;
            continue;
        };
        match kw.as_str() {
            "schema" => {
                cur.skip_directives();
                if cur.eat_punct("{") {
                    while let Some(t) = cur.peek() {
                        if matches!(t.kind, GqlTokKind::Punct("}")) {
                            cur.pos += 1;
                            break;
                        }
                        let Some(op) = cur.take_name() else {
                            cur.pos += 1;
                            continue;
                        };
                        let _ = cur.eat_punct(":");
                        if let Some(tname) = cur.take_name() {
                            match op.as_str() {
                                "query" => roots.query = Some(tname),
                                "mutation" => roots.mutation = Some(tname),
                                "subscription" => roots.subscription = Some(tname),
                                _ => {}
                            }
                        }
                    }
                }
            }
            "directive" => {
                let _ = cur.eat_punct("@");
                if let Some(dname) = cur.take_name() {
                    directives.push(dname);
                }
                let _ = cur.read_args();
                let _ = cur.eat_name("repeatable");
                let _ = cur.eat_name("on");
                let _ = cur.eat_punct("|");
                while cur.take_name().is_some() {
                    if !cur.eat_punct("|") {
                        break;
                    }
                }
            }
            "type" | "interface" | "input" => {
                let kind = match kw.as_str() {
                    "type" => "object",
                    "interface" => "interface",
                    _ => "input",
                };
                let Some(name) = cur.take_name() else { break };
                let mut interfaces = Vec::new();
                if cur.eat_name("implements") {
                    let _ = cur.eat_punct("&");
                    while let Some(iname) = cur.take_name() {
                        interfaces.push(iname);
                        if !cur.eat_punct("&") {
                            break;
                        }
                    }
                }
                cur.skip_directives();
                let mut fields = Vec::new();
                let mut end_utf16 = cur.toks.get(cur.pos.saturating_sub(1)).map_or(start_tok.end_utf16, |t| t.end_utf16);
                if cur.eat_punct("{") {
                    while let Some(t) = cur.peek() {
                        if matches!(t.kind, GqlTokKind::Punct("}")) {
                            end_utf16 = t.end_utf16;
                            cur.pos += 1;
                            break;
                        }
                        cur.skip_strings();
                        let Some(fname) = cur.take_name() else {
                            cur.pos += 1;
                            continue;
                        };
                        let arguments = cur.read_args();
                        let _ = cur.eat_punct(":");
                        let type_repr = cur.read_type_repr();
                        if cur.eat_punct("=") {
                            cur.skip_value();
                        }
                        cur.skip_directives();
                        fields.push(GraphqlFieldDef { name: fname, type_repr, arguments });
                    }
                }
                if types.len() < opts.max_entries {
                    types.push(GraphqlTypeDef {
                        name,
                        kind,
                        extension,
                        interfaces,
                        members: Vec::new(),
                        fields,
                        line: start_tok.line,
                        column: start_tok.column,
                        start_utf16: start_tok.start_utf16,
                        end_utf16,
                    });
                }
            }
            "enum" => {
                let Some(name) = cur.take_name() else { break };
                cur.skip_directives();
                let mut members = Vec::new();
                let mut end_utf16 = cur.toks.get(cur.pos.saturating_sub(1)).map_or(start_tok.end_utf16, |t| t.end_utf16);
                if cur.eat_punct("{") {
                    while let Some(t) = cur.peek() {
                        if matches!(t.kind, GqlTokKind::Punct("}")) {
                            end_utf16 = t.end_utf16;
                            cur.pos += 1;
                            break;
                        }
                        cur.skip_strings();
                        if let Some(m) = cur.take_name() {
                            cur.skip_directives();
                            members.push(m);
                        } else {
                            cur.pos += 1;
                        }
                    }
                }
                if types.len() < opts.max_entries {
                    types.push(GraphqlTypeDef {
                        name,
                        kind: "enum",
                        extension,
                        interfaces: Vec::new(),
                        members,
                        fields: Vec::new(),
                        line: start_tok.line,
                        column: start_tok.column,
                        start_utf16: start_tok.start_utf16,
                        end_utf16,
                    });
                }
            }
            "union" => {
                let Some(name) = cur.take_name() else { break };
                cur.skip_directives();
                let mut members = Vec::new();
                if cur.eat_punct("=") {
                    let _ = cur.eat_punct("|");
                    while let Some(m) = cur.take_name() {
                        members.push(m);
                        if !cur.eat_punct("|") {
                            break;
                        }
                    }
                }
                let end_utf16 = cur.toks.get(cur.pos.saturating_sub(1)).map_or(start_tok.end_utf16, |t| t.end_utf16);
                if types.len() < opts.max_entries {
                    types.push(GraphqlTypeDef {
                        name,
                        kind: "union",
                        extension,
                        interfaces: Vec::new(),
                        members,
                        fields: Vec::new(),
                        line: start_tok.line,
                        column: start_tok.column,
                        start_utf16: start_tok.start_utf16,
                        end_utf16,
                    });
                }
            }
            "scalar" => {
                let Some(name) = cur.take_name() else { break };
                cur.skip_directives();
                let end_utf16 = cur.toks.get(cur.pos.saturating_sub(1)).map_or(start_tok.end_utf16, |t| t.end_utf16);
                if types.len() < opts.max_entries {
                    types.push(GraphqlTypeDef {
                        name,
                        kind: "scalar",
                        extension,
                        interfaces: Vec::new(),
                        members: Vec::new(),
                        fields: Vec::new(),
                        line: start_tok.line,
                        column: start_tok.column,
                        start_utf16: start_tok.start_utf16,
                        end_utf16,
                    });
                }
            }
            _ => {}
        }
    }

    if roots.query.is_none() && types.iter().any(|t| t.name == "Query") {
        roots.query = Some("Query".into());
    }
    if roots.mutation.is_none() && types.iter().any(|t| t.name == "Mutation") {
        roots.mutation = Some("Mutation".into());
    }
    if roots.subscription.is_none() && types.iter().any(|t| t.name == "Subscription") {
        roots.subscription = Some("Subscription".into());
    }

    // Optional executable operations binding pass.
    let mut field_bindings = Vec::new();
    let mut fragment_spreads = Vec::new();
    if let Some(ops_bytes) = opts.operations_sdl.as_deref() {
        let ops_src = std::str::from_utf8(ops_bytes).map_err(|_| FormatError::Malformed("GraphQL operations must be UTF-8".into()))?;
        let otoks = tokenize_graphql(ops_src)?;
        let mut type_fields: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        for t in &types {
            let entry = type_fields.entry(t.name.clone()).or_default();
            for f in &t.fields {
                entry.insert(f.name.clone(), f.type_repr.clone());
            }
        }
        let mut ocur = GqlCursor { toks: &otoks, pos: 0 };
        while ocur.peek().is_some() {
            if ocur.eat_punct("{") {
                ocur.pos = ocur.pos.saturating_sub(1);
                walk_gql_selection(&mut ocur, None, roots.query.as_deref(), &type_fields, &mut field_bindings, &mut fragment_spreads, opts.max_entries, 0);
                continue;
            }
            let Some(kw) = ocur.take_name() else {
                ocur.pos += 1;
                continue;
            };
            match kw.as_str() {
                "query" | "mutation" | "subscription" => {
                    let op_name = ocur.take_name();
                    let _ = ocur.read_args();
                    ocur.skip_directives();
                    let root_ty = match kw.as_str() {
                        "query" => roots.query.as_deref(),
                        "mutation" => roots.mutation.as_deref(),
                        _ => roots.subscription.as_deref(),
                    };
                    walk_gql_selection(&mut ocur, op_name.as_deref(), root_ty, &type_fields, &mut field_bindings, &mut fragment_spreads, opts.max_entries, 0);
                }
                "fragment" => {
                    let fname = ocur.take_name();
                    let _ = ocur.eat_name("on");
                    let on_ty = ocur.take_name();
                    ocur.skip_directives();
                    walk_gql_selection(
                        &mut ocur,
                        fname.as_deref(),
                        on_ty.as_deref(),
                        &type_fields,
                        &mut field_bindings,
                        &mut fragment_spreads,
                        opts.max_entries,
                        0,
                    );
                }
                _ => {}
            }
        }
    }

    Ok(GraphqlReport { sha256, file_size, offset_units: "utf16-code-units", model_roots: roots, types, directives, field_bindings, fragment_spreads })
}

#[allow(clippy::too_many_arguments)]
fn walk_gql_selection(
    cur: &mut GqlCursor<'_>,
    op_name: Option<&str>,
    owner_type: Option<&str>,
    type_fields: &BTreeMap<String, BTreeMap<String, String>>,
    bindings: &mut Vec<GraphqlFieldBinding>,
    spreads: &mut Vec<GraphqlFragmentSpread>,
    max_entries: usize,
    depth: usize,
) {
    if depth > 32 || !cur.eat_punct("{") {
        return;
    }
    while let Some(t) = cur.peek() {
        if matches!(t.kind, GqlTokKind::Punct("}")) {
            cur.pos += 1;
            break;
        }
        if cur.eat_punct("...") {
            if cur.eat_name("on") {
                let inline_ty = cur.take_name();
                cur.skip_directives();
                walk_gql_selection(cur, op_name, inline_ty.as_deref().or(owner_type), type_fields, bindings, spreads, max_entries, depth + 1);
            } else if let Some(frag) = cur.take_name() {
                cur.skip_directives();
                if spreads.len() < max_entries {
                    spreads.push(GraphqlFragmentSpread {
                        operation_name: op_name.map(String::from),
                        owner_type: owner_type.map(String::from),
                        fragment_name: frag,
                    });
                }
            }
            continue;
        }
        let Some(first) = cur.take_name() else {
            cur.pos += 1;
            continue;
        };
        let (alias, field_name) = if cur.eat_punct(":") { (Some(first), cur.take_name().unwrap_or_default()) } else { (None, first) };
        if cur.eat_punct("(") {
            let mut d = 1usize;
            while d > 0 {
                match cur.next().map(|tok| &tok.kind) {
                    Some(GqlTokKind::Punct("(")) => d += 1,
                    Some(GqlTokKind::Punct(")")) => d -= 1,
                    None => break,
                    _ => {}
                }
            }
        }
        cur.skip_directives();
        let resolved_type = owner_type.and_then(|ot| type_fields.get(ot)).and_then(|fm| fm.get(&field_name)).cloned();
        let known_on_owner = resolved_type.is_some();
        if bindings.len() < max_entries {
            bindings.push(GraphqlFieldBinding {
                operation_name: op_name.map(String::from),
                owner_type: owner_type.map(String::from),
                field_name,
                alias,
                resolved_type: resolved_type.clone(),
                known_on_owner,
            });
        }
        let child_owner = resolved_type.as_deref().map(unwrap_named_type);
        if matches!(cur.peek().map(|tok| &tok.kind), Some(GqlTokKind::Punct("{"))) {
            walk_gql_selection(cur, op_name, child_owner, type_fields, bindings, spreads, max_entries, depth + 1);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Protobuf / gRPC (binary FileDescriptorSet/FileDescriptorProto + .proto text)

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtoField {
    pub name: String,
    pub number: u64,
    pub label: &'static str,
    pub type_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtoMessage {
    pub name: String,
    pub fields: Vec<ProtoField>,
    pub nested_messages: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtoEnum {
    pub name: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtoMethod {
    pub name: String,
    pub input_type: String,
    pub output_type: String,
    pub client_streaming: bool,
    pub server_streaming: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtoService {
    pub name: String,
    pub methods: Vec<ProtoMethod>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtoFile {
    pub name: String,
    pub package: Option<String>,
    pub syntax: String,
    pub dependencies: Vec<String>,
    pub messages: Vec<ProtoMessage>,
    pub enums: Vec<ProtoEnum>,
    pub services: Vec<ProtoService>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProtobufReport {
    pub sha256: String,
    pub file_size: usize,
    pub encoding: &'static str,
    pub files: Vec<ProtoFile>,
}

fn pb_read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut out = 0u64;
    for i in 0..10u32 {
        let b = *data.get(*pos)?;
        *pos += 1;
        out |= u64::from(b & 0x7f).checked_shl(i * 7)?;
        if b & 0x80 == 0 {
            return Some(out);
        }
    }
    None
}

fn pb_read_field<'a>(data: &'a [u8], pos: &mut usize) -> Option<(u64, u8, u64, &'a [u8])> {
    let tag = pb_read_varint(data, pos)?;
    let field_no = tag >> 3;
    let wire_type = (tag & 7) as u8;
    match wire_type {
        0 => {
            let v = pb_read_varint(data, pos)?;
            Some((field_no, wire_type, v, &[]))
        }
        1 => {
            let end = pos.checked_add(8)?;
            let slice = data.get(*pos..end)?;
            *pos = end;
            Some((field_no, wire_type, 0, slice))
        }
        2 => {
            let len = usize::try_from(pb_read_varint(data, pos)?).ok()?;
            let end = pos.checked_add(len)?;
            let slice = data.get(*pos..end)?;
            *pos = end;
            Some((field_no, wire_type, len as u64, slice))
        }
        5 => {
            let end = pos.checked_add(4)?;
            let slice = data.get(*pos..end)?;
            *pos = end;
            Some((field_no, wire_type, 0, slice))
        }
        _ => None,
    }
}

fn pb_type_code(code: u64) -> &'static str {
    match code {
        1 => "double",
        2 => "float",
        3 => "int64",
        4 => "uint64",
        5 => "int32",
        6 => "fixed64",
        7 => "fixed32",
        8 => "bool",
        9 => "string",
        10 => "group",
        11 => "message",
        12 => "bytes",
        13 => "uint32",
        14 => "enum",
        15 => "sfixed32",
        16 => "sfixed64",
        17 => "sint32",
        18 => "sint64",
        _ => "unknown",
    }
}

fn pb_parse_field_proto(data: &[u8]) -> Option<ProtoField> {
    let mut pos = 0usize;
    let mut name = String::new();
    let mut number = 0u64;
    let mut label = "optional";
    let mut type_code = 0u64;
    let mut type_name = String::new();
    while pos < data.len() {
        let (fno, wt, v, s) = pb_read_field(data, &mut pos)?;
        match (fno, wt) {
            (1, 2) => name = String::from_utf8_lossy(s).into_owned(),
            (3, 0) => number = v,
            (4, 0) => {
                label = match v {
                    1 => "optional",
                    2 => "required",
                    3 => "repeated",
                    _ => "unknown",
                };
            }
            (5, 0) => type_code = v,
            (6, 2) => type_name = String::from_utf8_lossy(s).into_owned(),
            _ => {}
        }
    }
    if type_name.is_empty() {
        type_name = pb_type_code(type_code).to_string();
    }
    Some(ProtoField { name, number, label, type_name })
}

fn pb_parse_message(data: &[u8], depth: usize) -> Option<ProtoMessage> {
    if depth > MAX_PROTO_DEPTH {
        return None;
    }
    let mut pos = 0usize;
    let mut name = String::new();
    let mut fields = Vec::new();
    let mut nested_messages = Vec::new();
    while pos < data.len() {
        let (fno, wt, _, s) = pb_read_field(data, &mut pos)?;
        match (fno, wt) {
            (1, 2) => name = String::from_utf8_lossy(s).into_owned(),
            (2, 2) => {
                if let Some(f) = pb_parse_field_proto(s) {
                    fields.push(f);
                }
            }
            (3, 2) => {
                if let Some(nm) = pb_parse_message(s, depth + 1) {
                    nested_messages.push(nm.name);
                }
            }
            _ => {}
        }
    }
    (!name.is_empty()).then_some(ProtoMessage { name, fields, nested_messages })
}

fn pb_parse_enum(data: &[u8]) -> Option<ProtoEnum> {
    let mut pos = 0usize;
    let mut name = String::new();
    let mut values = Vec::new();
    while pos < data.len() {
        let (fno, wt, _, s) = pb_read_field(data, &mut pos)?;
        match (fno, wt) {
            (1, 2) => name = String::from_utf8_lossy(s).into_owned(),
            (2, 2) => {
                let mut vp = 0usize;
                while vp < s.len() {
                    let Some((vf, vw, _, vs)) = pb_read_field(s, &mut vp) else { break };
                    if vf == 1 && vw == 2 {
                        values.push(String::from_utf8_lossy(vs).into_owned());
                    }
                }
            }
            _ => {}
        }
    }
    (!name.is_empty()).then_some(ProtoEnum { name, values })
}

fn pb_parse_service(data: &[u8]) -> Option<ProtoService> {
    let mut pos = 0usize;
    let mut name = String::new();
    let mut methods = Vec::new();
    while pos < data.len() {
        let (fno, wt, _, s) = pb_read_field(data, &mut pos)?;
        match (fno, wt) {
            (1, 2) => name = String::from_utf8_lossy(s).into_owned(),
            (2, 2) => {
                let mut mp = 0usize;
                let (mut mn, mut inp, mut outp, mut cs, mut ss) = (String::new(), String::new(), String::new(), false, false);
                while mp < s.len() {
                    let Some((mf, mw, mv, ms)) = pb_read_field(s, &mut mp) else { break };
                    match (mf, mw) {
                        (1, 2) => mn = String::from_utf8_lossy(ms).into_owned(),
                        (2, 2) => inp = String::from_utf8_lossy(ms).into_owned(),
                        (3, 2) => outp = String::from_utf8_lossy(ms).into_owned(),
                        (5, 0) => cs = mv != 0,
                        (6, 0) => ss = mv != 0,
                        _ => {}
                    }
                }
                if !mn.is_empty() {
                    methods.push(ProtoMethod { name: mn, input_type: inp, output_type: outp, client_streaming: cs, server_streaming: ss });
                }
            }
            _ => {}
        }
    }
    (!name.is_empty()).then_some(ProtoService { name, methods })
}

fn pb_parse_file_proto(data: &[u8]) -> Option<ProtoFile> {
    let mut pos = 0usize;
    let mut name = String::new();
    let mut package = None;
    let mut syntax = String::new();
    let mut dependencies = Vec::new();
    let mut messages = Vec::new();
    let mut enums = Vec::new();
    let mut services = Vec::new();
    while pos < data.len() {
        let (fno, wt, _, s) = pb_read_field(data, &mut pos)?;
        match (fno, wt) {
            (1, 2) => name = std::str::from_utf8(s).ok()?.to_string(),
            (2, 2) => package = Some(std::str::from_utf8(s).ok()?.to_string()),
            (3, 2) => dependencies.push(std::str::from_utf8(s).ok()?.to_string()),
            (4, 2) => {
                if let Some(m) = pb_parse_message(s, 0) {
                    messages.push(m);
                }
            }
            (5, 2) => {
                if let Some(e) = pb_parse_enum(s) {
                    enums.push(e);
                }
            }
            (6, 2) => {
                if let Some(sv) = pb_parse_service(s) {
                    services.push(sv);
                }
            }
            (12, 2) => syntax = std::str::from_utf8(s).ok()?.to_string(),
            _ => {}
        }
    }
    if name.is_empty() {
        return None;
    }
    if syntax.is_empty() {
        syntax = "proto2".into();
    }
    Some(ProtoFile { name, package, syntax, dependencies, messages, enums, services })
}

fn parse_proto_text(src: &str, sha256: String, file_size: usize) -> Result<ProtobufReport, FormatError> {
    let mut package = None;
    let mut syntax = "proto2".to_string();
    let mut dependencies = Vec::new();
    let mut messages = Vec::new();
    let mut services = Vec::new();
    let mut enums = Vec::new();
    let mut cur_msg: Option<ProtoMessage> = None;
    let mut cur_svc: Option<ProtoService> = None;
    let mut cur_enum: Option<ProtoEnum> = None;

    for raw in src.lines() {
        let line = raw.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("syntax")
            && let Some((_, q)) = rest.split_once('"')
            && let Some((v, _)) = q.split_once('"')
        {
            syntax = v.to_string();
        } else if let Some(rest) = line.strip_prefix("package ") {
            package = Some(rest.trim_end_matches(';').trim().to_string());
        } else if let Some(rest) = line.strip_prefix("import ")
            && let Some((_, q)) = rest.split_once('"')
            && let Some((v, _)) = q.split_once('"')
        {
            dependencies.push(v.to_string());
        } else if let Some(rest) = line.strip_prefix("message ") {
            let name = rest.trim_end_matches('{').trim().to_string();
            cur_msg = Some(ProtoMessage { name, fields: Vec::new(), nested_messages: Vec::new() });
        } else if let Some(rest) = line.strip_prefix("service ") {
            let name = rest.trim_end_matches('{').trim().to_string();
            cur_svc = Some(ProtoService { name, methods: Vec::new() });
        } else if let Some(rest) = line.strip_prefix("enum ") {
            let name = rest.trim_end_matches('{').trim().to_string();
            cur_enum = Some(ProtoEnum { name, values: Vec::new() });
        } else if line == "}" {
            if let Some(m) = cur_msg.take() {
                messages.push(m);
            } else if let Some(s) = cur_svc.take() {
                services.push(s);
            } else if let Some(e) = cur_enum.take() {
                enums.push(e);
            }
        } else if let Some(svc) = cur_svc.as_mut()
            && let Some(rest) = line.strip_prefix("rpc ")
            && let Some((mname, after)) = rest.split_once('(')
            && let Some((req, after_req)) = after.split_once(')')
            && let Some((_, ret_part)) = after_req.split_once("returns")
            && let Some((_, rp)) = ret_part.split_once('(')
            && let Some((resp, _)) = rp.split_once(')')
        {
            let req_t = req.trim();
            let resp_t = resp.trim();
            svc.methods.push(ProtoMethod {
                name: mname.trim().to_string(),
                input_type: req_t.strip_prefix("stream ").unwrap_or(req_t).trim().to_string(),
                output_type: resp_t.strip_prefix("stream ").unwrap_or(resp_t).trim().to_string(),
                client_streaming: req_t.starts_with("stream "),
                server_streaming: resp_t.starts_with("stream "),
            });
        } else if let Some(msg) = cur_msg.as_mut()
            && let Some((lhs, rhs)) = line.trim_end_matches(';').split_once('=')
        {
            let parts: Vec<&str> = lhs.split_whitespace().collect();
            let num = rhs.trim().parse::<u64>().unwrap_or(0);
            if parts.len() >= 2 {
                let fname = parts[parts.len() - 1].to_string();
                let tname = parts[parts.len() - 2].to_string();
                let label = if parts.len() >= 3 && matches!(parts[0], "repeated" | "optional" | "required") {
                    match parts[0] {
                        "repeated" => "repeated",
                        "required" => "required",
                        _ => "optional",
                    }
                } else {
                    "optional"
                };
                msg.fields.push(ProtoField { name: fname, number: num, label, type_name: tname });
            }
        } else if let Some(en) = cur_enum.as_mut()
            && let Some((lhs, _)) = line.split_once('=')
        {
            let vname = lhs.trim();
            if !vname.is_empty() {
                en.values.push(vname.to_string());
            }
        }
    }

    if messages.is_empty() && services.is_empty() && enums.is_empty() && package.is_none() {
        return Err(FormatError::Malformed("no protobuf declarations found in text".into()));
    }
    Ok(ProtobufReport {
        sha256,
        file_size,
        encoding: "proto-idl",
        files: vec![ProtoFile { name: "<input>".into(), package, syntax, dependencies, messages, enums, services }],
    })
}

fn parse_protobuf(data: &[u8], sha256: String, file_size: usize) -> Result<ProtobufReport, FormatError> {
    if let Ok(text) = std::str::from_utf8(data)
        && (text.contains("syntax") || text.contains("message ") || text.contains("service "))
        && let Ok(rep) = parse_proto_text(text, sha256.clone(), file_size)
    {
        return Ok(rep);
    }

    // Try FileDescriptorSet (repeated field 1 length-delimited).
    let mut pos = 0usize;
    let mut files = Vec::new();
    let mut set_ok = true;
    while pos < data.len() {
        let Some((fno, wt, _, s)) = pb_read_field(data, &mut pos) else {
            set_ok = false;
            break;
        };
        if fno != 1 || wt != 2 {
            set_ok = false;
            break;
        }
        if let Some(fp) = pb_parse_file_proto(s) {
            files.push(fp);
        } else {
            set_ok = false;
            break;
        }
    }
    if set_ok && !files.is_empty() {
        return Ok(ProtobufReport { sha256, file_size, encoding: "file-descriptor-set", files });
    }
    if let Some(fp) = pb_parse_file_proto(data) {
        return Ok(ProtobufReport { sha256, file_size, encoding: "file-descriptor-proto", files: vec![fp] });
    }
    let _ = Reader::new(data);
    Err(FormatError::Malformed("not a valid protobuf FileDescriptorSet, FileDescriptorProto, or .proto IDL".into()))
}

// ---------------------------------------------------------------------------------------------
// Dispatch

/// Inspect an OpenAPI, AsyncAPI, GraphQL SDL, JSON Schema, or Protobuf/gRPC contract.
pub fn inspect(data: &[u8], opts: &ApiContractOptions) -> Result<ApiContractReport, FormatError> {
    if data.is_empty() {
        return Err(FormatError::Truncated("empty API contract input".into()));
    }
    let sha256 = sha256_lower(data);
    let file_size = data.len();

    match opts.format {
        ApiContractFormat::OpenApi => {
            let v: Value = serde_json::from_slice(data).map_err(|e| FormatError::Malformed(format!("invalid OpenAPI JSON: {e}")))?;
            parse_openapi(&v, sha256, file_size, opts).map(ApiContractReport::OpenApi)
        }
        ApiContractFormat::AsyncApi => {
            let v: Value = serde_json::from_slice(data).map_err(|e| FormatError::Malformed(format!("invalid AsyncAPI JSON: {e}")))?;
            parse_asyncapi(&v, sha256, file_size, opts).map(ApiContractReport::AsyncApi)
        }
        ApiContractFormat::JsonSchema => {
            let v: Value = serde_json::from_slice(data).map_err(|e| FormatError::Malformed(format!("invalid JSON Schema: {e}")))?;
            parse_json_schema(&v, sha256, file_size, opts).map(ApiContractReport::JsonSchema)
        }
        ApiContractFormat::GraphqlSdl => parse_graphql_sdl(data, sha256, file_size, opts).map(ApiContractReport::GraphqlContract),
        ApiContractFormat::Protobuf => parse_protobuf(data, sha256, file_size).map(ApiContractReport::Protobuf),
        ApiContractFormat::Auto => {
            if let Ok(v) = serde_json::from_slice::<Value>(data) {
                if v.get("openapi").is_some() || v.get("swagger").is_some() {
                    return parse_openapi(&v, sha256, file_size, opts).map(ApiContractReport::OpenApi);
                }
                if v.get("asyncapi").is_some() {
                    return parse_asyncapi(&v, sha256, file_size, opts).map(ApiContractReport::AsyncApi);
                }
                if v.get("$schema").is_some() || v.get("properties").is_some() || v.get("$defs").is_some() || v.get("definitions").is_some() {
                    return parse_json_schema(&v, sha256, file_size, opts).map(ApiContractReport::JsonSchema);
                }
            }
            if let Ok(text) = std::str::from_utf8(data) {
                let t = text.trim_start();
                if t.starts_with("syntax") || t.starts_with("package ") || t.contains("\nservice ") || t.starts_with("message ") {
                    return parse_protobuf(data, sha256, file_size).map(ApiContractReport::Protobuf);
                }
                if t.contains("type ") || t.contains("interface ") || t.contains("schema ") || t.contains("input ") || t.contains("enum ") {
                    return parse_graphql_sdl(data, sha256, file_size, opts).map(ApiContractReport::GraphqlContract);
                }
            }
            parse_protobuf(data, sha256, file_size).map(ApiContractReport::Protobuf)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pb_varint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn pb_str(out: &mut Vec<u8>, fno: u64, s: &str) {
        pb_varint(out, (fno << 3) | 2);
        pb_varint(out, s.len() as u64);
        out.extend_from_slice(s.as_bytes());
    }

    fn pb_msg(out: &mut Vec<u8>, fno: u64, body: &[u8]) {
        pb_varint(out, (fno << 3) | 2);
        pb_varint(out, body.len() as u64);
        out.extend_from_slice(body);
    }

    #[test]
    fn parses_openapi_with_same_doc_and_external_refs() {
        let doc = r##"{
            "openapi": "3.1.0",
            "info": {"title": "Orders API", "version": "2.0.0"},
            "paths": {
                "/orders": {
                    "get": {"operationId": "listOrders", "responses": {"200": {"description": "ok"}}},
                    "post": {"operationId": "createOrder", "requestBody": {"required": true}, "responses": {"201": {"description": "created"}}}
                },
                "/orders/legacy": {"$ref": "#/paths/~1orders"},
                "/external": {"$ref": "./other.json#/paths/~1ext"}
            },
            "components": {"schemas": {"Order": {"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}}}}
        }"##;
        let ApiContractReport::OpenApi(rep) = inspect(doc.as_bytes(), &ApiContractOptions::default()).unwrap() else { panic!("expected openapi") };
        assert_eq!(rep.openapi, "3.1.0");
        assert_eq!(rep.operations.len(), 4);
        assert_eq!(rep.operations[2].path, "/orders/legacy");
        assert_eq!(rep.operations[2].source_pointer, "/paths/~1orders/get");
        assert_eq!(rep.unresolved_ref_count, 1);
        assert_eq!(rep.schemas[0].name, "Order");
    }

    #[test]
    fn parses_asyncapi_graphql_json_schema_and_protobuf() {
        let async_doc = br##"{"asyncapi":"3.0.0","info":{"title":"Events","version":"1.0"},"channels":{"orders":{"address":"orders.v1"}},"operations":{"onOrder":{"action":"receive","channel":{"$ref":"#/channels/orders"}}}}"##;
        let ApiContractReport::AsyncApi(ar) = inspect(async_doc, &ApiContractOptions::default()).unwrap() else { panic!("expected asyncapi") };
        assert_eq!(ar.channels.len(), 1);
        assert_eq!(ar.operations[0].action, "receive");

        let gql = b"type Query { order(id: ID!): Order }\ntype Order { id: ID! total: Int! }\n";
        let ops = b"query GetOrder($id: ID!) { myOrder: order(id: $id) { id ...OrderFields } }\n";
        let ApiContractReport::GraphqlContract(gr) =
            inspect(gql, &ApiContractOptions { format: ApiContractFormat::GraphqlSdl, operations_sdl: Some(ops.to_vec()), ..ApiContractOptions::default() })
                .unwrap()
        else {
            panic!("expected graphql")
        };
        assert_eq!(gr.model_roots.query.as_deref(), Some("Query"));
        assert_eq!(gr.types.len(), 2);
        assert!(gr.field_bindings.iter().any(|b| b.alias.as_deref() == Some("myOrder") && b.known_on_owner));
        assert_eq!(gr.fragment_spreads[0].fragment_name, "OrderFields");

        let js = br##"{"$schema":"https://json-schema.org/draft/2020-12/schema","title":"Item","type":"object","required":["id"],"properties":{"id":{"type":"string"},"meta":{"$ref":"#/$defs/Meta"}},"$defs":{"Meta":{"type":"object"}}}"##;
        let ApiContractReport::JsonSchema(jr) = inspect(js, &ApiContractOptions::default()).unwrap() else { panic!("expected json schema") };
        assert_eq!(jr.title.as_deref(), Some("Item"));
        assert_eq!(jr.refs.len(), 1);
        assert!(!jr.refs[0].external);

        // Binary FileDescriptorSet
        let mut method = Vec::new();
        pb_str(&mut method, 1, "GetOrder");
        pb_str(&mut method, 2, ".orders.OrderReq");
        pb_str(&mut method, 3, ".orders.OrderResp");
        pb_varint(&mut method, 6 << 3);
        pb_varint(&mut method, 1);
        let mut svc = Vec::new();
        pb_str(&mut svc, 1, "OrderService");
        pb_msg(&mut svc, 2, &method);
        let mut fp = Vec::new();
        pb_str(&mut fp, 1, "orders.proto");
        pb_str(&mut fp, 2, "orders");
        pb_msg(&mut fp, 6, &svc);
        pb_str(&mut fp, 12, "proto3");
        let mut fds = Vec::new();
        pb_msg(&mut fds, 1, &fp);

        let ApiContractReport::Protobuf(pr) = inspect(&fds, &ApiContractOptions::default()).unwrap() else { panic!("expected protobuf") };
        assert_eq!(pr.encoding, "file-descriptor-set");
        assert_eq!(pr.files[0].services[0].methods[0].name, "GetOrder");
        assert!(pr.files[0].services[0].methods[0].server_streaming);

        for m in breakitdown_testkit::mutations(&fds).into_iter().step_by(6) {
            let _ = inspect(&m, &ApiContractOptions::default());
        }
    }

    #[test]
    fn graphql_deeply_nested_list_type_does_not_stack_overflow() {
        let nested = format!("type Query {{ f: {}String{} }}\n", "[".repeat(1000), "]".repeat(1000));
        let res = inspect(nested.as_bytes(), &ApiContractOptions { format: ApiContractFormat::GraphqlSdl, ..ApiContractOptions::default() });
        assert!(res.is_ok());
    }
}
