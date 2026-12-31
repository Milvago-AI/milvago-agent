//! Signed declarative detection data; never a source of policy authority.
use crate::{Envelope, Result, State, Store};
use base64::{Engine, engine::general_purpose::STANDARD};
use milvago_browser_agent::Timestamp;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
};
// Catalog capability level; the signed server floor must match this generation.
pub const ENGINE_VERSION: &str = "0.9.0";
#[path="detection_proxy.rs"]
mod proxy_contract;
pub use proxy_contract::{ProxyApplications,ProxyApplication,ApplicationKind,ApplicationSigning,ApplicationOrigin,ApplicationBuild,ExecutableBuild,QualifiedSystem,SystemArchitecture,ApplicationRoute};
#[derive(Default, Serialize, Deserialize)]
pub struct Cache {
    pub revision: u64,
    pub content_hash: String,
    pub envelope: Option<Envelope>,
    pub attempted_at: Option<Timestamp>,
    #[serde(default)]
    pub health: Vec<Value>,
    #[serde(default)]
    pub event_receipts: Vec<Value>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Engines {
    pub extension: String,
    pub bridge: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub kind: String,
    pub schema: u32,
    pub revision: u64,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
    pub min_engine: Engines,
    pub content_hash: String,
    pub content: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dom {
    pub editor: String,
    pub send: String,
    pub response: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub method: String,
    pub host: String,
    pub path: String,
    #[serde(default)]
    pub text_path: String,
    /// Candidate paths for the prompt text, tried in order, the first that yields text
    /// winning. One route can carry two body shapes - a provider may name it
    /// `content[*].text` when a thread opens and `messageInput[*].text` afterwards -
    /// and two rules cannot settle that: they match on method, host and path alone,
    /// and two matches make the observation ambiguous rather than picking one. When
    /// this list is not empty it supersedes `text_path` entirely.
    #[serde(default)]
    pub text_paths: Vec<String>,
    /// The text paths that hold an attachment or a pasted block rather than the typed
    /// draft (claude.ai's `2.15.4`). Content control lets a confirmed paste cover these,
    /// and only these: the draft is covered by the send just approved. Each one is also
    /// one of `text_paths`. Omitted when empty, for the reason `effort_path` records below.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachment_paths: Vec<String>,
    #[serde(default)]
    pub model_path: String,
    /// Where the request states the reasoning effort it asked for. Providers name it
    /// differently (`effort`, `thinking_effort`), so it is a path like the others.
    /// Tolerated before any catalog uses it: `Dom` and `Network` refuse unknown
    /// fields, so a catalog published with a field an older agent does not know is
    /// rejected outright. The signed `min_engine` floor is checked before content;
    /// declare and ship new fields with the matching engine before the catalogue.
    #[serde(default)]
    pub effort_path: String,
    #[serde(default)]
    pub conversation_path: String,
    /// Where the conversation identifier sits in the request PATH, as a zero-based
    /// segment index, for providers that never put it in the body: claude.ai states it
    /// only as `/api/organizations/<org>/chat_conversations/<uuid>/completion`. The
    /// body path keeps precedence. Declared here before any catalog uses it, for the
    /// reason `effort_path` records above: `Network` refuses unknown fields, so a
    /// catalog carrying a field this agent does not know is rejected whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_url_segment: Option<usize>,
    /// Form fields that carry a whole JSON document of their own. Anonymous/mobile
    /// ChatGPT sends `application/x-www-form-urlencoded` whose `imageAttachments` and
    /// `conversationState` are documents: without naming them, no path can descend
    /// into them. Named rather than guessed - a prompt that happens to be JSON would
    /// otherwise turn into an object and lose its text silently.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub json_fields: Vec<String>,
    /// Where the request states the names of the attached files. The only route where
    /// the composer exposes no file picker to intercept. Never their contents.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub files_path: String,
    /// What the route carries. Absent or "prompt": a send, which observation reads and
    /// which content control holds to the approved text. "file": an upload, which the
    /// file-send block seals and which observation ignores — observing it would produce
    /// a request event of zero characters.
    /// "paste": the upload a provider makes at paste time for a long paste, which content
    /// control holds to a paste the agent approved and which observation ignores too.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    /// The account state the route itself implies: "signed_out" for a send route only
    /// reachable without an account (anonymous ChatGPT's `/unauth-mweb/`), "signed_in"
    /// for one that requires it. A property of the measured route, never inferred from a
    /// page. Declared before any catalog carries it, for the reason `effort_path`
    /// records above.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session: String,
    /// A form field carrying the whole message as one JSON document, which then becomes
    /// the body every path of the rule reads, as in `<field>=<json>`. Its name may
    /// hold a dot, which no path segment can name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub form_field: String,
    /// A request header holding JSON from which `model_path` reads the model instead of
    /// the body, for a provider that states it nowhere else. Lower case.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model_header: String,
    /// Opaque model identifiers mapped to canonical names. An identifier the map does not
    /// know is reported as `<provider>:<id>`, so the canonical names never hold `:`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub model_map: BTreeMap<String, String>,
    /// "protobuf" for a route that sends one binary protobuf message (claude.ai's
    /// `PerformAction`): its paths then name field numbers, every field read as a list.
    /// Omitted when empty, for the reason `effort_path` records above.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub body_format: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub id: String,
    pub label: String,
    pub domains: Vec<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub conversation_path: String,
    #[serde(default)]
    pub conversation_segment: usize,
    /// Further page paths of a conversation, same segment: signed-out ChatGPT moves to
    /// `/uc/<id>` where a signed-in account uses `/c/<id>`. Declared before any catalog
    /// carries it, for the reason `effort_path` records above.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conversation_paths: Vec<String>,
    pub dom: Dom,
    #[serde(default)]
    pub network: Vec<Network>,
    pub qualified_at: String,
    /// Hosts the provider's page may load under content control besides its own domain
    /// and subdomains: claude.ai serves its interface from `assets-proxy.anthropic.com`,
    /// a different registrable domain. Allowed to be LOADED, never covered — no content
    /// script, no attribution. Measured on the site, never assumed. Declared before any
    /// catalog carries it, for the reason `effort_path` records above: `Provider` refuses
    /// unknown fields, so a catalog naming a host an older agent does not know would be
    /// rejected whole. Omitted when empty so today's catalogs keep their bytes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asset_hosts: Vec<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeTool {
    pub id: String,
    pub platform: String,
    pub qualified_versions: Vec<String>,
    pub parser: String,
    #[serde(default)]
    pub telemetry_text_qualified_versions: Vec<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Heuristics {
    pub keys: Vec<String>,
    pub mime_types: Vec<String>,
}
/// An AI platform the catalogue names without covering it: no selector, no network rule,
/// nothing read from the page. The browser service worker reports only that the host was
/// reached.
///
/// It is a section of its own and never merges into `providers`, which is the safety
/// property: nothing here can reach the content-script registration, so naming a platform
/// cannot inject capture into a site this edition carries no qualification for.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownPlatform {
    pub id: String,
    pub label: String,
    pub domains: Vec<String>,
    /// Path prefixes, for a platform living under a path of a host that is not itself an
    /// AI product. Absent means the whole host counts.
    #[serde(default)]
    pub paths: Vec<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Content {
    pub providers: Vec<Provider>,
    #[serde(default)]
    pub native_tools: Vec<NativeTool>,
    pub heuristics: Heuristics,
    /// `skip_serializing_if` matters as much as `default` here: this agent re-serializes
    /// the catalogue on its way to the extension, and emitting `known_platforms: []` for a
    /// catalogue that never named one would hand an older peer a document it refuses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_platforms: Vec<KnownPlatform>,
    /// Versioned qualifications for the private proxy, never browser capture rules.
    #[serde(default,skip_serializing_if="Option::is_none",deserialize_with="proxy_contract::present")]
    pub proxy_applications:Option<ProxyApplications>,
}
pub struct Catalog {
    pub header: Header,
    pub content: Content,
}
fn token(v: &str, max: usize) -> bool {
    !v.is_empty()
        && v.len() <= max
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}
fn version(v: &str) -> Option<Vec<u32>> {
    let n: Vec<_> = v.split('.').map(str::parse::<u32>).collect();
    if n.len() != 3 {
        return None;
    }
    n.into_iter()
        .collect::<std::result::Result<Vec<_>, _>>()
        .ok()
}
pub(crate) fn path(v: &str) -> bool {
    v.is_empty()
        || (v.starts_with('/')
            && v.len() <= 256
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/_.*-".contains(&b))
            && v.matches('*').count() <= 8)
}
// The form field, model header and model map of a network rule, bounded like the
// engine and the server bound them. A header named without a path would read nothing.
fn model_source_ok(n: &Network) -> bool {
    let name = |v: &str, extra: &[u8]| {
        !v.is_empty()
            && v.len() <= 64
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
    };
    let reserved = |v: &str| matches!(v, "__proto__" | "constructor" | "prototype");
    let header = |v: &str| v.bytes().all(|b| !b.is_ascii_uppercase());
    (n.form_field.is_empty() || (name(&n.form_field, b"._-") && !reserved(&n.form_field)))
        && (n.model_header.is_empty()
            || (name(&n.model_header, b"-") && header(&n.model_header) && !n.model_path.is_empty()))
        && n.model_map.len() <= 32
        && n.model_map.iter().all(|(id, canonical)| {
            name(id, b"._-")
                && !reserved(id)
                && name(canonical, b"._-")
                && canonical.as_bytes()[0].is_ascii_alphanumeric()
        })
}
fn json_path(v: &str) -> bool {
    if v.is_empty() {
        return true;
    }
    if v.len() > 256 {
        return false;
    }
    let parts: Vec<_> = v.split('.').collect();
    parts.len() <= 12
        && parts.into_iter().all(|p| {
            // The wildcard suffix must be stripped before the reserved-name check too:
            // "__proto__[*]" is the same prototype-pollution key as "__proto__" once a
            // JSON path is walked with valuesAt()-style array wildcards.
            let base = p.strip_suffix("[*]").unwrap_or(p);
            token(base, 64) && !matches!(base, "__proto__" | "constructor" | "prototype")
        })
}
// Provider ids and heuristic keys share Go's stricter detectionID grammar
// (lowercase-start, then lowercase/digit/dot/underscore/hyphen only) rather than
// the more permissive version-string token() grammar, which also allows uppercase.
pub(crate) fn identifier(v: &str) -> bool {
    let mut bytes = v.bytes();
    match bytes.next() {
        Some(b) if b.is_ascii_lowercase() || b.is_ascii_digit() => {}
        _ => return false,
    }
    v.len() <= 64 && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}
// Ids Go reserves for compiled native-tool parsers: a browser provider must never
// claim one, or the two catalogues (browser providers vs. native tools) collide.
const RESERVED_PROVIDER_IDS: [&str; 4] =
    ["codex", "claude-code", "claude-desktop", "claude-desktop-agent"];
// The closed set of native tools and parsers Go has actually compiled support for.
const NATIVE_TOOL_IDS: [&str; 3] = ["claude-code", "codex", "claude-desktop"];
const NATIVE_TOOL_PARSERS: [&str; 2] = ["otlp-v1", "claude-desktop-v1"];
fn validate_native_tools(c: &Content) -> Result<()> {
    for n in &c.native_tools {
        if !NATIVE_TOOL_IDS.contains(&n.id.as_str())
            || !NATIVE_TOOL_PARSERS.contains(&n.parser.as_str())
            || !matches!(n.platform.as_str(), "windows" | "linux")
            || n.qualified_versions.len() > 128
            || n.telemetry_text_qualified_versions.len() > 128
            || !n
                .qualified_versions
                .iter()
                .chain(&n.telemetry_text_qualified_versions)
                .all(|v| token(v, 64))
            // No raw-text qualification has yet been demonstrated on a real managed
            // tool (mirrors Go's unconditional 409 qualification_required gate).
            || !n.telemetry_text_qualified_versions.is_empty()
        {
            return Err("invalid native qualification".into());
        }
    }
    Ok(())
}

fn validate_known_platforms(c: &Content) -> Result<()> {
    // Known platforms are checked among themselves only. A host named here that is also a
    // covered provider is NOT refused: the editions cover different providers while a
    // published catalogue carries the same bytes to both, so refusing the overlap would
    // make a document valid on one side and impossible on the other. The overlap is
    // settled where the catalogue is consumed — a covered provider silences presence for
    // that host.
    if c.known_platforms.len() > 256 {
        return Err("catalog size invalid".into());
    }
    let mut platform_ids = BTreeSet::new();
    let mut platform_domains = BTreeSet::new();
    for p in &c.known_platforms {
        if !identifier(&p.id)
            || !platform_ids.insert(&p.id)
            || p.label.is_empty()
            || p.label.len() > 100
            || p.label.chars().any(char::is_control)
            || p.domains.is_empty()
            || p.domains.len() > 8
            || p.paths.len() > 8
            || !p.paths.iter().all(|s| path(s) && !s.is_empty())
        {
            return Err("invalid known platform".into());
        }
        for d in &p.domains {
            if !crate::domain_ok(d) || !platform_domains.insert(d) {
                return Err("invalid known platform domain".into());
            }
        }
    }
    Ok(())
}

fn validate_provider_rules(p: &Provider) -> Result<()> {
    for s in [&p.dom.editor, &p.dom.send, &p.dom.response] {
        if s.len() > 512 || s.chars().any(char::is_control) || (!s.is_empty() && s.trim() != s)
        {
            return Err("invalid selector".into());
        }
    }
    for n in &p.network {
        if !matches!(n.method.as_str(), "POST" | "PUT")
            || !crate::domain_ok(&n.host)
            // A network rule may only observe a host the provider itself
            // declared as a domain or alias; it must never reach into another
            // provider's traffic or an undeclared third-party host.
            || !(p.domains.contains(&n.host) || p.aliases.contains(&n.host))
            || !path(&n.path)
            || n.path.is_empty()
            || ![&n.text_path, &n.model_path, &n.effort_path, &n.conversation_path]
                .into_iter()
                .chain(n.text_paths.iter())
                .all(|s| json_path(s))
            // Bounded like every other list in the catalog: a rule naming
            // candidate paths without end would let one request be scanned
            // arbitrarily many times. An empty entry is refused rather than
            // skipped: it would shorten the list without saying so.
            || n.text_paths.len() > 4
            || n.text_paths.iter().any(String::is_empty)
            || n.attachment_paths.len() > 4
            || n.attachment_paths.iter().any(|a| !n.text_paths.contains(a))
            || n.conversation_url_segment.is_some_and(|s| s > 16)
            || !json_path(&n.files_path)
            || !matches!(n.kind.as_str(), "" | "prompt" | "file" | "paste")
            || !matches!(n.session.as_str(), "" | "signed_in" | "signed_out")
            || !matches!(n.body_format.as_str(), "" | "protobuf")
            // A field name, not a path: unwrapping only ever applies at the root of
            // the body, where a form puts its fields. The reserved names are refused
            // here as the engine refuses them.
            || n.json_fields.len() > 4
            || n.json_fields.iter().any(|f| {
                f.is_empty()
                    || f.len() > 64
                    || !f.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                    || matches!(f.as_str(), "__proto__" | "constructor" | "prototype")
            })
            || !model_source_ok(n)
        {
            return Err("invalid network rule".into());
        }
    }
    Ok(())
}

pub fn validate(c: &Content) -> Result<()> {
    if c.proxy_applications.as_ref().is_some_and(|apps|!apps.validate(&c.providers.iter().map(|p|p.id.as_str()).collect())){
        return Err("invalid application proxy qualifications".into());
    }
    if c.providers.is_empty()
        || c.providers.len() > 128
        || c.native_tools.len() > 32
        || c.heuristics.keys.len() > 16
        || c.heuristics.mime_types.len() > 8
    {
        return Err("catalog size invalid".into());
    }
    let mut ids = BTreeSet::new();
    let mut domains = BTreeSet::new();
    let mut asset_hosts = BTreeSet::new();
    for p in &c.providers {
        if !identifier(&p.id)
            || RESERVED_PROVIDER_IDS.contains(&p.id.as_str())
            || !ids.insert(&p.id)
            || p.label.is_empty()
            || p.label.len() > 100
            || p.label.chars().any(char::is_control)
            || p.domains.is_empty()
            || p.domains.len() + p.aliases.len() > 32
            || !path(&p.conversation_path)
            || p.conversation_paths.len() > 4
            || !p.conversation_paths.iter().all(|s| path(s) && !s.is_empty())
            || p.conversation_segment > 16
            || p.network.len() > 32
            || p.asset_hosts.len() > 8
        {
            return Err("invalid provider".into());
        }
        for d in p.domains.iter().chain(&p.aliases) {
            if !crate::domain_ok(d) || !domains.insert(d) {
                return Err("invalid catalog domain".into());
            }
        }
        // An asset host is a hostname like the others, named once in the whole catalog.
        // It must not be a covered domain or alias of ANY provider — checked after the
        // loop, once every provider has declared its own — or a page could be allowed
        // to call another provider's site and carry data across.
        for h in &p.asset_hosts {
            if !crate::domain_ok(h) || !asset_hosts.insert(h) {
                return Err("invalid asset host".into());
            }
        }
        validate_provider_rules(p)?;
        Timestamp::parse_rfc3339(&p.qualified_at)?;
    }
    if asset_hosts.iter().any(|h| domains.contains(h)) {
        return Err("asset host is a covered domain".into());
    }
    validate_native_tools(c)?;
    validate_known_platforms(c)?;
    if !c.heuristics.keys.iter().all(|k| identifier(k))
        || !c
            .heuristics
            .mime_types
            .iter()
            .all(|m| matches!(m.as_str(), "text/event-stream" | "application/json"))
    {
        return Err("invalid heuristics".into());
    }
    Ok(())
}
pub fn verify(
    envelope: &Envelope,
    key: &str,
    minimum: u64,
    held_hash: &str,
    now: Timestamp,
) -> Result<Catalog> {
    if envelope.payload.len() > 1024 * 1024 {
        return Err("catalog envelope exceeds limit".into());
    }
    let bytes = STANDARD.decode(&envelope.payload)?;
    let key: [u8; 32] = STANDARD
        .decode(key)?
        .try_into()
        .map_err(|_| "invalid catalog key")?;
    VerifyingKey::from_bytes(&key)?.verify_strict(
        &bytes,
        &Signature::from_slice(&STANDARD.decode(&envelope.signature)?)?,
    )?;
    let h: Header = serde_json::from_slice(&bytes)?;
    if h.kind != "detection_catalog"
        || h.schema != 1
        || h.revision == 0
        || h.revision < minimum
        || h.expires_at <= now
        || h.issued_at > now + time::Duration::seconds(60)
        || h.expires_at <= h.issued_at
        || h.expires_at - h.issued_at > time::Duration::days(7)
    {
        return Err("catalog authority invalid or expired".into());
    }
    let engine = version(ENGINE_VERSION).unwrap();
    if ![&h.min_engine.bridge, &h.min_engine.extension]
        .into_iter()
        .all(|v| version(v).is_some_and(|v| v <= engine))
    {
        return Err("catalog requires newer engine".into());
    }
    let raw = STANDARD.decode(&h.content)?;
    let hash = crate::sha256_hex(&raw);
    if raw.len() > 512 * 1024
        || hash != h.content_hash
        || (h.revision == minimum && !held_hash.is_empty() && hash != held_hash)
    {
        return Err("catalog content changed".into());
    }
    let content: Content = serde_json::from_slice(&raw)?;
    if let Some(apps)=&content.proxy_applications{
        if version(&h.min_engine.bridge).is_none_or(|v|v<version(apps.minimum_bridge()).unwrap()){
            return Err("application proxy qualifications require their declared bridge engine generation".into());
        }
    }
    validate(&content)?;
    Ok(Catalog { header: h, content })
}
pub fn cached(state: &State) -> Result<Catalog> {
    crate::shadow::cached(state)?;
    #[cfg(feature="hybrid-channel")]
    if let Some(binding)=&state.hybrid {
        binding.verify_catalog(state.detection.revision,state.detection.envelope.as_ref().ok_or("catalog missing")?,binding.catalog_proof.as_ref().ok_or("catalog proof missing")?)?;
    }
    verify(
        state.detection.envelope.as_ref().ok_or("catalog missing")?,
        &state.public_key,
        state.detection.revision,
        &state.detection.content_hash,
        Timestamp::now(),
    )
}
fn same(a: &State, b: &State) -> bool {
    a.device_id == b.device_id
        && a.credential == b.credential
        && a.public_key == b.public_key
        && a.server_url == b.server_url
}
pub fn refresh_home(home: &Path) -> Result<()> {
    let snapshot = {
        let store = Store::open(home)?;
        let mut s = store.load()?;
        crate::shadow::cached(&s)?;
        if s.detection
            .attempted_at
            .is_some_and(|t| t <= Timestamp::now() && Timestamp::now() - t < time::Duration::seconds(60))
        {
            return Ok(());
        }
        s.detection.attempted_at = Some(Timestamp::now());
        store.save(&s)?;
        s
    };
    let request = crate::device_request(&snapshot, reqwest::Method::GET, "/v3/detection-catalog")?;
    #[cfg(feature="hybrid-channel")]
    let request=if snapshot.hybrid.is_some(){request.timeout(std::time::Duration::from_secs(20))}else{request};
    let response=request.send()?;
    if matches!(response.status().as_u16(), 401 | 403) {
        let store = Store::open(home)?;
        let mut s = store.load()?;
        if same(&snapshot, &s) {
            crate::shadow::revoke_authorization(&mut s);
            s.detection.envelope = None;
            store.save(&s)?
        }
        return Err("catalog authorization refused".into());
    }
    let mut bytes = Vec::new();
    response
        .error_for_status()?
        .take(1400 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 1400 * 1024 {
        return Err("catalog response exceeds limit".into());
    }
    #[cfg(feature="hybrid-channel")]
    let (envelope,proof)=if snapshot.hybrid.is_some(){
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Delivery{catalog:Envelope,proof:[String;3]}
        let delivery:Delivery=serde_json::from_slice(&bytes)?;
        (delivery.catalog,Some(delivery.proof))
    }else{(serde_json::from_slice::<Envelope>(&bytes)?,None)};
    #[cfg(not(feature="hybrid-channel"))]
    let envelope: Envelope = serde_json::from_slice(&bytes)?;
    let store = Store::open(home)?;
    let mut s = store.load()?;
    if !same(&snapshot, &s) || snapshot.authorization_generation != s.authorization_generation {
        return Err("catalog installation changed".into());
    }
    let c = verify(
        &envelope,
        &s.public_key,
        s.detection.revision,
        &s.detection.content_hash,
        Timestamp::now(),
    )?;
    #[cfg(feature="hybrid-channel")]
    if let Some(binding)=&mut s.hybrid{
        binding.verify_catalog(c.header.revision,&envelope,proof.as_ref().ok_or("catalog proof absent")?)?;
        binding.catalog_proof=proof;
    }
    s.detection.revision = c.header.revision;
    s.detection.content_hash = c.header.content_hash;
    s.detection.envelope = Some(envelope);
    store.save(&s)
}
pub fn browser(state: &State) -> Value {
    match cached(state) {
        Ok(c) => {
            json!({"ok":true,"catalog":c.content,"revision":c.header.revision,"expires_at":c.header.expires_at,"catalog_state":"ok","excluded_domains":[crate::trusted_url(&state.server_url).ok().and_then(|u|u.host_str().map(str::to_string))]})
        }
        Err(_) => {
            json!({"ok":true,"catalog":null,"revision":0,"catalog_state":if state.detection.revision>0{"stale"}else{"missing"}})
        }
    }
}

pub(crate) fn validate_health(policy:&crate::shadow::ShadowPolicy,origin:&str,batch:&Value,tool:&str)->Result<()>{
    if !crate::shadow::BROWSER_TOOLS.contains(&tool)
        || batch["tool"] != tool
        || serde_json::to_vec(batch)?.len() > 65536
    {
        return Err("invalid health batch".into());
    }
    let obj = batch.as_object().ok_or("invalid health object")?;
    if obj.keys().any(|k| {
        ![
            "id",
            "tool",
            "extension_version",
            "catalog_revision",
            "catalog_state",
            "window_start",
            "window_end",
            "providers",
            "candidates",
        ]
        .contains(&k.as_str())
    }) {
        return Err("unexpected health field".into());
    }
    uuid::Uuid::parse_str(batch["id"].as_str().ok_or("health id missing")?)?;
    if !token(batch["extension_version"].as_str().unwrap_or(""), 32)
        || batch["catalog_revision"].as_u64().is_none()
        || !matches!(
            batch["catalog_state"].as_str(),
            Some("ok" | "missing" | "stale")
        )
    {
        return Err("invalid health metadata".into());
    }
    let start = Timestamp::parse_rfc3339(
        batch["window_start"]
            .as_str()
            .ok_or("health start missing")?,
    )?;
    let end =
        Timestamp::parse_rfc3339(batch["window_end"].as_str().ok_or("health end missing")?)?;
    if start > end
        || end - start > time::Duration::days(1)
        || end > Timestamp::now() + time::Duration::minutes(1)
        || start < Timestamp::now() - time::Duration::days(30)
    {
        return Err("invalid health window".into());
    }
    let providers = batch["providers"]
        .as_array()
        .ok_or("health counters missing")?;
    let candidates = batch["candidates"]
        .as_array()
        .ok_or("health candidates missing")?;
    if providers.len() > 128 || candidates.len() > 128 {
        return Err("health cardinality exceeded".into());
    }
    for row in providers {
        let o = row.as_object().ok_or("health counter invalid")?;
        if o.len() != 6
            || !token(row["provider"].as_str().unwrap_or(""), 64)
            || ![
                "navigations",
                "prompts_network",
                "prompts_dom",
                "responses_dom",
                "candidates",
            ]
            .into_iter()
            .all(|k| row[k].as_u64().is_some_and(|v| v <= 1_000_000))
        {
            return Err("health counter invalid".into());
        }
    }
    if !candidates.is_empty() && policy.config["discovery"]["enabled"] != true {
        return Err("discovery disabled".into());
    }
    let server = crate::trusted_url(origin)?;
    for row in candidates {
        let o = row.as_object().ok_or("candidate invalid")?;
        let domain = row["domain"].as_str().unwrap_or("");
        if o.len() != 3
            || !crate::domain_ok(domain)
            || server.host_str() == Some(domain)
            || policy.config["discovery"]["ignored_domains"]
                .as_array()
                .is_some_and(|a| a.iter().any(|d| d == domain))
            || !row["count"]
                .as_u64()
                .is_some_and(|n| n > 0 && n <= 1_000_000)
            || !row["signals"].as_array().is_some_and(|s| {
                !s.is_empty()
                    && s.len() <= 2
                    && s.iter()
                        .all(|v| matches!(v.as_str(), Some("json_keys" | "sse")))
            })
        {
            return Err("candidate invalid".into());
        }
    }
    Ok(())
}
/// Answers whether the batch actually changed, so a conditional save upstream can tell
/// a real edit from a no-op pass over an already-restricted queue.
pub(crate) fn restrict_health(batch:&mut Value,policy:Option<&crate::shadow::ShadowPolicy>)->bool{
    if policy.is_none_or(|p|p.config["discovery"]["enabled"]!=true){
        // Absent counts as a change: the key is about to appear.
        let changed=batch["candidates"].as_array().is_none_or(|rows|!rows.is_empty());
        batch["candidates"]=json!([]);
        return changed;
    }
    if let (Some(rows),Some(policy))=(batch["candidates"].as_array_mut(),policy){
        let before=rows.len();
        rows.retain(|row|!policy.config["discovery"]["ignored_domains"].as_array().is_some_and(|a|a.iter().any(|d|d==&row["domain"])));
        return rows.len()!=before;
    }
    false
}
pub(crate) fn restrict_health_queue(state:&mut State)->bool{
    let policy=crate::shadow::cached(state).ok();
    let mut changed=false;
    #[cfg(target_os = "macos")]
    {
        // A Mac can be offline longer than the server's 30-day observation
        // window. One expired row would otherwise reject the whole heartbeat.
        let cutoff = Timestamp::now() - time::Duration::days(30);
        let before = state.detection.health.len();
        state.detection.health.retain(|batch| {
            batch["window_start"].as_str()
                .and_then(|v| Timestamp::parse_rfc3339(v).ok())
                .is_some_and(|start| start >= cutoff)
        });
        changed |= state.detection.health.len() != before;
    }
    for batch in &mut state.detection.health{changed|=restrict_health(batch,policy.as_ref());}
    changed
}
/// Queue one health batch. Answers whether the state actually changed, so a caller
/// can skip re-encrypting the whole store for nothing: the extension re-sends a batch
/// until its id comes back in `accepted_health_ids`, so the duplicate path below is the
/// common one, not the exception.
pub fn enqueue_health(state: &mut State, batch: &Value, tool: &str) -> Result<bool> {
    let policy=crate::shadow::cached(state)?;
    validate_health(&policy,&state.server_url,batch,tool)?;
    if state
        .detection
        .health
        .iter()
        .any(|b| b["id"] == batch["id"])
    {
        return Ok(false);
    }
    if state.detection.health.len() >= 64 {
        return Err("health queue full".into());
    }
    state.detection.health.push(batch.clone());
    Ok(true)
}
pub fn flush_health_home(home: &Path) -> Result<()> {
    let state = {let store=Store::open(home)?;let mut state=store.load()?;
        // Re-encrypting the whole store on every flush tick is only worth it when
        // the narrowing actually removed something.
        if restrict_health_queue(&mut state){store.save(&state)?;}state};
    if state.detection.health.is_empty() {
        return Ok(());
    }
    let batches: Vec<_> = state.detection.health.iter().take(8).collect();
    let response = crate::device_request(&state, reqwest::Method::POST, "/v2/heartbeat")?
        .json(&json!({"detector_health":batches}))
        .send()?
        .error_for_status()?;
    let reply: Value = crate::bounded_json(response, 64 * 1024)?;
    let accepted = reply["accepted_health_ids"]
        .as_array()
        .ok_or("health acknowledgement missing")?;
    let store = Store::open(home)?;
    let mut current = store.load()?;
    if !same(&state, &current) {
        return Err("health identity changed".into());
    }
    current
        .detection
        .health
        .retain(|b| !accepted.contains(&b["id"]) || !batches.iter().any(|s| s["id"] == b["id"]));
    store.save(&current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    fn signed(content: Content, revision: u64, now: Timestamp) -> (Envelope, String, Header) {
        let raw = serde_json::to_vec(&content).unwrap();
        let h = Header {
            kind: "detection_catalog".into(),
            schema: 1,
            revision,
            issued_at: now,
            expires_at: now + time::Duration::hours(1),
            min_engine: Engines {
                extension: ENGINE_VERSION.into(),
                bridge: ENGINE_VERSION.into(),
            },
            content_hash: crate::sha256_hex(&raw),
            content: STANDARD.encode(raw),
        };
        signed_header(h)
    }
    fn signed_header(h: Header) -> (Envelope, String, Header) {
        let key = SigningKey::from_bytes(&[67; 32]);
        let bytes = serde_json::to_vec(&h).unwrap();
        (
            Envelope {
                payload: STANDARD.encode(&bytes),
                signature: STANDARD.encode(key.sign(&bytes).to_bytes()),
            },
            STANDARD.encode(key.verifying_key().as_bytes()),
            h,
        )
    }
    fn proxy_catalogue_resign(header:&Header)->(Envelope,String){
        let key=SigningKey::from_bytes(&[71;32]);let bytes=serde_json::to_vec(header).unwrap();
        (Envelope{payload:STANDARD.encode(&bytes),signature:STANDARD.encode(key.sign(&bytes).to_bytes())},STANDARD.encode(key.verifying_key().as_bytes()))
    }
    #[test]
    fn proxy_catalogue_binary_schema_requires_its_own_signed_floor_and_full_content_signature(){
        let now=Timestamp::now();let mut content=factory();
        content.proxy_applications=Some(serde_json::from_value(json!({"schema":2,"applications":[{
            "id":"fixture-app","kind":"native","tool":"fixture-app","platform":"macos",
            "signing":{"origin":"developer_id","team_id":"AAAAAAAAAA","identifier":"fixture-cli"},
            "builds":[{"executable":{"version":"1.2.3"},"cdhashes":["11".repeat(20)],"systems":[{"version":"26.1","build":"25B77","architecture":"arm64"}]}],
            "routes":[{"provider":"chatgpt","codec":"fixture-json-v1","codec_revision":1,"hosts":["api.example.test"]}]
        }]})).unwrap());
        let(_,_,mut header)=signed(content,3,now);header.min_engine.extension="0.7.0".into();
        for(floor,accepted)in[("0.7.0",false),("0.8.0",false),("0.9.0",true),("1.0.0",false)]{
            header.min_engine.bridge=floor.into();let(envelope,key)=proxy_catalogue_resign(&header);
            assert_eq!(verify(&envelope,&key,3,"",now).is_ok(),accepted);
        }
        header.min_engine.bridge="0.9.0".into();let(envelope,key)=proxy_catalogue_resign(&header);
        let mut changed:Value=serde_json::from_slice(&STANDARD.decode(&header.content).unwrap()).unwrap();
        changed["proxy_applications"]["applications"][0]["builds"][0]["executable"]["version"]=json!("1.2.4");
        let raw=serde_json::to_vec(&changed).unwrap();header.content=STANDARD.encode(&raw);header.content_hash=crate::sha256_hex(&raw);
        let forged=Envelope{payload:STANDARD.encode(serde_json::to_vec(&header).unwrap()),signature:envelope.signature};
        assert!(verify(&forged,&key,3,"",now).is_err());let(valid,key)=proxy_catalogue_resign(&header);assert!(verify(&valid,&key,3,"",now).is_ok());
    }
    #[test]
    fn proxy_catalogue_signed_presence_requires_new_bridge_floor_but_legacy_bytes_stay_omitted(){
        let now=Timestamp::now();let mut content=factory();
        assert!(!serde_json::to_value(&content).unwrap().as_object().unwrap().contains_key("proxy_applications"));
        let(_,_,mut legacy)=signed(content.clone(),3,now);
        legacy.min_engine=Engines{extension:"0.7.0".into(),bridge:"0.7.0".into()};
        let(envelope,key)=proxy_catalogue_resign(&legacy);assert!(verify(&envelope,&key,3,"",now).is_ok());
        content.proxy_applications=Some(ProxyApplications{schema:1,applications:Vec::new()});
        let(_,_,mut header)=signed(content,3,now);header.min_engine.extension="0.7.0".into();
        for(floor,accepted)in[("0.7.0",false),("0.8.0",true)]{
            header.min_engine.bridge=floor.into();let(envelope,key)=proxy_catalogue_resign(&header);
            assert_eq!(verify(&envelope,&key,3,"",now).is_ok(),accepted);
        }
    }
    #[test]
    fn proxy_catalogue_signed_explicit_null_never_becomes_legacy_absence(){
        let now=Timestamp::now();let(_,_,mut header)=signed(factory(),3,now);
        let mut content:Value=serde_json::from_slice(&STANDARD.decode(&header.content).unwrap()).unwrap();
        content["proxy_applications"]=Value::Null;let raw=serde_json::to_vec(&content).unwrap();
        header.content=STANDARD.encode(&raw);header.content_hash=crate::sha256_hex(&raw);
        for floor in["0.7.0","0.8.0"]{header.min_engine.bridge=floor.into();let(envelope,key)=proxy_catalogue_resign(&header);assert!(verify(&envelope,&key,3,"",now).is_err());}
    }
    #[test]
    fn proxy_catalogue_new_qualification_bytes_cannot_escape_signature_or_revision_binding(){
        let now=Timestamp::now();let mut content=factory();content.proxy_applications=Some(ProxyApplications{schema:1,applications:Vec::new()});
        let(_,_,mut header)=signed(content,3,now);header.min_engine.bridge="0.8.0".into();
        let(envelope,key)=proxy_catalogue_resign(&header);assert!(verify(&envelope,&key,3,"",now).is_ok());
        let mut value:Value=serde_json::from_slice(&STANDARD.decode(&header.content).unwrap()).unwrap();
        value.as_object_mut().unwrap().remove("proxy_applications");let raw=serde_json::to_vec(&value).unwrap();header.content=STANDARD.encode(&raw);header.content_hash=crate::sha256_hex(&raw);
        let(resigned,key_again)=proxy_catalogue_resign(&header);assert!(verify(&resigned,&key_again,3,"",now).is_ok());
        let changed=Envelope{payload:STANDARD.encode(serde_json::to_vec(&header).unwrap()),signature:envelope.signature.clone()};
        assert!(verify(&changed,&key,3,"",now).is_err());assert!(verify(&envelope,&key,4,"",now).is_err());assert!(verify(&envelope,&key,3,&"00".repeat(32),now).is_err());
    }
    fn factory() -> Content {
        serde_json::from_str(include_str!("../extension/detection-factory.json")).unwrap()
    }
    #[test]
    fn real_signed_factory_and_authority_failures() {
        let now = Timestamp::now();
        let (env, key, h) = signed(factory(), 3, now);
        let c = verify(&env, &key, 3, &h.content_hash, now).unwrap();
        assert_eq!(c.content.providers.len(), 2);
        assert!(verify(&env, &key, 4, "", now).is_err());
        assert!(verify(&env, &key, 3, "wrong", now).is_err());
        assert!(
            verify(
                &env,
                &key,
                3,
                &h.content_hash,
                now + time::Duration::hours(2)
            )
            .is_err()
        );
        let mut changed = env.clone();
        changed.signature = STANDARD.encode([0; 64]);
        assert!(verify(&changed, &key, 0, "", now).is_err());
        assert!(verify(&env, &STANDARD.encode([1; 32]), 0, "", now).is_err());
    }
    #[test]
    fn signed_engine_floors_are_enforced_before_content() {
        let now = Timestamp::now();
        let (_, _, original) = signed(factory(), 3, now);
        assert_eq!(ENGINE_VERSION, "0.9.0");
        for (extension, bridge, accepted) in [
            ("0.5.0", "0.5.0", true),
            ("0.7.0", "0.7.0", true),
            ("9.9.9", "0.7.0", false),
            ("0.7.0", "9.9.9", false),
            ("0.7", "0.7.0", false),
            ("0.7.0", "0.7", false),
        ] {
            let mut header = original.clone();
            header.min_engine = Engines {
                extension: extension.into(),
                bridge: bridge.into(),
            };
            let (envelope, key, _) = signed_header(header.clone());
            let result = verify(&envelope, &key, 3, "", now);
            if accepted {
                assert!(result.is_ok(), "compatible floor {extension}/{bridge}");
            } else {
                assert_eq!(
                    result.err().unwrap().to_string(),
                    "catalog requires newer engine"
                );
                // Correctly hash and sign invalid content: the floor, not its parser,
                // must reject this envelope first.
                header.content = STANDARD.encode(b"not-json");
                header.content_hash = crate::sha256_hex(b"not-json");
                let (envelope, key, _) = signed_header(header);
                assert_eq!(
                    verify(&envelope, &key, 3, "", now)
                        .err()
                        .unwrap()
                        .to_string(),
                    "catalog requires newer engine"
                );
            }
        }
    }
    #[test]
    fn same_revision_may_renew_expiry_but_never_change_content() {
        let now = Timestamp::now();
        let (_, _, old) = signed(factory(), 2, now - time::Duration::minutes(5));
        let (env, key, _) = signed(factory(), 2, now);
        assert!(verify(&env, &key, 2, &old.content_hash, now).is_ok());
        let mut modified = factory();
        modified.providers[0].dom.editor = "textarea".into();
        let (env, key, _) = signed(modified, 2, now);
        assert!(verify(&env, &key, 2, &old.content_hash, now).is_err());
    }
    #[test]
    fn declarative_validation_refuses_executable_or_unbounded_shapes() {
        let mut c = factory();
        c.providers[0].network.push(Network {
            method: "POST".into(),
            // Must be one of providers[0] (chatgpt)'s own declared domains/aliases:
            // validate() now requires a network rule's host to belong to its provider.
            host: "chatgpt.com".into(),
            path: "/(a+)+".into(),
            text_path: "input".into(),
            text_paths: vec![],
            attachment_paths: vec![],
            model_path: "".into(),
            effort_path: "".into(),
            conversation_path: "".into(),
            conversation_url_segment: None,
            json_fields: vec![],
            files_path: "".into(),
            kind: "".into(),
            session: "".into(),
            form_field: "".into(),
            model_header: "".into(),
            body_format: "".into(),
            model_map: BTreeMap::new(),
        });
        // providers[0] now carries its own measured network rule: targeting index 0
        // would mutate THAT ONE instead of the rule added here, and the test would
        // validate something other than what it announces. Target explicitly the one
        // just added.
        let ajoutee = c.providers[0].network.len() - 1;
        assert!(validate(&c).is_err());
        c.providers[0].network[ajoutee].path = "/complete".into();
        c.providers[0].network[ajoutee].text_path = "__proto__.secret".into();
        assert!(validate(&c).is_err());
        c.providers[0].network[ajoutee].text_path = "messages[*].content".into();
        assert!(validate(&c).is_ok());
        // The effort path is validated like any other: a catalog cannot smuggle an
        // executable or prototype-reaching shape through the new field.
        c.providers[0].network[ajoutee].effort_path = "__proto__.secret".into();
        assert!(validate(&c).is_err());
        c.providers[0].network[ajoutee].effort_path = "thinking_effort".into();
        assert!(validate(&c).is_ok());
        // Candidate text paths are validated one by one and bounded, like every other
        // list a published catalog can carry.
        c.providers[0].network[ajoutee].text_paths = vec!["messageInput[*].text".into(), "content[*].text".into()];
        assert!(validate(&c).is_ok());
        c.providers[0].network[ajoutee].text_paths.push("__proto__.secret".into());
        assert!(validate(&c).is_err());
        c.providers[0].network[ajoutee].text_paths = vec!["a".into(), "b".into(), "c".into(), "d".into(), "e".into()];
        assert!(validate(&c).is_err());
        // An empty entry is refused rather than skipped: it would shorten the list
        // without saying so, and the server refuses it at publication too.
        c.providers[0].network[ajoutee].text_paths = vec!["content[*].text".into(), "".into()];
        assert!(validate(&c).is_err());
        // An attachment path is one of the text paths, never a path of its own.
        c.providers[0].network[ajoutee].text_paths = vec!["msg.body".into(), "chip.text".into()];
        c.providers[0].network[ajoutee].attachment_paths = vec!["chip.text".into()];
        assert!(validate(&c).is_ok());
        c.providers[0].network[ajoutee].attachment_paths = vec!["other.text".into()];
        assert!(validate(&c).is_err());
        c.providers[0].network[ajoutee].attachment_paths = vec![];
        c.providers[0].network[ajoutee].text_paths = vec![];
        // The file-name path is a path like the others, and the fields to unwrap are
        // names, bounded and held away from the prototype. Both reach devices only
        // because they are omitted when empty: a rule that carried them to an agent
        // that predates them would be refused whole.
        c.providers[0].network[ajoutee].files_path = "imageAttachments[*].name".into();
        c.providers[0].network[ajoutee].json_fields = vec!["imageAttachments".into(), "conversationState".into()];
        assert!(validate(&c).is_ok());
        c.providers[0].network[ajoutee].files_path = "__proto__.name".into();
        assert!(validate(&c).is_err());
        c.providers[0].network[ajoutee].files_path = "imageAttachments[*].name".into();
        c.providers[0].network[ajoutee].json_fields = vec!["__proto__".into()];
        assert!(validate(&c).is_err());
        c.providers[0].network[ajoutee].json_fields = vec!["image attachments".into()];
        assert!(validate(&c).is_err());
        c.providers[0].network[ajoutee].json_fields = (0..5).map(|i| format!("field{i}")).collect();
        assert!(validate(&c).is_err());
        c.providers[0].network[ajoutee].json_fields = vec![];
        c.providers[0].network[ajoutee].files_path = "".into();
        // A route says what it carries, or says nothing and carries a prompt. Anything
        // else is refused rather than read as one of the two.
        c.providers[0].network[ajoutee].kind = "file".into();
        assert!(validate(&c).is_ok());
        c.providers[0].network[ajoutee].kind = "paste".into();
        assert!(validate(&c).is_ok());
        c.providers[0].network[ajoutee].kind = "upload".into();
        assert!(validate(&c).is_err());
        c.providers[0].network[ajoutee].kind = "".into();
        // The account state a route implies is a closed vocabulary, never a free label.
        c.providers[0].network[ajoutee].session = "signed_out".into();
        assert!(validate(&c).is_ok());
        c.providers[0].network[ajoutee].session = "anonymous".into();
        assert!(validate(&c).is_err());
        c.providers[0].network[ajoutee].session = "".into();
        // Further conversation paths are page paths like the first, bounded and never empty.
        c.providers[0].conversation_paths = vec!["/uc/*".into()];
        assert!(validate(&c).is_ok());
        c.providers[0].conversation_paths = vec!["".into()];
        assert!(validate(&c).is_err());
        c.providers[0].conversation_paths = vec!["uc/(a+)+".into()];
        assert!(validate(&c).is_err());
        c.providers[0].conversation_paths = (0..5).map(|i| format!("/p{i}/*")).collect();
        assert!(validate(&c).is_err());
        c.providers[0].conversation_paths = vec![];
        // A positional path is accepted: a provider answering with nested arrays is
        // addressed by index, `0.0.0` reaching the first element of the first element
        // of the first. What the grammar refuses is the bracket syntax `[0]`, not
        // positional access, and `valuesAt` walks it because an array owns "0".
        c.providers[0].network[ajoutee].text_paths = vec!["0.0.0".into()];
        assert!(validate(&c).is_ok());
        c.providers[0].network[ajoutee].text_paths = vec!["0[0]".into()];
        assert!(validate(&c).is_err());
        c.providers[0].network[ajoutee].text_paths = vec![];
        // The URL segment is bounded like every index a published catalog can carry: a
        // rule cannot ask the agent to walk an unbounded path to find an identifier.
        c.providers[0].network[ajoutee].conversation_url_segment = Some(4);
        assert!(validate(&c).is_ok());
        c.providers[0].network[ajoutee].conversation_url_segment = Some(17);
        assert!(validate(&c).is_err());
        c.providers[0].network[ajoutee].conversation_url_segment = None;
        // A form field, a model header and a model map are bounded names, never paths or
        // prototype keys, and a header is only accepted with the path that reads it.
        c.providers[0].network[ajoutee].form_field = "msg.body".into();
        c.providers[0].network[ajoutee].model_header = "x-synthetic-ext-jspb".into();
        c.providers[0].network[ajoutee].model_path = "4".into();
        c.providers[0].network[ajoutee].model_map =
            BTreeMap::from([("0123456789abcdef".into(), "synthetic-fast".into())]);
        assert!(validate(&c).is_ok());
        for bad in ["__proto__", "msg body", "msg[body]", &"f".repeat(65)] {
            c.providers[0].network[ajoutee].form_field = bad.into();
            assert!(validate(&c).is_err(), "form field {bad}");
        }
        c.providers[0].network[ajoutee].form_field = "msg.body".into();
        for bad in ["X-Upper", "x_ext", "x ext", &"x".repeat(65)] {
            c.providers[0].network[ajoutee].model_header = bad.into();
            assert!(validate(&c).is_err(), "model header {bad}");
        }
        c.providers[0].network[ajoutee].model_header = "x-synthetic-ext-jspb".into();
        c.providers[0].network[ajoutee].model_path = "".into();
        assert!(validate(&c).is_err(), "a header with no path reads nothing");
        c.providers[0].network[ajoutee].model_path = "4".into();
        for (id, name) in [
            ("__proto__", "x"),
            ("", "x"),
            ("a b", "x"),
            ("k", "bad:name"),
            ("k", ""),
            ("k", "-lead"),
            ("k", &"n".repeat(65)),
        ] {
            c.providers[0].network[ajoutee].model_map =
                BTreeMap::from([(id.to_string(), name.to_string())]);
            assert!(validate(&c).is_err(), "model map {id} -> {name}");
        }
        c.providers[0].network[ajoutee].model_map = (0..33)
            .map(|i| (format!("id{i}"), "n".to_string()))
            .collect();
        assert!(validate(&c).is_err());
        c.providers[0].network[ajoutee].model_map = BTreeMap::new();
        c.providers[0].network[ajoutee].model_header = "".into();
        c.providers[0].network[ajoutee].form_field = "".into();
        c.providers[0].network[ajoutee].model_path = "".into();
        let duplicate = c.providers[1].domains[0].clone();
        c.providers[0].aliases.push(duplicate);
        assert!(validate(&c).is_err());
        c.providers[0].aliases.pop();
        // An asset host is a hostname the page may load, bounded and named once. It is
        // never a covered domain of any provider: that would let one covered page call
        // another provider's site and carry data across. Checked after every provider has
        // declared its domains, so the order of entries cannot hide the collision.
        c.providers[0].asset_hosts = vec!["cdn.example.test".into()];
        assert!(validate(&c).is_ok());
        c.providers[0].asset_hosts = vec![c.providers[1].domains[0].clone()];
        assert!(validate(&c).is_err());
        c.providers[0].asset_hosts = vec!["not a host".into()];
        assert!(validate(&c).is_err());
        c.providers[0].asset_hosts = vec!["cdn.example.test".into(), "cdn.example.test".into()];
        assert!(validate(&c).is_err());
        c.providers[0].asset_hosts = (0..9).map(|i| format!("cdn{i}.example.test")).collect();
        assert!(validate(&c).is_err());
        c.providers[0].asset_hosts = vec![];
        assert!(validate(&c).is_ok());
    }
    #[test]
    fn asset_hosts_are_omitted_when_empty_and_accepted_when_named() {
        // Today's catalogs carry no `asset_hosts`: they must keep their bytes, and a
        // catalog that names one must be read rather than refused as unknown.
        let c = factory();
        let raw = serde_json::to_string(&c).unwrap();
        assert!(!raw.contains("asset_hosts"));
        let mut v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        v["providers"][0]["asset_hosts"] = json!(["cdn.example.test"]);
        let named: Content = serde_json::from_value(v).unwrap();
        assert_eq!(named.providers[0].asset_hosts, vec!["cdn.example.test".to_string()]);
        assert!(validate(&named).is_ok());
    }
    #[test]
    fn expired_cache_preserves_revision_floor() {
        let now = Timestamp::now() - time::Duration::hours(2);
        let (env, key, h) = signed(factory(), 42, now);
        let signing = SigningKey::from_bytes(&[67; 32]);
        let p = json!({"version":3,"revision":1,"issued_at":Timestamp::now(),"expires_at":Timestamp::now()+time::Duration::minutes(5),"config":{"collection":{"enabled":true},"services":[]}});
        let raw = serde_json::to_vec(&p).unwrap();
        let state = State {
            shadow_policy: Some(Envelope {
                payload: STANDARD.encode(&raw),
                signature: STANDARD.encode(signing.sign(&raw).to_bytes()),
            }),
            shadow_revision: 1,
            public_key: key,
            detection: Cache {
                revision: 42,
                content_hash: h.content_hash,
                envelope: Some(env),
                ..Cache::default()
            },
            ..State::default()
        };
        assert!(crate::shadow::cached(&state).is_ok());
        assert!(
            cached(&state)
                .err()
                .unwrap()
                .to_string()
                .contains("expired")
        );
        let out = browser(&state);
        assert_eq!(out["catalog_state"], "stale");
        assert!(out["catalog"].is_null());
        assert_eq!(state.detection.revision, 42);
    }

    #[test]
    fn health_is_bounded_consent_gated_and_durable_before_ack() {
        let signing = SigningKey::from_bytes(&[67; 32]);
        let now = Timestamp::now();
        let policy = json!({"version":3,"revision":1,"issued_at":now,"expires_at":now+time::Duration::minutes(5),"config":{"collection":{"enabled":true},"services":[],"discovery":{"enabled":false,"ignored_domains":[]}}});
        let raw = serde_json::to_vec(&policy).unwrap();
        let mut state = State {
            server_url: "https://server.test".into(),
            public_key: STANDARD.encode(signing.verifying_key().as_bytes()),
            shadow_policy: Some(Envelope {
                payload: STANDARD.encode(&raw),
                signature: STANDARD.encode(signing.sign(&raw).to_bytes()),
            }),
            shadow_revision: 1,
            ..State::default()
        };
        #[cfg(feature = "hybrid-channel")]
        if crate::hybrid::PIN.is_some() {
            let policy = crate::shadow::verify(
                state.shadow_policy.as_ref().unwrap(), &state.public_key, 1, now,
            ).unwrap();
            state.device_id = uuid::Uuid::new_v4().to_string();
            crate::browser_broker_tests::v5::apply(&mut state, &policy, &signing, None);
            assert_eq!(crate::shadow::cached(&state).unwrap().version, 5);
        }
        let batch = json!({"id":uuid::Uuid::new_v4(),"tool":"chrome","extension_version":"0.5.0","catalog_revision":0,"catalog_state":"missing","window_start":now,"window_end":now,"providers":[{"provider":"fixture","navigations":2,"prompts_network":1,"prompts_dom":0,"responses_dom":0,"candidates":0}],"candidates":[]});
        // The answer is the contract native.rs saves on: true queued something, false
        // did not. The extension re-sends a batch until its id comes back acknowledged,
        // so the duplicate below is the ordinary case, not the exception.
        assert!(
            enqueue_health(&mut state, &batch, "chrome").unwrap(),
            "a new batch must report that it queued"
        );
        assert!(
            !enqueue_health(&mut state, &batch, "chrome").unwrap(),
            "a duplicate batch must report that it changed nothing"
        );
        assert_eq!(state.detection.health.len(), 1);
        #[cfg(target_os = "macos")]
        {
            let mut expired = batch.clone();
            expired["id"] = json!(uuid::Uuid::new_v4());
            expired["window_start"] = json!(now - time::Duration::days(31));
            expired["window_end"] = expired["window_start"].clone();
            state.detection.health.insert(0, expired);
            assert!(restrict_health_queue(&mut state));
            assert_eq!(state.detection.health, vec![batch.clone()]);
            assert!(!restrict_health_queue(&mut state));
        }
        let mut forbidden = batch.clone();
        forbidden["id"] = json!(uuid::Uuid::new_v4());
        forbidden["candidates"] = json!([{"domain":"candidate.test","signals":["sse"],"count":1}]);
        assert!(enqueue_health(&mut state, &forbidden, "chrome").is_err());
        let directory = tempfile::tempdir().unwrap();
        {
            let store = Store::open(directory.path()).unwrap();
            store.save(&state).unwrap();
        }
        let restored = Store::open(directory.path()).unwrap().load().unwrap();
        assert_eq!(restored.detection.health.len(), 1);
        assert_eq!(restored.detection.health[0]["id"], batch["id"]);
        let bytes = std::fs::read(directory.path().join("state.bin")).unwrap();
        assert!(!bytes.windows(b"fixture".len()).any(|w| w == b"fixture"));
        // What makes the conditional save observable: save draws a fresh nonce every
        // time, so a real write always changes the ciphertext even when the plaintext is
        // identical. Byte-equal files therefore mean no save happened -- and this is the
        // negative control, proving the comparison can tell the two apart at all.
        {
            let store = Store::open(directory.path()).unwrap();
            store.save(&state).unwrap();
        }
        let rewritten = std::fs::read(directory.path().join("state.bin")).unwrap();
        assert_ne!(
            bytes, rewritten,
            "a real save must rewrite the sealed state, or skipping one could not be detected"
        );
    }
}

fn legacy_delivery_key(state: &State, request: &Value, event: &Value) -> Result<Option<(String, String)>> {
    let Some(token) = request.get("delivery_id") else {
        return Ok(None);
    };
    uuid::Uuid::parse_str(token.as_str().ok_or("invalid delivery identity")?)?;
    let key = json!([
        state.device_id,
        state.server_url,
        state.public_key,
        request["tool"],
        request["caller"]["user"],
        token
    ]);
    Ok(Some((
        crate::sha256_hex(serde_json::to_vec(&key)?),
        crate::sha256_hex(serde_json::to_vec(event)?),
    )))
}
// New receipts bind kernel identity. A legacy display-name digest alone
// cannot prove ownership after migration; only a matching durable owner can.
fn delivery_key(state: &State, request: &Value, event: &Value) -> Result<Option<(String, String)>> {
    let Some((_, hash)) = legacy_delivery_key(state, request, event)? else { return Ok(None) };
    let owner = crate::browser_queue_quota::caller_owner(request)?;
    let key = json!(["kernel-principal-v1", state.device_id, state.server_url,
        state.public_key, request["tool"], owner, request["delivery_id"]]);
    // A new enrollment must not complete or acknowledge an earlier Safari send.
    let key = if request["tool"] == "safari" {
        let context = request["browser_authority"].as_str().filter(|value|
            value.len() == 64 && value.bytes().all(|byte|byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
            .ok_or("Safari browser context required")?;
        json!(["safari-context-v1", key, context])
    } else { key };
    Ok(Some((crate::sha256_hex(serde_json::to_vec(&key)?), hash)))
}
fn matching_delivery<'a>(state: &'a State, request: &Value, event: &Value, key: &str) -> Result<Option<&'a Value>> {
    if let Some(row) = state.detection.event_receipts.iter().find(|row| row[0] == key) { return Ok(Some(row)) }
    if request["tool"] == "safari" { return Ok(None); }
    let Some((legacy, _)) = legacy_delivery_key(state, request, event)? else { return Ok(None) };
    let owner = crate::browser_queue_quota::caller_owner(request)?;
    Ok(state.detection.event_receipts.iter().find(|row|
        row.as_array().is_some_and(|fields|fields.len() == 3) && row[0] == legacy
            && row[2].as_str().and_then(|raw|uuid::Uuid::parse_str(raw).ok())
                .and_then(|id|state.browser_queue_owners.get(&id)).is_some_and(|stored|stored == &owner)))
}
pub fn delivery_receipt(
    state: &State,
    request: &Value,
    event: &Value,
) -> Result<Option<uuid::Uuid>> {
    let Some((key, hash)) = delivery_key(state, request, event)? else {
        return Ok(None);
    };
    let Some(row) = matching_delivery(state, request, event, &key)? else {
        return Ok(None);
    };
    if row[1] != hash {
        return Err("delivery identity reused for different event".into());
    }
    Ok(Some(uuid::Uuid::parse_str(
        row[2].as_str().ok_or("invalid delivery receipt")?,
    )?))
}
/// The event identity a delivery was given, for a completion that names a send
/// already made durable. Deliberately blind to the payload fingerprint: a completion
/// carries no event to compare, and the refusal `delivery_receipt` raises when a
/// delivery identity is reused for *different* content must stay exactly as it is for
/// `event_v2`. The delivery key binds the installation and the calling account, so an
/// identity belonging to another account simply resolves to nothing.
pub fn completed_delivery(state: &State, request: &Value) -> Result<Option<uuid::Uuid>> {
    let Some((key, _)) = delivery_key(state, request, &json!({}))? else {
        return Ok(None);
    };
    let Some(row) = matching_delivery(state, request, &json!({}), &key)? else {
        return Ok(None);
    };
    // A visit may be acknowledged after it leaves the queue, but never enriched.
    if row.get(5).and_then(Value::as_str) == Some("presence") && request["op"] != "event_receipt" {
        return Ok(None);
    }
    Ok(Some(uuid::Uuid::parse_str(
        row[2].as_str().ok_or("invalid delivery receipt")?,
    )?))
}
pub fn remember_delivery(
    state: &mut State,
    request: &Value,
    event: &Value,
    id: uuid::Uuid,
) -> Result<()> {
    if let Some((key, hash)) = delivery_key(state, request, event)? {
        let owner = crate::browser_queue_quota::caller_owner(request)?;
        // ACKed rows no longer occupy the event queue. Retain their independent
        // kernel identity here so one account cannot churn the whole history.
        // Legacy entries have no provable owner and keep the bounded global ring.
        while state.detection.event_receipts.iter().filter(|row|
            row[4].as_str().unwrap_or("unknown") == owner).count() >= crate::browser_broker::PRINCIPAL_EVENTS {
            let oldest = state.detection.event_receipts.iter().position(|row|
                row[4].as_str().unwrap_or("unknown") == owner).ok_or("receipt owner count changed")?;
            state.detection.event_receipts.remove(oldest);
        }
        // Keep the existing layout for ordinary and legacy receipts. The
        // optional trailing tag carries no host, URL or conversation data.
        let receipt = if event["detector"] == "presence" {
            json!([key, hash, id, "kernel-principal-v1", owner, "presence"])
        } else {
            json!([key, hash, id, "kernel-principal-v1", owner])
        };
        state.detection.event_receipts.push(receipt);
        let excess = state.detection.event_receipts.len().saturating_sub(4096);
        state.detection.event_receipts.drain(..excess);
    }
    Ok(())
}

#[cfg(test)]
mod delivery_tests {
    use super::*;
    #[test]
    fn receipts_bind_payload_and_installation_without_requeueing() {
        let mut state = State {
            device_id: uuid::Uuid::new_v4().to_string(),
            server_url: "https://instance.test".into(),
            public_key: "fixture-anchor".into(),
            ..State::default()
        };
        let request = json!({"delivery_id":uuid::Uuid::new_v4(),"tool":"chrome","caller":{"user":"synthetic-account","sid":"S-1-5-21-1000"}});
        let event = json!({"provider":"fixture.test","characters":12});
        let id = uuid::Uuid::new_v4();
        remember_delivery(&mut state, &request, &event, id).unwrap();
        assert_eq!(
            delivery_receipt(&state, &request, &event).unwrap(),
            Some(id)
        );
        assert!(
            delivery_receipt(
                &state,
                &request,
                &json!({"provider":"other.test","characters":12})
            )
            .is_err()
        );
        let mut renamed = request.clone();
        renamed["caller"]["user"] = json!("renamed-account");
        assert_eq!(delivery_receipt(&state, &renamed, &event).unwrap(), Some(id));
        let mut other = request.clone();
        other["caller"]["sid"] = json!("S-1-5-21-1001");
        assert!(delivery_receipt(&state, &other, &event).unwrap().is_none());
        state.server_url = "https://other-instance.test".into();
        assert!(
            delivery_receipt(&state, &request, &event)
                .unwrap()
                .is_none()
        );
    }
}

// Replays the shared detection-catalogue corpus (endpoint/extension/fixtures/catalog,
// one JSON document per file) that the Go server validator, this Rust engine
// validator and the JS extension validator must all judge identically for
// publishability ("server") and applicability ("engine"). Content-only: this
// exercises validate(), never verify()/the signature check. A fixture's optional
// top-level min_engine sibling (outside "content", which carries no such field in
// any of the three schemas) additionally gates the same version floor verify()
// enforces, so the two min_engine corpus cases are covered here too.
#[cfg(test)]
mod corpus_tests {
    use super::*;
    use std::fs;

    #[derive(Deserialize)]
    struct Fixture {
        case: String,
        reason: String,
        server: String,
        engine: String,
        content: Value,
        #[serde(default)]
        min_engine: Option<Engines>,
    }

    fn engine_version_ok(min: &Engines) -> bool {
        let engine = version(ENGINE_VERSION).unwrap();
        [&min.bridge, &min.extension]
            .into_iter()
            .all(|v| version(v).is_some_and(|v| v <= engine))
    }

    #[test]
    fn corpus_matches_engine_verdict() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/extension/fixtures/catalog");
        let entries = fs::read_dir(dir)
            .unwrap_or_else(|e| panic!("cannot read corpus directory {dir}: {e}"));
        let mut seen = 0u32;
        for entry in entries {
            let path = entry.expect("unreadable corpus directory entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            seen += 1;
            let raw = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
            let fixture: Fixture = serde_json::from_str(&raw)
                .unwrap_or_else(|e| panic!("cannot parse {}: {e}", path.display()));
            assert!(
                matches!(fixture.engine.as_str(), "accept" | "reject"),
                "{}: fixture missing an engine verdict",
                path.display()
            );
            // Both verdicts are read, not only the one this validator can settle. The
            // engine judges applicability and has nothing to say about publishability,
            // which belongs to the server validator -- but a fixture whose `server`
            // verdict is misspelt would otherwise deserialize, sit in the shared corpus
            // and be judged by nobody. Checking the vocabulary is what makes the field
            // load-bearing here rather than decorative.
            for (name, verdict) in [("server", &fixture.server), ("engine", &fixture.engine)] {
                assert!(
                    verdict == "accept" || verdict == "reject",
                    "{}: case {:?}: {name} verdict {verdict:?} is neither accept nor reject",
                    path.display(),
                    fixture.case
                );
            }
            let content: std::result::Result<Content, _> = serde_json::from_value(fixture.content);
            let accepted = content.as_ref().is_ok_and(|c| validate(c).is_ok())
                && fixture.min_engine.as_ref().map_or(true, engine_version_ok);
            let want = fixture.engine == "accept";
            assert_eq!(
                accepted,
                want,
                "{}: case {:?} ({}): engine verdict = {}, want {}",
                path.display(),
                fixture.case,
                fixture.reason,
                if accepted { "accept" } else { "reject" },
                fixture.engine
            );
        }
        assert!(
            seen > 0,
            "no corpus fixtures found in {dir}: an empty corpus must not read as a pass"
        );
    }
}

#[cfg(test)]
mod kernel_receipt_tests {
    use super::*;
    #[test]
    fn renamed_display_account_keeps_receipt_but_another_kernel_account_does_not() {
        let mut state=State {device_id:uuid::Uuid::new_v4().to_string(),server_url:"https://synthetic.test".into(),
            public_key:"synthetic-anchor".into(),..Default::default()};
        let event=json!({"kind":"presence","characters":0});
        let id=uuid::Uuid::new_v4();
        let mut request=json!({"tool":"chrome","delivery_id":uuid::Uuid::new_v4(),
            "caller":{"sid":"S-1-5-21-1000","user":"old-display-name"}});
        remember_delivery(&mut state,&request,&event,id).unwrap();
        request["caller"]["user"]=json!("new-display-name");
        assert_eq!(delivery_receipt(&state,&request,&event).unwrap(),Some(id));
        assert_eq!(completed_delivery(&state,&request).unwrap(),Some(id));
        assert!(delivery_receipt(&state,&request,&json!({"kind":"presence","characters":1})).is_err());
        request["caller"]["sid"]=json!("S-1-5-21-1001");
        assert_eq!(delivery_receipt(&state,&request,&event).unwrap(),None);
        assert_eq!(completed_delivery(&state,&request).unwrap(),None);
    }
    #[test]
    fn one_accounts_completed_stream_cannot_evict_another_accounts_lost_ack() {
        let mut state=State {device_id:uuid::Uuid::new_v4().to_string(),server_url:"https://synthetic.test".into(),
            public_key:"synthetic-anchor".into(),..Default::default()};
        let event=json!({"kind":"presence","characters":0});
        let id=uuid::Uuid::new_v4();
        let victim=json!({"tool":"chrome","delivery_id":uuid::Uuid::new_v4(),
            "caller":{"sid":"S-1-5-21-1001","user":"victim-display"}});
        remember_delivery(&mut state,&victim,&event,id).unwrap();
        for index in 0..4097 {
            let request=json!({"tool":if index%2==0 {"chrome"} else {"edge"},"delivery_id":uuid::Uuid::new_v4(),
                "caller":{"sid":"S-1-5-21-1000","user":format!("renamed-{index}")}});
            // Each prior event has already been ACKed: no queued row is needed
            // to preserve the receipt's quota identity across restart.
            remember_delivery(&mut state,&request,&event,uuid::Uuid::new_v4()).unwrap();
        }
        assert_eq!(state.detection.event_receipts.len(),crate::browser_broker::PRINCIPAL_EVENTS+1);
        assert!(state.shadow_queue.is_empty() && state.browser_queue_owners.is_empty());
        let home=tempfile::tempdir().unwrap();
        { let store=crate::Store::open(home.path()).unwrap();store.save(&state).unwrap(); }
        let state=crate::Store::open(home.path()).unwrap().load().unwrap();
        assert_eq!(delivery_receipt(&state,&victim,&event).unwrap(),Some(id));
        assert_eq!(completed_delivery(&state,&victim).unwrap(),Some(id));
    }

    #[test]
    fn unowned_legacy_display_digest_cannot_manufacture_kernel_ownership() {
        let mut state=State::default();
        let event=json!({"kind":"presence"});let id=uuid::Uuid::new_v4();
        let request=json!({"tool":"chrome","delivery_id":uuid::Uuid::new_v4(),
            "caller":{"sid":"S-1-5-21-1000","user":"legacy-name"}});
        let (key,hash)=legacy_delivery_key(&state,&request,&event).unwrap().unwrap();
        state.detection.event_receipts.push(json!([key,hash,id]));
        assert_eq!(delivery_receipt(&state,&request,&event).unwrap(),None);
        assert_eq!(completed_delivery(&state,&request).unwrap(),None);
        assert!(state.browser_queue_owners.is_empty());
        let next=uuid::Uuid::new_v4();remember_delivery(&mut state,&request,&event,next).unwrap();
        assert_eq!(delivery_receipt(&state,&request,&event).unwrap(),Some(next));
    }
}
