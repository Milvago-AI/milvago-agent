//! Complete-unit DLP admission for a qualified JSON request codec.
//! Policy authentication, OS identity and transport confinement belong to adapters.
#![forbid(unsafe_code)]

mod json;
mod data;
pub use json::{Field, Schema};
pub use data::JsonData;
pub use milvago_dlp_engine as dlp;

use milvago_proxy_core::{Context, Decision, Failure, Pending, Request, Scope};
use std::{collections::BTreeMap, time::Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Policy,
    InspectionDisabled,
    ReviewUnavailable,
    Route,
    MediaType,
    Encoding,
    Json,
    Engine,
    Transformation,
    Custody(Failure),
}

/// Construct only from a verified, edition-filtered catalogue. This first codec
/// intentionally admits exact routes; wildcard/provider adapters are separate work.
pub struct JsonRoute {
    provider: String,
    host: String,
    target: String,
    method: String,
    schema: Schema,
    headers: Vec<Field>,
}

impl JsonRoute {
    pub fn new(provider: String, host: String, method: String, target: String, schema: Schema) -> Result<Self, Error> {
        if provider.is_empty() || provider.len() > 64
            || !provider.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
            || !matches!(method.as_str(), "POST" | "PUT" | "PATCH") || !schema.valid(0, &mut 0) {
            return Err(Error::Route);
        }
        let scope = Scope::new([host.clone()]).map_err(|_| Error::Route)?;
        let raw = format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\n\r\n");
        let probe = Request::parse(&scope, &host, raw.into_bytes()).map_err(|_| Error::Route)?;
        if probe.method() != method || probe.target() != target { return Err(Error::Route); }
        Ok(Self { provider, host, method, target, schema, headers: Vec::new() })
    }

    /// Add headers to the same inspection unit. Every selected value is
    /// immutable: body rewriting never rewrites correlation or metadata headers.
    /// This is not an allowlist; the compiled adapter must reject any unqualified
    /// headers and separately validate framing and explicitly opaque credentials.
    pub fn with_inspected_headers(mut self, fields: Vec<Field>) -> Result<Self, Error> {
        if !Schema::valid_fields(&fields, 0, &mut 0)
            || fields.iter().any(|field| !field.name.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')) {
            return Err(Error::Route);
        }
        self.headers = fields; Ok(self)
    }

    fn decode(&self, request: &Request) -> Result<(json::Node, Vec<String>, usize), ()> {
        let headers: Vec<_> = request.headers().collect();
        json::decode_parts(request.body(), &self.schema, &headers, &self.headers)
    }

    fn matches(&self, request: &Request) -> bool {
        request.host() == self.host && request.method() == self.method && request.target() == self.target
    }
}

/// An authenticated adapter freezes policy and facts for one authority context.
/// The context digest MUST bind this exact policy, catalogue/route decoder and ALL
/// facts (including channel/tool/provider/model/group/device). Construction checks
/// consistency, not signatures or OS provenance. Identity facts never come from
/// request headers/JSON. A compiled protocol codec may bind its exact outgoing
/// model value, provided the same closed schema verifies it before evaluation.
pub struct Snapshot {
    context: Context,
    policy: dlp::Policy,
    facts: BTreeMap<String, String>,
    native_review: bool,
}

impl Snapshot {
    pub fn new(context: Context, policy: dlp::Policy, facts: BTreeMap<String, String>) -> Result<Self, Error> {
        Self::checked(context,policy,facts,false,false)
    }

    /// Only an authenticated application adapter may supply these facts. This
    /// grants no native capability or OS/flow proof. Recording and retention are
    /// independent of the two explicit inspection switches. This historical
    /// entry point never selects native review or approves an interactive result.
    pub fn new_native(context:Context,policy:dlp::Policy,facts:BTreeMap<String,String>)->Result<Self,Error>{
        Self::checked(context,policy,facts,true,false)
    }

    /// The caller must already own a qualified application/codec profile, a
    /// ready per-user review runtime and the live OS-bound flow. Bind that exact
    /// profile and runtime to Context; none may be supplied by request JSON.
    /// This opts into decision preparation, never executable approval.
    pub fn new_native_review(context:Context,policy:dlp::Policy,facts:BTreeMap<String,String>)->Result<Self,Error>{
        Self::checked(context,policy,facts,true,true)
    }

    fn checked(context:Context,policy:dlp::Policy,facts:BTreeMap<String,String>,native:bool,native_review:bool)->Result<Self,Error>{
        Self::validate(&policy,&facts,native)?;
        Ok(Self { context, policy, facts, native_review })
    }

    fn validate(policy:&dlp::Policy,facts:&BTreeMap<String,String>,native:bool)->Result<(),Error>{
        dlp::validate(&policy).map_err(|_| Error::Policy)?;
        if !policy.inspection||native&&!policy.native_inspection{return Err(Error::InspectionDisabled);}
        let tool = facts.get("tool").map(String::as_str);
        let realm=if native{
            facts.get("channel").map(String::as_str)==Some("native")&&tool.is_some_and(|value|{
                // This is a syntax/confusion guard. The adapter must identify
                // the actual application and all browser aliases from OS proof.
                (1..=64).contains(&value.len())&&value.as_bytes()[0].is_ascii_lowercase()
                    &&value.bytes().all(|byte|byte.is_ascii_lowercase()||byte.is_ascii_digit()||matches!(byte,b'_'|b'-'))
                    &&!matches!(value,"chrome"|"chromium"|"edge"|"brave"|"vivaldi"|"arc"|"firefox"|"safari")
            })
        }else{
            facts.get("channel").map(String::as_str)==Some("browser")
                &&matches!(tool,Some("chrome"|"edge"|"brave"|"vivaldi"|"arc"|"firefox"|"safari"))
        };
        if !realm
            || facts.get("provider").is_none_or(|value| value.is_empty())
            || facts.keys().any(|key| !["channel", "tool", "provider", "device_id", "group_id", "organization_id", "model"].contains(&key.as_str()))
            || facts.values().any(|value| value.is_empty() || value.len() > 256 || value.chars().any(char::is_control))
        { return Err(Error::Policy); }
        Ok(())
    }

    pub fn context(&self) -> &Context { &self.context }
}

/// No prompt bytes or executable approval are exposed through decision metadata.
pub struct Inspection {
    pending: Pending,
    decisions: Vec<dlp::Decision>,
    reason: String,
    transformed: bool,
    review_preview: Option<ReviewPreview>,
}

/// Borrowed protocol data for adapters that already own framing and transport
/// authority. This is not an authenticated request, context or send permit.
pub struct JsonInput<'a> {
    pub host: &'a str,
    pub method: &'a str,
    pub target: &'a str,
    pub body: &'a [u8],
    pub headers: &'a [(&'a str, &'a str)],
}

/// Metadata from one complete evaluation. No bytes, context, pending custody or
/// permit are returned. The adapter must still bind its exact immutable request
/// and current authenticated policy to its own transmission guard.
pub struct ReadOnlyInspection {
    decision: Decision,
    action: String,
    decisions: Vec<dlp::Decision>,
}
impl ReadOnlyInspection {
    pub fn decision(&self) -> Decision { self.decision }
    pub fn action(&self) -> &str { &self.action }
    pub fn into_decisions(self) -> Vec<dlp::Decision> { self.decisions }
}

fn evaluate_unit(policy: &dlp::Policy, facts: &BTreeMap<String,String>, texts: &[String]) -> Result<dlp::Output,Error> {
    evaluate_unit_mode(policy,facts,texts,false)
}

fn evaluate_unit_mode(policy:&dlp::Policy,facts:&BTreeMap<String,String>,texts:&[String],native_review:bool)->Result<dlp::Output,Error>{
    let input=dlp::Input {
        policy:policy.clone(),texts:BTreeMap::from([("prompt".into(),texts.to_vec())]),facts:facts.clone(),upload:Some(false),
    };
    (if native_review{dlp::evaluate_native_review_unit(&input)}else{dlp::evaluate_large_unit(&input)}).map_err(|_|Error::Engine)
}

/// Apply the same compiled schema and complete-unit engine without creating
/// transport custody. Transformations and confirmation cannot release the
/// original bytes through a read-only adapter; their metadata is cancelled.
pub fn inspect_json_readonly(input: JsonInput<'_>, policy: &dlp::Policy, facts: &BTreeMap<String,String>, route: &JsonRoute, deadline: Instant) -> Result<ReadOnlyInspection,Error> {
    let native=match facts.get("channel").map(String::as_str){Some("native")=>true,Some("browser")=>false,_=>return Err(Error::Policy)};
    Snapshot::validate(policy,facts,native)?;
    if input.host!=route.host || input.method!=route.method || input.target!=route.target || facts.get("provider")!=Some(&route.provider) { return Err(Error::Route); }
    if input.body.len()>milvago_proxy_core::MAX_BODY_BYTES || input.headers.len()>100
        || input.headers.iter().try_fold(0usize,|sum,(name,value)|sum.checked_add(name.len())?.checked_add(value.len())?.checked_add(4)).is_none_or(|bytes|bytes>milvago_proxy_core::MAX_HEAD_BYTES)
        || Instant::now()>=deadline { return Err(Error::Json); }
    let mut names=std::collections::BTreeSet::new();
    for (name,value) in input.headers {
        if name.is_empty() || !name.bytes().all(|c|c.is_ascii_alphanumeric()||b"!#$%&'*+-.^_`|~".contains(&c))
            || !value.bytes().all(|c|(0x20..=0x7e).contains(&c)) || !names.insert(name.to_ascii_lowercase()) { return Err(Error::Json); }
        if name.eq_ignore_ascii_case("content-encoding") || name.eq_ignore_ascii_case("content-range") { return Err(Error::Encoding); }
    }
    let mime=input.headers.iter().find(|(name,_)|name.eq_ignore_ascii_case("content-type")).map(|(_,value)|*value).ok_or(Error::MediaType)?;
    if !["application/json","application/json; charset=utf-8","application/json;charset=utf-8"].iter().any(|known|mime.eq_ignore_ascii_case(known)) { return Err(Error::MediaType); }
    let (_,texts,_)=json::decode_parts(input.body,&route.schema,input.headers,&route.headers).map_err(|_|Error::Json)?;
    if Instant::now()>=deadline { return Err(Error::Json); }
    let mut output=evaluate_unit(policy,facts,&texts)?;
    if Instant::now()>=deadline { return Err(Error::Engine); }
    let original_allowed=decision(&output)?==Decision::Allow && !output.transformed && !output.confirmation
        && output.texts==BTreeMap::from([("prompt".into(),texts)]);
    if !original_allowed && output.action!="block" {
        for item in &mut output.decisions { if item.outcome=="prepared" { item.outcome="cancelled".into(); } }
    }
    Ok(ReadOnlyInspection { decision:if original_allowed {Decision::Allow}else{Decision::Block},action:output.action,decisions:output.decisions })
}

/// Complete final text for a separately authenticated private review UI only.
/// No original pre-transformation text, wire constructor or approval is exposed.
/// These buffers are ephemeral; Rust allocation does not guarantee secure erasure.
pub struct ReviewPreview { host: String, texts: Vec<String> }
impl ReviewPreview {
    pub fn host(&self)->&str{&self.host}
    pub fn texts(&self)->&[String]{&self.texts}
}

impl Inspection {
    pub fn context(&self)->&Context{self.pending.context()}
    pub fn decision(&self) -> Decision { self.pending.decision() }
    pub fn decisions(&self) -> &[dlp::Decision] { &self.decisions }
    pub fn reason(&self) -> &str { &self.reason }
    pub fn transformed(&self) -> bool { self.transformed }
    pub fn review_preview(&self)->Option<&ReviewPreview>{self.review_preview.as_ref()}
    pub fn into_pending(self) -> Pending { self.pending }
}

fn media_type(request: &Request) -> Result<(), Error> {
    if request.header("content-encoding").is_some() || request.header("content-range").is_some() {
        return Err(Error::Encoding);
    }
    let value = request.header("content-type").ok_or(Error::MediaType)?;
    if !value.eq_ignore_ascii_case("application/json")
        && !value.eq_ignore_ascii_case("application/json; charset=utf-8")
        && !value.eq_ignore_ascii_case("application/json;charset=utf-8")
    { return Err(Error::MediaType); }
    Ok(())
}

fn decision(output: &dlp::Output) -> Result<Decision, Error> {
    match output.action.as_str() {
        "block" => Ok(Decision::Block),
        "review" if output.confirmation || output.transformed => Ok(Decision::Confirm),
        "observe" | "transform" if !output.confirmation => Ok(Decision::Allow),
        _ => Err(Error::Engine),
    }
}

/// One evaluation sees every text value together, preserving NOT/XOR semantics.
/// Unknown fields, duplicates and unexpected types close the complete transfer.
pub fn inspect_json(request: Request, snapshot: &Snapshot, route: &JsonRoute, deadline: Instant) -> Result<Inspection, Error> {
    inspect_json_with_body(request,snapshot,route,deadline,|_|()).map(|(inspection,())|inspection)
}

/// A separately authorized adapter may derive bounded ephemeral semantic data
/// from the final encoded body (or the original body for a blocked request).
/// The callback must not persist: its result is provisional and returned only
/// after custody succeeds. No headers, send permission or retention consent are
/// supplied. Ordinary inspection uses a no-op callback and retains no body copy.
pub fn inspect_json_with_body<T>(request: Request, snapshot: &Snapshot, route: &JsonRoute, deadline: Instant,
    capture: impl FnOnce(&[u8])->T) -> Result<(Inspection,T), Error> {
    if !route.matches(&request) { return Err(Error::Route); }
    if snapshot.facts.get("provider") != Some(&route.provider) { return Err(Error::Route); }
    media_type(&request)?;
    let mut inspected = None;
    let mut replacement = None;
    let mut rejected = None;
    let mut capture=Some(capture);let mut captured=None;
    let original = Pending::inspect(request, snapshot.context.clone(), deadline, |exact| {
        let evaluate = || -> Result<_, Error> {
            let (node, texts, body_texts) = route.decode(exact).map_err(|_| Error::Json)?;
            let output = evaluate_unit_mode(&snapshot.policy,&snapshot.facts,&texts,snapshot.native_review)?;
            let verdict = decision(&output)?;
            if !snapshot.native_review&&snapshot.facts.get("channel").map(String::as_str)==Some("native")&&verdict==Decision::Confirm{
                return Err(Error::ReviewUnavailable);
            }
            if verdict==Decision::Confirm&&!output.transformed&&output.texts.get("prompt")!=Some(&texts){return Err(Error::Transformation);}
            let new_request = if output.transformed && verdict != Decision::Block {
                let values = output.texts.get("prompt").ok_or(Error::Engine)?;
                if values.len() != texts.len() || values.get(body_texts..) != texts.get(body_texts..) { return Err(Error::Transformation); }
                let mut body = Vec::new();
                node.encode(values, &mut body).map_err(|_| Error::Transformation)?;
                let final_request = exact.replace_body(body).map_err(|_| Error::Transformation)?;
                // Bind the engine's final, marker-aware verification to the actual
                // encoded bytes. Re-running an unmarked mask would change semantics.
                let (_, decoded, _) = route.decode(&final_request).map_err(|_| Error::Transformation)?;
                if &decoded != values { return Err(Error::Transformation); }
                Some(final_request)
            } else { None };
            Ok((output, verdict, new_request))
        };
        match evaluate() {
            Ok((output, verdict, new_request)) => {
                let capture=capture.take().ok_or(Failure::InspectionUnavailable)?;
                captured=Some(capture(new_request.as_ref().unwrap_or(exact).body()));
                let transformed = new_request.is_some();
                inspected = Some((output, verdict));
                replacement = new_request;
                // The original bytes can never be released after transformation.
                Ok(if transformed { Decision::Block } else { verdict })
            }
            Err(error) => { rejected = Some(error); Err(Failure::InspectionUnavailable) }
        }
    });
    let original = original.map_err(|error| rejected.unwrap_or(Error::Custody(error)))?;
    let (mut output, verdict) = inspected.ok_or(Error::Engine)?;
    let transformed = replacement.is_some();
    let pending = if let Some(final_request) = replacement {
        Pending::inspect(final_request, snapshot.context.clone(), deadline, |exact| {
            let (_, texts, _) = route.decode(exact).map_err(|_| Failure::InspectionUnavailable)?;
            if output.texts.get("prompt") != Some(&texts) { return Err(Failure::InspectionUnavailable); }
            Ok(verdict)
        }).map_err(Error::Custody)?
    } else { original };
    let review_preview=if verdict==Decision::Confirm{
        Some(ReviewPreview{host:route.host.clone(),texts:output.texts.remove("prompt").ok_or(Error::Engine)?})
    }else{None};
    let inspection=Inspection { pending, decisions: output.decisions, reason: output.reason, transformed, review_preview };
    Ok((inspection,captured.ok_or(Error::Engine)?))
}

/// Protocol-only custody for a trusted adapter whose verified policy permits
/// body capture while DLP inspection is disabled. The adapter must enforce that
/// consent before TLS/body access and again before persistence. This performs
/// no DLP/model decision and never manufactures an enabled inspection policy.
/// The adapter must still authorize the native service and model before use.
pub fn admit_json_for_capture<T>(request:Request,context:&Context,route:&JsonRoute,deadline:Instant,
    capture:impl FnOnce(&[u8])->T)->Result<(Inspection,T),Error>{
    if !route.matches(&request){return Err(Error::Route);}media_type(&request)?;
    let mut rejected=None;let mut captured=None;
    let pending=Pending::inspect(request,context.clone(),deadline,|exact|{
        if route.decode(exact).is_err(){rejected=Some(Error::Json);return Err(Failure::InspectionUnavailable);}
        captured=Some(capture(exact.body()));Ok(Decision::Allow)
    }).map_err(|error|rejected.unwrap_or(Error::Custody(error)))?;
    let inspection=Inspection{pending,decisions:Vec::new(),reason:"protocol_admission".into(),transformed:false,review_preview:None};
    Ok((inspection,captured.ok_or(Error::Engine)?))
}
