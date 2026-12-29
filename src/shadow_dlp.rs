//! Metadata custody: only the privileged inspection path may create attribution.
use super::{ShadowEvent, ShadowPolicy};
use crate::Result;
pub use milvago_browser_engine::dlp::{Decision, Mode, Truth};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trace {
    pub fingerprint: String,
    pub action: String,
    pub delivery: String,
    pub decisions: Vec<Decision>,
}
impl Trace {
    pub fn valid(&self) -> bool {
        self.fingerprint.len()==64 && self.fingerprint.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
            && matches!(self.action.as_str(),"observe"|"block"|"transform"|"review")
            && matches!(self.delivery.as_str(),"not_sent"|"prepared"|"observed"|"unknown"|"cancelled")
            && !self.decisions.is_empty() && self.decisions.len()<=128
            && self.decisions.iter().all(|d| !d.rule_id.is_empty() && d.rule_id.len()<=100 && d.rule_revision>0
                && !d.rule_name.is_empty() && d.rule_name.len()<=120 && !d.rule_name.chars().any(char::is_control)
                && d.mode!=Mode::Disabled && d.condition!=Truth::False && d.scope!=Truth::False
                && matches!(d.consequence.as_str(),"observe"|"warn"|"block"|"mask"|"replace")
                && matches!(d.outcome.as_str(),"unavailable"|"simulated"|"matched"|"blocked"|"overridden"|"prepared"|"final_blocked"|"observed"|"cancelled"|"observed_after_send")
                && d.occurrences<=2048)
    }
    pub fn inspection(reply: &Value, original: &Value) -> Option<Self> {
        let mut trace=Self {
            fingerprint:reply["dlp_fingerprint"].as_str()?.into(),
            action:reply["action"].as_str()?.into(),
            delivery:if reply["action"]=="block" {"not_sent"} else {"prepared"}.into(),
            decisions:serde_json::from_value(reply["dlp"].clone()).ok()?,
        };
        if trace.action=="observe" && reply["text"]!=*original {trace.action="transform".into();}
        trace.valid().then_some(trace)
    }
    /// Network evidence advances only a decision already held in privileged custody.
    pub fn observed(&mut self) {
        if self.delivery != "prepared" { return; }
        self.delivery = "observed".into();
        for decision in &mut self.decisions {
            if decision.outcome == "prepared" { decision.outcome = "observed".into(); }
        }
    }
    pub fn merge(&mut self, other: Self) {
        if self.fingerprint!=other.fingerprint {return;}
        for decision in other.decisions {
            if !self.decisions.iter().any(|d|d.rule_id==decision.rule_id && d.rule_revision==decision.rule_revision) {
                self.decisions.push(decision);
            }
        }
        if self.action=="observe" {self.action=other.action;}
    }
}

pub fn journal(policy: &ShadowPolicy) -> bool {
    policy.config["dlp"]["journal"].as_bool().or_else(||policy.config["dlp_control"]["journal"].as_bool()).unwrap_or(false)
}

pub fn report(state: &crate::State, request: &Value) -> Result<()> {
    let policy=super::cached(state)?;
    let tool=request["tool"].as_str().filter(|s|super::BROWSER_REQUEST_TOOLS.contains(s)).ok_or("invalid DLP browser")?;
    if policy.version<4 || request["fingerprint"]!=policy.config["dlp_fingerprint"] || request["channel"]!="browser"
        || request["mechanism"]!="browser-request" || request["status"]!="unavailable" {return Err("unqualified DLP coverage report".into());}
    // Loading the engine and sealing a browser transport are separate facts. The
    // private web transports remain unqualified, even with a working local engine.
    for (mechanism,status) in [("browser-engine","applied"),("browser-request","unavailable")] {
        crate::device_request(state, reqwest::Method::POST, "/v4/dlp/enforcement")?
            .json(&json!({"fingerprint":policy.config["dlp_fingerprint"],"tool":tool,"channel":"browser","mechanism":mechanism,"status":status}))
            .send()?.error_for_status()?;
    }
    Ok(())
}

pub fn enqueue_native(state: &mut crate::State,tool:&str,inspection:&milvago_browser_engine::Inspection,characters:u32)->Result<uuid::Uuid> {
    let policy=super::cached(state)?;
    let trace=Trace::inspection(&serde_json::to_value(inspection)?,&json!(inspection.text)).ok_or("DLP attribution unavailable")?;
    if !journal(&policy)||!trace.valid()||policy.config["dlp_fingerprint"]!=trace.fingerprint {return Err("DLP journal refused".into());}
    let provider=super::cli_provider(tool).ok_or("unsupported native DLP tool")?;
    let retained=policy.config["collection"]["enabled"]==true&&policy.config["collection"]["store_content"]==true;
    let occurred_at=milvago_browser_agent::Timestamp::now();
    let mut event:ShadowEvent=serde_json::from_value(json!({"id":crate::fact_id(occurred_at),"occurred_at":occurred_at,"kind":"prompt","provider":provider,"source":"native","tool":tool,"action":if inspection.action=="block"{"blocked"}else{"observed"},"characters":characters,"labels":inspection.labels,"policy_revision":policy.revision}))?;
    event.dlp=Some(trace);
    if retained{event.prompt=Some(inspection.text.clone());}
    let size=super::fit_event(&mut event)?;crate::config::current().queue.check(state,1,size)?;
    let id=event.id;state.shadow_queue.push(event);Ok(id)
}

/// A separate entry point prevents a document-supplied rule id becoming evidence.
pub fn event(policy: &ShadowPolicy, catalog_revision: u64, input: Value, trace: Trace) -> Result<ShadowEvent> {
    if !trace.valid() || !journal(policy) {return Err("DLP journal metadata refused".into());}
    let expected=policy.config["dlp_fingerprint"].as_str().or_else(||policy.config["dlp_control"]["fingerprint"].as_str());
    if expected!=Some(trace.fingerprint.as_str()) {return Err("DLP inspection policy changed".into());}
    let mut narrow=policy.clone();
    if narrow.config["collection"]["enabled"]!=true {
        narrow.config["collection"]=json!({"enabled":true,"store_content":false,"store_file_names":false});
    }
    let mut event=super::checked_browser_event(&narrow,catalog_revision,input,Some(&trace))?;
    event.dlp=Some(trace);
    Ok(event)
}

#[cfg(test)]
mod tests {
    use super::*;
    use milvago_browser_engine::dlp::{Policy,Domain};
    use milvago_browser_agent::Timestamp;
    use base64::{Engine,engine::general_purpose::STANDARD};
    use ed25519_dalek::{Signer,SigningKey};

    fn policy()->ShadowPolicy {
        ShadowPolicy {version:4,revision:8,issued_at:Timestamp::now(),expires_at:Timestamp::now()+time::Duration::minutes(5),capabilities:vec![],config:json!({
            "services":[{"id":"claude","enabled":true,"mode":"observe","domains":["claude.ai"]}],
            "collection":{"enabled":false,"store_content":false,"store_file_names":false},
            "dlp":Policy{schema_version:1,domain:Domain::Endpoint,inspection:true,native_inspection:false,journal:true,detectors:vec![],rules:vec![]},
            "dlp_legacy_disabled":true,"dlp_fingerprint":"a".repeat(64),
            "dlp_context":{"device_id":"7594a349-2d42-4104-b2e3-4acf54ac1295","organization_id":"ace529a0-7aa4-4585-aaf2-85bc097e5b67","group_id":"none"}
        })}
    }
    fn trace()->Trace {
        Trace {fingerprint:"a".repeat(64),action:"block".into(),delivery:"not_sent".into(),decisions:vec![Decision{rule_id:"fixture.rule".into(),rule_revision:1,rule_name:"Frozen name".into(),mode:Mode::Active,consequence:"block".into(),condition:Truth::True,scope:Truth::True,outcome:"blocked".into(),occurrences:0}]}
    }
    #[test]
    fn journal_does_not_require_retaining_the_prompt() {
        let p=policy();
        let input=json!({"source":"browser","tool":"chrome","provider":"claude.ai","kind":"prompt","action":"blocked","characters":16,"labels":[],"prompt":"synthetic-secret"});
        let record=event(&p,1,input.clone(),trace()).unwrap();
        assert!(record.prompt.is_none());assert_eq!(record.dlp.unwrap().decisions[0].rule_name,"Frozen name");
        let mut forged=input;forged["dlp"]=serde_json::to_value(trace()).unwrap();
        let mut collecting=p.clone();collecting.config["collection"]["enabled"]=json!(true);
        assert!(super::super::browser_event(&collecting,1,forged).is_err());
        let mut foreign=trace();foreign.fingerprint="b".repeat(64);
        assert!(event(&p,1,json!({}),foreign).is_err());
    }
    fn delivery_state(collection: bool, journal_enabled: bool, revision: u64) -> crate::State {
        let mut current = policy();
        current.revision = revision;
        current.config["collection"]["enabled"] = json!(collection);
        current.config["dlp"]["journal"] = json!(journal_enabled);
        signed_delivery_state(current)
    }

    fn signed_delivery_state(current: ShadowPolicy) -> crate::State {
        let key = SigningKey::from_bytes(&[73; 32]);
        let raw = serde_json::to_vec(&current).unwrap();
        let signed = crate::Envelope {
            payload: STANDARD.encode(&raw),
            signature: STANDARD.encode(key.sign(&raw).to_bytes()),
        };
        crate::State {
            public_key: STANDARD.encode(key.verifying_key().as_bytes()),
            shadow_policy: Some(signed),
            shadow_revision: current.revision,
            ..Default::default()
        }
    }

    fn queued(dlp: bool) -> ShadowEvent {
        let mut event: ShadowEvent = serde_json::from_value(json!({
            "id":uuid::Uuid::new_v4(),"kind":"prompt","occurred_at":milvago_browser_agent::Timestamp::now(),
            "source":"browser","tool":if dlp {"chrome"} else {"safari"},"provider":"claude.ai",
            "action":if dlp {"blocked"} else {"observed"},"characters":9,"policy_revision":7,
            "prompt":"synthetic","files":["fixture.txt"]
        })).unwrap();
        if dlp { event.dlp = Some(trace()); }
        event
    }

    #[test]
    fn offline_collection_refusal_scrubs_before_signed_resume() {
        use super::super::{delivery_tests::http_many, flush_home, refresh_home};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let mut initial = policy();
        initial.config["collection"] = json!({"enabled":true,"store_content":true,"store_file_names":true});
        let mut state = signed_delivery_state(initial.clone());
        let mut ordinary = queued(false);
        ordinary.policy_revision = initial.revision;
        let ordinary_id = ordinary.id;
        let mut journal = queued(true);
        journal.prompt = None;
        journal.files.clear();
        let journal_id = journal.id;
        state.shadow_queue = vec![ordinary, journal];
        let device = uuid::Uuid::new_v4().to_string();
        state.device_id = device.clone();
        state.credential = "fixture-credential".into();

        let paused = delivery_state(false, true, 9).shadow_policy.unwrap();
        initial.revision = 10;
        let resumed = signed_delivery_state(initial).shadow_policy.unwrap();
        let mut invalid = resumed.clone();
        invalid.signature = STANDARD.encode([0; 64]);
        let step = AtomicUsize::new(0);
        let (url, peer) = http_many(6, move |body| {
            match step.fetch_add(1, Ordering::SeqCst) {
                0 => {
                    let events = body["events"].as_array().unwrap();
                    assert_eq!(events.len(), 2);
                    assert_eq!(events[0]["id"], json!(ordinary_id));
                    assert_eq!(events[0]["prompt"], "synthetic");
                    assert_eq!(events[0]["files"], json!(["fixture.txt"]));
                    (403, json!({"error":"collection_disabled"}))
                }
                1 => { assert!(body.is_null()); (200, json!(invalid)) }
                2 => { assert!(body.is_null()); (200, json!(paused)) }
                4 => { assert!(body.is_null()); (200, json!(resumed)) }
                delivery @ (3 | 5) => {
                    let events = body["events"].as_array().unwrap();
                    let id = if delivery == 3 { journal_id } else { ordinary_id };
                    assert_eq!(events.len(), 1);
                    assert_eq!(events[0]["id"], json!(id));
                    assert_eq!(events[0].get("dlp").is_some(), delivery == 3);
                    assert!(events[0].get("prompt").is_none() && events[0].get("files").is_none());
                    (200, json!({"accepted_ids":[id]}))
                }
                _ => unreachable!(),
            }
        });
        state.server_url = url;
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        crate::Store::open(home).unwrap().save(&state).unwrap();
        let reload = || crate::Store::open(home).unwrap().load().unwrap();
        let flush = || flush_home(home, false, time::Duration::ZERO);
        let refresh = || refresh_home(home, time::Duration::ZERO);

        assert_eq!(flush().unwrap_err().to_string(), "installation authorization refused");
        let refused = reload();
        assert_eq!(refused.device_id, device);
        assert_eq!(refused.credential, state.credential);
        assert_eq!(refused.authorization_generation, state.authorization_generation + 1);
        assert!(refused.shadow_policy.is_none() && !refused.shadow_online);
        assert_eq!(refused.shadow_queue.len(), 2);
        assert!(refused.shadow_queue.iter().all(|e| e.prompt.is_none() && e.files.is_empty()));

        assert!(refresh().is_err());
        assert!(reload().shadow_policy.is_none());
        assert!(flush().is_err());
        assert_eq!(refresh().unwrap().revision, 9);
        assert_eq!(flush().unwrap(), 1);
        let held = reload();
        assert_eq!(held.shadow_queue.len(), 1);
        assert_eq!(held.shadow_queue[0].id, ordinary_id);
        assert_eq!(refresh().unwrap().revision, 10);
        assert_eq!(flush().unwrap(), 1);
        peer.join().unwrap();
        let final_state = reload();
        assert!(final_state.shadow_queue.is_empty());
        assert_eq!(final_state.device_id, device);
        assert_eq!(final_state.credential, state.credential);
    }

    // The response acknowledges exactly the IDs observed on the production sender's socket.
    fn flush_to_peer(state: &mut crate::State) -> Vec<Value> {
        let (sender, receiver) = std::sync::mpsc::channel();
        let (url, peer) = super::super::delivery_tests::http(move |mut batch| {
            let events = batch["events"].take();
            let ids: Vec<_> = events.as_array().unwrap().iter().map(|event| event["id"].clone()).collect();
            sender.send(events).unwrap();
            (200, json!({"accepted_ids":ids}))
        });
        state.server_url = url;
        let delivered = super::super::flush(state).unwrap();
        peer.join().unwrap();
        let events = receiver.recv().unwrap().as_array().unwrap().clone();
        assert_eq!(delivered, events.len());
        events
    }

    #[test]
    fn metadata_backlog_leaves_room_for_the_authorized_dlp_journal() {
        let mut state = delivery_state(false, true, 8);
        let ordinary: Vec<_> = (0..101).map(|_| queued(false)).collect();
        let ids: Vec<_> = ordinary.iter().map(|event| event.id).collect();
        state.shadow_queue = ordinary;
        for id in &ids {state.browser_queue_owners.insert(*id,"uid:501".into());}
        let journal = queued(true);
        let journal_id = journal.id;
        state.shadow_queue.push(journal);
        let events = flush_to_peer(&mut state);
        assert_eq!(events.len(), 1, "only independently authorized DLP metadata may leave the queue");
        assert_eq!(events[0]["id"], json!(journal_id));
        assert_eq!(events[0]["policy_revision"],7);
        assert!(events[0].get("dlp").is_some() && events[0].get("prompt").is_none() && events[0].get("files").is_none());
        assert_eq!(state.shadow_queue.iter().map(|e| e.id).collect::<Vec<_>>(), ids);
        assert!(state.shadow_queue.iter().all(|e| e.prompt.is_none() && e.files.is_empty()));
        assert_eq!(state.browser_queue_owners.len(),101);
        state.server_url = "invalid".into();
        assert_eq!(super::super::flush(&mut state).unwrap(),0);
        state.shadow_policy = delivery_state(true,true,9).shadow_policy;
        state.shadow_revision = 9;
        let resumed = flush_to_peer(&mut state);
        assert_eq!(resumed.len(),100);
        assert_eq!(resumed[0]["id"],json!(ids[0]));
        assert!(resumed.iter().all(|e| e.get("prompt").is_none() && e.get("files").is_none()));
        assert_eq!(state.shadow_queue.len(),1);
        assert_eq!(state.shadow_queue[0].id,ids[100]);
    }

    #[test]
    fn collection_can_resume_while_the_dlp_journal_stays_paused() {
        let mut state = delivery_state(true, false, 9);
        let journal = queued(true);
        let journal_id = journal.id;
        let ordinary = queued(false);
        let ordinary_id = ordinary.id;
        state.shadow_queue = vec![journal, ordinary];
        let delivered = flush_to_peer(&mut state);
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0]["id"], json!(ordinary_id));
        assert!(delivered[0].get("dlp").is_none());
        assert_eq!(state.shadow_queue.len(), 1);
        assert_eq!(state.shadow_queue[0].id, journal_id);
    }

    #[test]
    fn ack_cannot_remove_an_event_withheld_from_the_batch() {
        let mut state = delivery_state(false, true, 8);
        let ordinary = queued(false);
        let journal = queued(true);
        let held = ordinary.id;
        let offered = journal.id;
        state.shadow_queue = vec![ordinary, journal];
        let (url, peer) = super::super::delivery_tests::http(move |body| {
            assert_eq!(body["events"].as_array().unwrap().len(), 1);
            assert_eq!(body["events"][0]["id"], json!(offered));
            (200, json!({"accepted_ids":[offered, held]}))
        });
        state.server_url = url;
        let error = super::super::flush(&mut state).unwrap_err();
        peer.join().unwrap();
        assert_eq!(error.to_string(), "unknown acknowledgement");
        assert_eq!(state.shadow_queue.len(), 2);
        assert_eq!(state.shadow_queue[0].id, held);
        assert_eq!(state.shadow_queue[1].id, offered);
    }

    #[test]
    fn queued_browser_completion_waits_for_verified_collection_permission() {
        let mut state = delivery_state(false, true, 8);
        let id = uuid::Uuid::new_v4();
        let metadata = json!({"model":"synthetic-model","conversation_id":"synthetic-conversation"});
        let completion = super::super::ShadowCompletion::parse_for(id, &metadata).unwrap();
        assert!(super::super::complete(&mut state, completion).unwrap());
        let (url, peer) = super::super::delivery_tests::http(move |body| {
            assert_eq!(body["completions"], json!([{
                "id":id, "model":"synthetic-model", "conversation_id":"synthetic-conversation"
            }]));
            (200, json!({"applied_ids":[id]}))
        });
        state.server_url = url;
        let mut forged = delivery_state(true, true, 8).shadow_policy.unwrap();
        forged.signature = STANDARD.encode([0; 64]);
        for policy in [state.shadow_policy.clone(), delivery_state(false, false, 8).shadow_policy, None, Some(forged)] {
            state.shadow_policy = policy;
            assert_eq!(super::super::flush(&mut state).unwrap(), 0);
            assert_eq!(state.shadow_completions.len(), 1, "browser metadata left without collection permission");
            assert_eq!(state.shadow_completions[0].id, id);
        }
        state.shadow_policy = delivery_state(true, false, 9).shadow_policy;
        state.shadow_revision = 9;
        assert_eq!(super::super::flush(&mut state).unwrap(), 0);
        peer.join().unwrap();
        assert!(state.shadow_completions.is_empty());
    }

    #[test]
    fn paused_collection_and_journal_keep_queue_without_contacting_the_server() {
        let mut state = delivery_state(false,false,8);
        state.server_url = "invalid".into();
        state.shadow_queue = vec![queued(false),queued(true)];
        assert_eq!(super::super::flush(&mut state).unwrap(),0);
        assert_eq!(state.shadow_queue.len(),2);
        assert!(state.shadow_queue.iter().all(|e| e.prompt.is_none() && e.files.is_empty()));
    }

    #[test]
    fn unverifiable_delivery_policy_holds_events_and_scrubs_retained_content() {
        let mut state = delivery_state(true,true,8);
        state.shadow_policy.as_mut().unwrap().signature = STANDARD.encode([0;64]);
        // A request sent to this address would make the result depend on URL parsing.
        state.server_url="invalid".into();
        state.shadow_queue=vec![queued(true),queued(false)];
        let invalid_policy = super::super::cached(&state).unwrap_err();
        let error = super::super::flush(&mut state).unwrap_err();
        assert_eq!(error.to_string(), invalid_policy.to_string());
        assert_eq!(state.shadow_queue.len(),2);
        assert!(state.shadow_queue.iter().all(|e| e.prompt.is_none() && e.files.is_empty()));
    }

    #[test]
    fn network_observation_advances_only_an_existing_prepared_trace() {
        let mut t=trace(); t.delivery="prepared".into(); t.action="transform".into(); t.decisions[0].outcome="prepared".into();
        t.observed(); assert_eq!(t.delivery,"observed"); assert_eq!(t.decisions[0].outcome,"observed");
        let frozen=serde_json::to_value(&t).unwrap(); t.observed(); assert_eq!(serde_json::to_value(&t).unwrap(),frozen);
        for state in ["not_sent","cancelled","unknown"] {let mut t=trace();t.delivery=state.into();t.observed();assert_eq!(t.delivery,state);assert_eq!(t.decisions[0].outcome,"blocked");}
    }
    #[test]
    fn signed_v4_requires_a_valid_endpoint_engine_configuration() {
        let key=SigningKey::from_bytes(&[73;32]);
        let sign=|policy:&ShadowPolicy|{let raw=serde_json::to_vec(policy).unwrap();crate::Envelope{payload:STANDARD.encode(&raw),signature:STANDARD.encode(key.sign(&raw).to_bytes())}};
        let mut p=policy();let public=STANDARD.encode(key.verifying_key().as_bytes());
        assert!(super::super::verify(&sign(&p),&public,0,Timestamp::now()).is_ok());
        p.config["dlp"]["schema_version"]=json!(99);
        assert!(super::super::verify(&sign(&p),&public,0,Timestamp::now()).is_err());
        p=policy();p.version=3;
        assert!(super::super::verify(&sign(&p),&public,0,Timestamp::now()).is_err());
        p=policy();p.config["dlp"]["domain"]=json!("server");
        assert!(super::super::verify(&sign(&p),&public,0,Timestamp::now()).is_err());
    }
}
