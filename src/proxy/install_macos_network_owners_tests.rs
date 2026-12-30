use super::*;
fn context()->Context{Context::fixture([7;32])}
fn boot()->uuid::Uuid{uuid::Uuid::from_bytes([8;16])}
fn caller(uid:u32,incarnation:u8)->Caller{Caller::fixture_owner([incarnation as u32;8],[incarnation;32],uid,uuid::Uuid::from_bytes([incarnation;16]))}
fn activate(state:&State,who:Caller)->State{let t=uuid::Uuid::new_v4();state.grant(context(),Operation::Activation,who,t,boot()).unwrap().settle(context(),who,t,boot()).unwrap()}
fn observed(state:&State,who:Caller)->State{let t=uuid::Uuid::new_v4();state.grant(context(),Operation::Retirement,who,t,boot()).unwrap().observe_retirement(context(),who,t,boot()).unwrap()}
#[test]
fn proxy_network_owners_update_needs_an_app_even_without_activation() {
    let active = State::initial(context()).unwrap();
    let app = (501, uuid::Uuid::from_bytes([9; 16]));
    assert!(active.require_update_apps(context(), &[]).is_err());
    assert!(active.require_update_apps(context(), &[(501, uuid::Uuid::nil())]).is_err());
    assert!(active.require_update_apps(context(), &[(u32::MAX, app.1)]).is_err());
    assert!(active.require_update_apps(context(), &[app; OWNERS_LIMIT + 1]).is_err());
    assert!(active.require_update_apps(Context::fixture([1; 32]), &[app]).is_err());
    active.require_update_apps(context(), &[app]).unwrap();
    assert!(active.require_retirement_observed(context(), boot()).is_err());
}

#[test]
fn proxy_network_owners_update_reserves_relay_capacity_before_withdrawal() {
    let mut state = State::initial(context()).unwrap();
    let mut apps = Vec::new();
    for n in 1..=OWNERS_LIMIT as u8 {
        let uid = 500 + u32::from(n);
        apps.push((uid, uuid::Uuid::from_bytes([n; 16])));
        state = activate(&state, caller(uid, n));
        assert_eq!(state.require_update_apps(context(), &apps).is_ok(), n <= 4, "{n} owners");
    }
    // Unrelated open apps are not additional recorded activation owners.
    State::initial(context()).unwrap().require_update_apps(context(), &apps).unwrap();
}

#[test]
fn proxy_network_owners_update_needs_each_incarnation_and_settled_history() {
    let a = (501, uuid::Uuid::from_bytes([9; 16]));
    let b = (502, uuid::Uuid::from_bytes([10; 16]));
    let initial = State::initial(context()).unwrap();
    let pending = initial.grant(context(), Operation::Activation, caller(501, 9), uuid::Uuid::new_v4(), boot()).unwrap();
    assert!(pending.require_update_apps(context(), &[a]).is_err());
    let active = activate(&activate(&initial, caller(501, 9)), caller(502, 10));
    for apps in [vec![a], vec![a, a], vec![a, (502, a.1)], vec![a, (503, b.1)]] {
        assert!(active.require_update_apps(context(), &apps).is_err());
    }
    active.require_update_apps(context(), &[b, a]).unwrap();
    assert!(active.fence(context()).unwrap().require_update_apps(context(), &[a, b]).is_err());
    let mut unknown = active;
    unknown.owners.as_mut().unwrap().untracked_history = true;
    assert!(unknown.require_update_apps(context(), &[a, b]).is_err());
}

#[test]fn proxy_network_owners_activation_is_recorded_before_any_settlement(){
    let who=caller(501,9);let ticket=uuid::Uuid::new_v4();let old=State::initial(context()).unwrap();
    let granted=old.grant(context(),Operation::Activation,who,ticket,boot()).unwrap();
    assert_eq!(granted.owners.as_ref().unwrap().known,vec![who.owner().unwrap()]);assert!(granted.pending());
    let settled=granted.settle(context(),who,ticket,boot()).unwrap();assert_eq!(settled.owners,granted.owners);
    old.succeeds(&granted,context()).unwrap();granted.succeeds(&settled,context()).unwrap();
}
#[test]fn proxy_network_owners_retirement_removes_only_the_exact_owner(){
    let a=caller(501,9);let b=caller(502,10);let active=activate(&activate(&State::initial(context()).unwrap(),a),b);
    let retiring=active.fence(context()).unwrap();let one=observed(&retiring,b);
    assert_eq!(one.owners.as_ref().unwrap().known,vec![a.owner().unwrap()]);assert!(one.require_retirement_observed(context(),boot()).is_err());
    let all=observed(&one,a);all.require_retirement_observed(context(),boot()).unwrap();assert!(all.owners.as_ref().unwrap().known.is_empty());
}
#[test]fn proxy_network_owners_numeric_uid_reuse_never_overwrites_an_incarnation(){
    let old=caller(501,9);let new=caller(501,10);let active=activate(&activate(&State::initial(context()).unwrap(),old),new);
    assert_eq!(active.owners.as_ref().unwrap().known.len(),2);
    let done=observed(&active.fence(context()).unwrap(),new);
    assert_eq!(done.owners.as_ref().unwrap().known,vec![old.owner().unwrap()]);assert!(done.require_retirement_observed(context(),boot()).is_err());
}
#[test]fn proxy_network_owners_bound_refuses_new_entries_without_eviction_and_fits_complete_wire(){
    let mut state=State::initial(context()).unwrap();
    for n in 1..=OWNERS_LIMIT{state=activate(&state,caller(n as u32,n as u8));}
    assert_eq!(state.owners.as_ref().unwrap().known.len(),OWNERS_LIMIT);assert!(state.encode(context()).unwrap().len()<=LIMIT);
    let before=state.encode(context()).unwrap();assert!(state.grant(context(),Operation::Activation,caller(999,99),uuid::Uuid::new_v4(),boot()).is_err());assert_eq!(state.encode(context()).unwrap(),before);
    state=activate(&state,caller(1,1));assert_eq!(state.owners.as_ref().unwrap().known.len(),OWNERS_LIMIT);
    let done=observed(&state.fence(context()).unwrap(),caller(1,1));assert_eq!(done.owners.as_ref().unwrap().known.len(),OWNERS_LIMIT-1);
    // Exercise complete canonical bytes with the largest decimal UID/audit,
    // context/process bytes and revision, not only the owner count.
    let c=Context::fixture([254;32]);let mut large=State::initial(c).unwrap();
    for n in 0..OWNERS_LIMIT{
        let mut bytes=[254;16];bytes[15]=n as u8;
        let who=Caller::fixture_owner([u32::MAX-1;8],[254;32],u32::MAX-1-n as u32,uuid::Uuid::from_bytes(bytes));
        let t=uuid::Uuid::new_v4();let granted=large.grant(c,Operation::Activation,who,t,boot()).unwrap();
        assert!(granted.encode(c).unwrap().len()<=LIMIT);
        large=granted.settle(c,who,t,boot()).unwrap();if n==0{large.revision=u64::MAX-100;}
    }
    assert_eq!(large.owners.as_ref().unwrap().known.len(),OWNERS_LIMIT);assert!(large.encode(c).unwrap().len()<=LIMIT);
    let who=Caller::fixture_owner([u32::MAX-1;8],[254;32],u32::MAX-1,uuid::Uuid::from_bytes({let mut v=[254;16];v[15]=0;v}));
    let pending=large.fence(c).unwrap().grant(c,Operation::Retirement,who,uuid::Uuid::new_v4(),boot()).unwrap();
    assert!(pending.recover_after_boot(c,uuid::Uuid::from_bytes([9;16])).unwrap().encode(c).unwrap().len()<=LIMIT);
}
#[test]fn proxy_network_owners_legacy_bytes_roundtrip_and_never_become_complete_history(){
    let who=caller(501,9);let mut old=activate(&State::initial(context()).unwrap(),who);
    old.schema=1;old.owners=None;old.request.as_mut().unwrap().owner=None;
    let bytes=old.encode(context()).unwrap();assert!(!String::from_utf8_lossy(&bytes).contains("owners"));assert_eq!(State::parse(&bytes,context()).unwrap().encode(context()).unwrap(),bytes);
    let fenced=old.fence(context()).unwrap();assert!(fenced.owners.as_ref().unwrap().untracked_history);old.succeeds(&fenced,context()).unwrap();
    let done=observed(&fenced,who);assert!(done.owners.as_ref().unwrap().known.is_empty());assert!(done.owners.as_ref().unwrap().untracked_history);assert!(done.require_retirement_observed(context(),boot()).is_err());
    let mut forged=done.clone();forged.owners.as_mut().unwrap().untracked_history=false;assert!(done.succeeds(&forged,context()).is_err());
}
#[test]fn proxy_network_owners_changed_directory_identity_or_root_readiness_cannot_settle_an_app(){
    let who=caller(0,9);let ticket=uuid::Uuid::new_v4();let granted=State::initial(context()).unwrap().fence(context()).unwrap().grant(context(),Operation::Retirement,who,ticket,boot()).unwrap();
    assert!(granted.observe_retirement(context(),caller(0,10),ticket,boot()).is_err());
    let mut same=who;same.owner=caller(0,10).owner;assert!(granted.own_request(same,boot()).is_none());assert!(granted.observe_retirement(context(),same,ticket,boot()).is_err());
    let mut root=who;root.owner=None;assert!(State::initial(context()).unwrap().grant(context(),Operation::Activation,root,ticket,boot()).is_err());
    assert!(granted.observe_retirement(context(),root,ticket,boot()).is_err());
}
#[test]fn proxy_network_owners_canonical_lists_reject_duplicates_unknown_owner_and_credential_fields(){
    let who=caller(501,9);let state=activate(&State::initial(context()).unwrap(),who);
    let mut duplicate=state.clone();duplicate.owners.as_mut().unwrap().known.push(who.owner().unwrap());assert!(duplicate.encode(context()).is_err());
    let mut missing=state.clone();missing.owners.as_mut().unwrap().known.clear();assert!(missing.encode(context()).is_err());
    let mut sentinel=state.clone();sentinel.owners.as_mut().unwrap().known[0].guid=uuid::Uuid::nil();assert!(sentinel.encode(context()).is_err());
    let bytes=state.encode(context()).unwrap();let text=String::from_utf8(bytes).unwrap();let bad=text.replacen("\"uid\":501","\"uid\":501,\"home\":\"/synthetic\"",1);assert!(State::parse(bad.as_bytes(),context()).is_err());
}
#[test]fn proxy_network_owners_pending_failed_settlement_boot_change_and_idempotent_observation_preserve_history(){
    let who=caller(501,9);let active=activate(&State::initial(context()).unwrap(),who);let fenced=active.fence(context()).unwrap();
    let ticket=uuid::Uuid::new_v4();let pending=fenced.grant(context(),Operation::Retirement,who,ticket,boot()).unwrap();
    assert_eq!(pending.owners,fenced.owners);assert!(pending.observe_retirement(context(),who,ticket,uuid::Uuid::new_v4()).is_err());
    let failed=pending.settle(context(),who,ticket,boot()).unwrap();assert_eq!(failed.owners,pending.owners);assert!(failed.observe_retirement(context(),who,ticket,boot()).is_err());
    let done=observed(&failed,who);let t=done.request.as_ref().unwrap().ticket;let again=done.observe_retirement(context(),who,t,boot()).unwrap();assert_eq!(again,done);
}

#[test]fn proxy_network_owners_prior_boot_pending_interrupts_without_forgetting_any_owner(){
    let a=caller(501,9);let b=caller(502,10);let current=uuid::Uuid::from_bytes([11;16]);
    for operation in [Operation::Activation,Operation::Retirement]{
        let active=activate(&State::initial(context()).unwrap(),a);
        let before=if operation==Operation::Retirement{active.fence(context()).unwrap()}else{active};
        let ticket=uuid::Uuid::new_v4();let pending=before.grant(context(),operation,a,ticket,boot()).unwrap().fence(context()).unwrap();
        let interrupted=pending.recover_after_boot(context(),current).unwrap();pending.succeeds(&interrupted,context()).unwrap();
        let later=uuid::Uuid::from_bytes([12;16]);
        assert_eq!(pending.recover_staged_interruption(context(),&interrupted,later).unwrap(),interrupted);
        assert!(pending.recover_staged_interruption(context(),&interrupted,boot()).is_err());
        assert!(pending.recover_staged_interruption(context(),&interrupted,current).is_err());
        assert_eq!(interrupted.owners,pending.owners);assert!(interrupted.retiring()&&!interrupted.pending());
        let mut expected=pending.request.clone().unwrap();expected.phase=Phase::Interrupted;expected.interrupted_boot=Some(current);
        assert_eq!(interrupted.request,Some(expected));assert_eq!(interrupted.revision,pending.revision+1);
        for observed_boot in [boot(),current]{
            assert!(interrupted.own_request(a,observed_boot).is_none());
            assert!(interrupted.settle(context(),a,ticket,observed_boot).is_err());
            assert!(interrupted.observe_retirement(context(),a,ticket,observed_boot).is_err());
            assert!(interrupted.require_retirement_observed(context(),observed_boot).is_err());
        }
        assert!(interrupted.grant(context(),Operation::Activation,b,uuid::Uuid::new_v4(),current).is_err());
        assert!(interrupted.grant(context(),Operation::Retirement,b,ticket,current).is_err());
        let fresh=uuid::Uuid::new_v4();let next=interrupted.grant(context(),Operation::Retirement,b,fresh,current).unwrap();
        interrupted.succeeds(&next,context()).unwrap();assert!(next.request.as_ref().unwrap().interrupted_boot.is_none());
        let done=next.observe_retirement(context(),b,fresh,current).unwrap();
        assert_eq!(done.owners,pending.owners);assert!(done.require_retirement_observed(context(),current).is_err());
    }
}
#[test]fn proxy_network_owners_same_boot_and_terminal_requests_are_never_abandoned(){
    let a=caller(501,9);let t=uuid::Uuid::new_v4();
    let pending=State::initial(context()).unwrap().fence(context()).unwrap().grant(context(),Operation::Retirement,a,t,boot()).unwrap();
    for _ in 0..100{assert_eq!(pending.recover_after_boot(context(),boot()).unwrap(),pending);}
    for terminal in [pending.settle(context(),a,t,boot()).unwrap(),pending.observe_retirement(context(),a,t,boot()).unwrap()]{
        assert_eq!(terminal.recover_after_boot(context(),uuid::Uuid::new_v4()).unwrap(),terminal);
    }
    let current=uuid::Uuid::from_bytes([11;16]);let done=pending.recover_after_boot(context(),current).unwrap();
    assert_eq!(done.recover_after_boot(context(),current).unwrap(),done);
    assert_eq!(done.recover_after_boot(context(),uuid::Uuid::new_v4()).unwrap(),done);
}
#[test]fn proxy_network_owners_interruption_rejects_invalid_boot_context_overflow_and_forgery(){
    let a=caller(501,9);let t=uuid::Uuid::new_v4();let current=uuid::Uuid::from_bytes([11;16]);
    let active=State::initial(context()).unwrap().grant(context(),Operation::Activation,a,t,boot()).unwrap();
    assert!(active.recover_after_boot(context(),current).is_err());let pending=active.fence(context()).unwrap();
    for invalid in [uuid::Uuid::nil(),uuid::Uuid::max()]{assert!(pending.recover_after_boot(context(),invalid).is_err());}
    assert!(pending.recover_after_boot(Context::fixture([12;32]),current).is_err());
    let mut overflow=pending.clone();overflow.revision=u64::MAX;assert!(overflow.recover_after_boot(context(),current).is_err());
    let done=pending.recover_after_boot(context(),current).unwrap();
    for n in 0..6{
        let mut forged=done.clone();match n{
            0=>forged.owners.as_mut().unwrap().known.clear(),
            1=>forged.request.as_mut().unwrap().ticket=uuid::Uuid::new_v4(),
            2=>forged.request.as_mut().unwrap().audit[0]^=1,
            3=>forged.request.as_mut().unwrap().owner=caller(502,10).owner,
            4=>forged.revision+=1,
            _=>forged.owners.as_mut().unwrap().untracked_history=true,
        }assert!(pending.succeeds(&forged,context()).is_err());
    }
}
#[test]fn proxy_network_owners_interrupted_wire_requires_exact_phase_and_distinct_canonical_boot(){
    let a=caller(501,9);let pending=State::initial(context()).unwrap().fence(context()).unwrap().grant(context(),Operation::Retirement,a,uuid::Uuid::new_v4(),boot()).unwrap();
    let done=pending.recover_after_boot(context(),uuid::Uuid::from_bytes([11;16])).unwrap();
    let bytes=done.encode(context()).unwrap();assert_eq!(State::parse(&bytes,context()).unwrap(),done);
    for n in 0..6{
        let mut bad=done.clone();match n{
            0=>bad.request.as_mut().unwrap().interrupted_boot=None,
            1=>bad.request.as_mut().unwrap().interrupted_boot=Some(boot()),
            2=>bad.request.as_mut().unwrap().interrupted_boot=Some(uuid::Uuid::nil()),
            3=>bad.request.as_mut().unwrap().interrupted_boot=Some(uuid::Uuid::max()),
            4=>bad.request.as_mut().unwrap().phase=Phase::Pending,
            _=>bad.mode=Mode::Active,
        }assert!(bad.encode(context()).is_err());
    }
    let text=String::from_utf8(bytes).unwrap();
    let original=format!("\"interrupted_boot\":\"{}\"",uuid::Uuid::from_bytes([11;16]));assert_eq!(text.matches(&original).count(),1);
    for replace in ["\"interrupted_boot\":true", "\"interrupted_boot\":\"bad\""]{
        assert!(State::parse(text.replacen(&original,replace,1).as_bytes(),context()).is_err());
    }
}
#[test]fn proxy_network_owners_interrupted_legacy_history_stays_unknown_after_new_observation(){
    let a=caller(501,9);let t=uuid::Uuid::new_v4();let current=uuid::Uuid::from_bytes([11;16]);
    let mut old=State::initial(context()).unwrap().grant(context(),Operation::Activation,a,t,boot()).unwrap();
    old.schema=1;old.owners=None;old.request.as_mut().unwrap().owner=None;
    let fenced=old.fence(context()).unwrap();let done=fenced.recover_after_boot(context(),current).unwrap();
    assert_eq!(fenced.recover_staged_interruption(context(),&done,uuid::Uuid::from_bytes([12;16])).unwrap(),done);
    fenced.succeeds(&done,context()).unwrap();assert!(done.owners.as_ref().unwrap().untracked_history);
    let new_t=uuid::Uuid::new_v4();let observed=done.grant(context(),Operation::Retirement,a,new_t,current).unwrap().observe_retirement(context(),a,new_t,current).unwrap();
    assert!(observed.owners.as_ref().unwrap().known.is_empty());assert!(observed.owners.as_ref().unwrap().untracked_history);
    assert!(observed.require_retirement_observed(context(),current).is_err());
}

#[test]fn proxy_network_owners_seal_preserves_original_observation_and_closes_all_app_mutations(){
    let a=caller(501,9);let old=observed(&activate(&State::initial(context()).unwrap(),a).fence(context()).unwrap(),a);
    let sealed=old.seal(context(),boot()).unwrap();old.succeeds(&sealed,context()).unwrap();
    assert!(sealed.sealed()&&sealed.retiring()&&!sealed.pending());assert_eq!(sealed.schema,3);
    assert_eq!(sealed.revision,old.revision+1);assert_eq!(sealed.request,old.request);assert_eq!(sealed.owners,old.owners);
    assert_eq!(sealed.seal(context(),boot()).unwrap(),sealed);assert_eq!(sealed.fence(context()).unwrap(),sealed);
    let bytes=sealed.encode(context()).unwrap();assert!(bytes.len()<=LIMIT);assert_eq!(State::parse(&bytes,context()).unwrap(),sealed);
    let ticket=old.request.as_ref().unwrap().ticket;
    for who in [a,caller(502,10)]{for b in [boot(),uuid::Uuid::new_v4()]{
        assert!(sealed.own_request(who,b).is_none());
        for op in [Operation::Activation,Operation::Retirement]{assert!(sealed.grant(context(),op,who,uuid::Uuid::new_v4(),b).is_err());}
        assert!(sealed.settle(context(),who,ticket,b).is_err());assert!(sealed.observe_retirement(context(),who,ticket,b).is_err());
    }}
}
#[test]fn proxy_network_owners_seal_requires_complete_current_observed_history(){
    let a=caller(501,9);let initial=State::initial(context()).unwrap();let active=activate(&initial,a);let fenced=active.fence(context()).unwrap();
    let t=uuid::Uuid::new_v4();let pending=fenced.grant(context(),Operation::Retirement,a,t,boot()).unwrap();let done=pending.observe_retirement(context(),a,t,boot()).unwrap();
    for state in [initial,active,fenced,pending.clone(),pending.settle(context(),a,t,boot()).unwrap()]{assert!(state.seal(context(),boot()).is_err());}
    let mut unknown=done.clone();unknown.owners.as_mut().unwrap().untracked_history=true;assert!(unknown.seal(context(),boot()).is_err());
    let mut other=done.clone();other.owners.as_mut().unwrap().add(caller(502,10).owner().unwrap()).unwrap();assert!(other.seal(context(),boot()).is_err());
    for b in [uuid::Uuid::nil(),uuid::Uuid::max(),uuid::Uuid::new_v4()]{assert!(done.seal(context(),b).is_err());}
    assert!(done.seal(Context::fixture([3;32]),boot()).is_err());let mut overflow=done;overflow.revision=u64::MAX;assert!(overflow.seal(context(),boot()).is_err());
}
#[test]fn proxy_network_owners_seal_wire_rejects_incomplete_and_mixed_schema_states(){
    let a=caller(501,9);let old=observed(&State::initial(context()).unwrap().fence(context()).unwrap(),a);let sealed=old.seal(context(),boot()).unwrap();
    for n in 0..8{let mut bad=sealed.clone();match n{
        0=>bad.schema=2,1=>bad.mode=Mode::Retiring,2=>bad.request=None,3=>bad.request.as_mut().unwrap().phase=Phase::Pending,
        4=>bad.owners.as_mut().unwrap().untracked_history=true,5=>bad.request.as_mut().unwrap().owner=None,
        6=>bad.owners.as_mut().unwrap().add(caller(502,10).owner().unwrap()).unwrap(),_=>bad.revision=0,
    }assert!(State::parse(&serde_json::to_vec(&bad).unwrap(),context()).is_err(),"{n}");}
    for bad in [b"null".to_vec(),b"\x89PNG\r\n".to_vec(),vec![b'x';LIMIT+1]]{assert!(State::parse(&bad,context()).is_err());}
}
#[test]fn proxy_network_owners_seal_survives_boot_without_minting_fresh_observation(){
    let a=caller(501,9);let old=observed(&State::initial(context()).unwrap().fence(context()).unwrap(),a);let sealed=old.seal(context(),boot()).unwrap();
    let next=uuid::Uuid::new_v4();assert_eq!(sealed.recover_after_boot(context(),next).unwrap(),sealed);
    assert!(sealed.require_retirement_observed(context(),next).is_err());assert!(sealed.seal(context(),next).is_err());
    let pending=State::initial(context()).unwrap().fence(context()).unwrap().grant(context(),Operation::Retirement,a,uuid::Uuid::new_v4(),boot()).unwrap();
    assert!(sealed.recover_staged_interruption(context(),&pending.recover_after_boot(context(),next).unwrap(),uuid::Uuid::new_v4()).is_err());
}
#[test]fn proxy_network_owners_seal_successor_cannot_rebind_history_or_reopen(){
    let a=caller(501,9);let old=observed(&State::initial(context()).unwrap().fence(context()).unwrap(),a);let sealed=old.seal(context(),boot()).unwrap();
    for n in 0..6{let mut bad=sealed.clone();match n{
        0=>bad.request.as_mut().unwrap().ticket=uuid::Uuid::new_v4(),1=>bad.request.as_mut().unwrap().boot=uuid::Uuid::new_v4(),
        2=>bad.request.as_mut().unwrap().audit[0]^=1,3=>bad.revision+=1,4=>bad.request.as_mut().unwrap().process[0]^=1,
        _=>bad.request.as_mut().unwrap().owner=Some(caller(502,10).owner().unwrap()),
    }assert!(old.succeeds(&bad,context()).is_err());assert!(sealed.succeeds(&bad,context()).is_err());}
    assert!(sealed.succeeds(&old,context()).is_err());assert!(sealed.succeeds(&State::initial(context()).unwrap(),context()).is_err());
}
#[test]fn proxy_network_owners_seal_keeps_old_schema_bytes_and_unknown_history_closed(){
    let a=caller(501,9);let state=observed(&State::initial(context()).unwrap().fence(context()).unwrap(),a);
    let bytes=state.encode(context()).unwrap();assert_eq!(State::parse(&bytes,context()).unwrap().encode(context()).unwrap(),bytes);assert!(!String::from_utf8_lossy(&bytes).contains("sealed"));
    let mut legacy=state;legacy.schema=1;legacy.owners=None;legacy.request.as_mut().unwrap().owner=None;
    let bytes=legacy.encode(context()).unwrap();assert_eq!(State::parse(&bytes,context()).unwrap().encode(context()).unwrap(),bytes);assert!(legacy.seal(context(),boot()).is_err());
}
