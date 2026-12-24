use super::*;
fn context()->Context{Context::fixture([7;32])}
fn boot()->uuid::Uuid{uuid::Uuid::from_bytes([8;16])}
fn caller()->Caller{Caller::fixture_owner([9;8],[9;32],501,uuid::Uuid::from_bytes([9;16]))}
fn observed()->State{
    let c=context();let who=caller();let activation=uuid::Uuid::new_v4();let retirement=uuid::Uuid::new_v4();
    State::initial(c).unwrap().grant(c,Operation::Activation,who,activation,boot()).unwrap().settle(c,who,activation,boot()).unwrap()
        .fence(c).unwrap().grant(c,Operation::Retirement,who,retirement,boot()).unwrap().observe_retirement(c,who,retirement,boot()).unwrap()
}
fn sealed()->State{observed().seal(context(),boot()).unwrap()}
#[test]fn proxy_network_release_retains_exact_history_and_new_activation_keeps_it(){
    let old=sealed();let bytes=old.encode(context()).unwrap();let current=Context::fixture([11;32]);let operation=uuid::Uuid::new_v4();
    let next=old.release_successor(context(),current,operation,boot()).unwrap();let history=next.release.as_ref().unwrap();
    assert_eq!(next.schema,4);assert_eq!(next.revision,old.revision+1);assert_eq!(next.owners,old.owners);assert!(next.request.is_none()&&!next.retiring());
    assert_eq!(history.previous_state,crate::proxy::policy::digest(b"milvago.macos.lifecycle-release-history.v1",&[&bytes]));assert_eq!(history.previous_context,context().digest());
    assert_eq!(history.retired_ticket,old.request.as_ref().unwrap().ticket);assert_eq!(history.retired_boot,boot());assert_eq!(old.encode(context()).unwrap(),bytes);
    let who=caller();let ticket=uuid::Uuid::new_v4();let granted=next.grant(current,Operation::Activation,who,ticket,boot()).unwrap();next.succeeds(&granted,current).unwrap();
    let settled=granted.settle(current,who,ticket,boot()).unwrap();assert_eq!(settled.release,next.release);assert_eq!(State::parse(&settled.encode(current).unwrap(),current).unwrap(),settled);
    for ticket in [history.retired_ticket,operation]{assert!(next.grant(current,Operation::Activation,who,ticket,boot()).is_err());}
}
#[test]fn proxy_network_release_requires_sealed_complete_current_boot_history(){
    let current=Context::fixture([11;32]);
    for state in [State::initial(context()).unwrap(),observed()]{assert!(state.release_successor(context(),current,uuid::Uuid::new_v4(),boot()).is_err());}
    let old=sealed();for c in [context(),Context::fixture([0;32]),Context::fixture([u8::MAX;32])]{assert!(old.release_successor(context(),c,uuid::Uuid::new_v4(),boot()).is_err());}
    for b in [uuid::Uuid::nil(),uuid::Uuid::max(),uuid::Uuid::new_v4()]{assert!(old.release_successor(context(),current,uuid::Uuid::new_v4(),b).is_err());}
    for op in [uuid::Uuid::nil(),uuid::Uuid::max(),old.request.as_ref().unwrap().ticket]{assert!(old.release_successor(context(),current,op,boot()).is_err());}
    let mut unknown=old.clone();unknown.owners.as_mut().unwrap().untracked_history=true;assert!(unknown.release_successor(context(),current,uuid::Uuid::new_v4(),boot()).is_err());
    let mut other=old;other.owners.as_mut().unwrap().add(Owner{uid:502,guid:uuid::Uuid::new_v4()}).unwrap();assert!(other.release_successor(context(),current,uuid::Uuid::new_v4(),boot()).is_err());
}
#[test]fn proxy_network_release_ordinary_journal_cannot_unseal_or_rewrite_edge(){
    let old=sealed();let current=Context::fixture([11;32]);let next=old.release_successor(context(),current,uuid::Uuid::new_v4(),boot()).unwrap();
    assert!(old.succeeds(&next,context()).is_err());assert!(old.succeeds(&next,current).is_err());assert!(next.succeeds(&State::initial(current).unwrap(),current).is_err());
    for n in 0..5{let mut bad=next.clone();let h=bad.release.as_mut().unwrap();match n{0=>h.operation=uuid::Uuid::new_v4(),1=>h.previous_state[0]^=1,2=>h.retired_boot=uuid::Uuid::new_v4(),3=>h.retired_ticket=uuid::Uuid::new_v4(),_=>h.previous_context=[13;32]};assert!(next.succeeds(&bad,current).is_err(),"{n}");}
}
#[test]fn proxy_network_release_parser_rejects_incomplete_png_and_mixed_states(){
    let old=sealed();let current=Context::fixture([11;32]);let next=old.release_successor(context(),current,uuid::Uuid::new_v4(),boot()).unwrap();
    for n in 0..9{let mut bad=next.clone();match n{0=>bad.release=None,1=>bad.schema=2,2=>bad.revision=0,3=>bad.revision+=1,4=>bad.release.as_mut().unwrap().previous_state=[0;32],5=>bad.release.as_mut().unwrap().previous_revision=u64::MAX,6=>bad.release.as_mut().unwrap().previous_context=current.digest(),7=>bad.owners.as_mut().unwrap().untracked_history=true,_=>bad.mode=Mode::Sealed};assert!(State::parse(&serde_json::to_vec(&bad).unwrap(),current).is_err(),"{n}");}
    let mut bytes=next.encode(current).unwrap();assert_eq!(State::parse(&bytes,current).unwrap(),next);bytes.push(b' ');
    for bad in [bytes,b"\x89PNG\r\n".to_vec(),b"null".to_vec(),vec![1;LIMIT+1]]{assert!(State::parse(&bad,current).is_err());}
    assert!(!String::from_utf8(old.encode(context()).unwrap()).unwrap().contains("\"release\""));
}
#[test]fn proxy_network_release_can_retire_seal_transfer_again_without_revision_reset(){
    let old=sealed();let current=Context::fixture([11;32]);let operation=uuid::Uuid::new_v4();let next=old.release_successor(context(),current,operation,boot()).unwrap();
    let who=caller();let ticket=uuid::Uuid::new_v4();let pending=next.fence(current).unwrap().grant(current,Operation::Retirement,who,ticket,boot()).unwrap();
    let retired=pending.observe_retirement(current,who,ticket,boot()).unwrap().seal(current,boot()).unwrap();assert_eq!(retired.schema,4);assert_eq!(retired.release,next.release);
    assert!(retired.release_successor(current,Context::fixture([13;32]),operation,boot()).is_err());
    let third=retired.release_successor(current,Context::fixture([13;32]),uuid::Uuid::new_v4(),boot()).unwrap();assert_eq!(third.revision,retired.revision+1);assert!(third.revision>next.revision);
    assert_eq!(third.release.as_ref().unwrap().previous_state,crate::proxy::policy::digest(b"milvago.macos.lifecycle-release-history.v1",&[&retired.encode(current).unwrap()]));
    let mut overflow=old;overflow.revision=u64::MAX;assert!(overflow.release_successor(context(),current,uuid::Uuid::new_v4(),boot()).is_err());
}
#[test]fn proxy_network_release_pending_retirement_keeps_reboot_interruption_rules(){
    let current=Context::fixture([11;32]);let next=sealed().release_successor(context(),current,uuid::Uuid::new_v4(),boot()).unwrap();let who=caller();let ticket=uuid::Uuid::new_v4();
    let pending=next.fence(current).unwrap().grant(current,Operation::Retirement,who,ticket,boot()).unwrap();let interrupted=pending.recover_after_boot(current,uuid::Uuid::new_v4()).unwrap();
    pending.succeeds(&interrupted,current).unwrap();assert_eq!(interrupted.schema,4);assert_eq!(interrupted.release,next.release);assert!(interrupted.settle(current,who,ticket,boot()).is_err());assert!(interrupted.seal(current,boot()).is_err());
}
