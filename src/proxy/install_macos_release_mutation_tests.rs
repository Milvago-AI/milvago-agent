use super::*;
fn facts()->Facts{Facts{operation:uuid::Uuid::from_bytes([5;16]),predecessor:[1;32],successor:[2;32],admission:[3;32],staged:[4;32],handoff:[5;32],executable:[6;32],context:[7;32],ledger:[8;32]}}
fn pair()->(Parent,Child){
    let mut parent=Parent::new(facts(),100).unwrap();let prepare=parent.prepare().unwrap();assert_eq!(prepare_end(&prepare).unwrap(),100);
    let mut child=Child::accept(&prepare,&facts()).unwrap();assert_eq!(child.original_end(),100);parent.admin_ready(&child.admin_ready().unwrap()).unwrap();
    assert_eq!(child.go(&parent.go([9;32]).unwrap()).unwrap(),[9;32]);(parent,child)
}
fn observe(parent:&mut Parent,child:&mut Child,step:Step){
    assert_eq!(parent.observe(&child.observe(step).unwrap()).unwrap(),step);
    assert_eq!(child.observed(&parent.observed([10;32]).unwrap()).unwrap(),[10;32]);
}
fn committed()->(Parent,Child){let(mut p,mut c)=pair();for step in [Step::Runtime,Step::Code,Step::Metadata,Step::Commit]{observe(&mut p,&mut c,step);}(p,c)}
fn changed(raw:&[u8],change:impl FnOnce(&mut Frame))->Vec<u8>{let mut frame=read(raw).unwrap();change(&mut frame);packet(frame).unwrap()}
#[test]fn macos_release_mutation_wire_keeps_prepare_admin_go_observe_settle_closed_separate(){
    let(mut parent,mut child)=committed();let done=child.done(Outcome::Applied,[11;32]).unwrap();assert_eq!(parent.done(&done).unwrap(),(Outcome::Applied,[11;32]));
    let settle=parent.settle().unwrap();child.settle(&settle).unwrap();let closed=child.closed().unwrap();parent.closed(&closed).unwrap();
    assert!(parent.closed(&closed).is_err());assert!(child.closed().is_err());
}
#[test]fn macos_release_mutation_wire_rollback_never_returns_to_forward_mutation(){
    let(mut p,mut c)=pair();observe(&mut p,&mut c,Step::Runtime);observe(&mut p,&mut c,Step::Rollback);
    let done=c.done(Outcome::RolledBack,[11;32]).unwrap();assert_eq!(p.done(&done).unwrap().0,Outcome::RolledBack);c.settle(&p.settle().unwrap()).unwrap();p.closed(&c.closed().unwrap()).unwrap();
    let(mut p,mut c)=pair();observe(&mut p,&mut c,Step::Runtime);observe(&mut p,&mut c,Step::Rollback);assert!(c.observe(Step::Code).is_err());
    let(mut p,mut c)=pair();observe(&mut p,&mut c,Step::Runtime);assert!(c.done(Outcome::Applied,[11;32]).is_err());
    let(mut p,mut c)=committed();assert!(c.done(Outcome::RolledBack,[11;32]).is_err());assert!(p.done(&packet(Frame::Done{session:p.session,sequence:p.sequence,previous:p.previous,outcome:Outcome::RolledBack,evidence:[11;32]}).unwrap()).is_err());
}
#[test]fn macos_release_mutation_wire_refuses_other_preparation_facts_nonce_or_clock(){
    for end in [100,101]{
        let mut p=Parent::new(facts(),100).unwrap();let prepare=p.prepare().unwrap();let mut c=Child::accept(&prepare,&facts()).unwrap();let ready=c.admin_ready().unwrap();
        let mut other=Parent::new(facts(),end).unwrap();let other_prepare=other.prepare().unwrap();let mut other_child=Child::accept(&other_prepare,&facts()).unwrap();
        assert!(other.admin_ready(&ready).is_err());assert!(p.admin_ready(&other_child.admin_ready().unwrap()).is_err());
    }
    let mut p=Parent::new(facts(),100).unwrap();let prepare=p.prepare().unwrap();
    for field in ["operation","predecessor","successor","admission","staged","handoff","executable","context","ledger"]{
        let mut value=serde_json::to_value(facts()).unwrap();value[field]=if field=="operation"{serde_json::json!(uuid::Uuid::new_v4())}else{serde_json::json!([20;32].to_vec())};
        assert!(Child::accept(&prepare,&serde_json::from_value(value).unwrap()).is_err());
    }
    for end in [0,u64::MAX]{assert!(Parent::new(facts(),end).is_err());let raw=changed(&prepare,|f|if let Frame::Prepare{original_end,..}=f{*original_end=end;});assert!(prepare_end(&raw).is_err()&&Child::accept(&raw,&facts()).is_err());}
}
#[test]fn macos_release_mutation_wire_invalid_bytes_and_old_readonly_frames_are_not_adopted(){
    let mut p=Parent::new(facts(),100).unwrap();let prepare=p.prepare().unwrap();let old=release_exchange::Request::new(facts()).unwrap().bytes().unwrap();
    for raw in [Vec::new(),b"\x89PNG\r\n".to_vec(),b"null".to_vec(),vec![b'x';LIMIT+1],old,serde_json::to_vec_pretty(&serde_json::from_slice::<serde_json::Value>(&prepare).unwrap()).unwrap()]{assert!(prepare_end(&raw).is_err()&&Child::accept(&raw,&facts()).is_err());}
    assert!(release_exchange::Request::parse(&prepare).is_err());
    for(field,value)in [("schema",serde_json::json!(true)),("unknown",serde_json::json!(1)),("kind",serde_json::json!("readonly")),("body",serde_json::json!({"image":"synthetic"}))]{
        let mut value_wire:serde_json::Value=serde_json::from_slice(&prepare).unwrap();value_wire[field]=value;assert!(Child::accept(&serde_json::to_vec(&value_wire).unwrap(),&facts()).is_err());
    }
    let duplicate=String::from_utf8(prepare.clone()).unwrap().replacen('{',"{\"schema\":1,",1);assert!(Child::accept(duplicate.as_bytes(),&facts()).is_err());
    let image=String::from_utf8(prepare).unwrap().replace("\"original_end\":100","\"original_end\":{\"image\":\"synthetic\"}");assert!(Child::accept(image.as_bytes(),&facts()).is_err());
}
#[test]fn macos_release_mutation_wire_bad_admin_or_go_is_terminal(){
    for mode in 0..3{
        let mut p=Parent::new(facts(),100).unwrap();let prepare=p.prepare().unwrap();let mut c=Child::accept(&prepare,&facts()).unwrap();let ready=c.admin_ready().unwrap();
        let bad=changed(&ready,|f|if let Frame::AdminReady{request,nonce,observed}=f{match mode{0=>*request=[20;32],1=>*nonce=[0;32],_=>*observed=[20;32]}});
        assert!(p.admin_ready(&bad).is_err());assert!(p.admin_ready(&ready).is_err());assert!(p.go([9;32]).is_err());
    }
    for mode in 0..3{
        let mut p=Parent::new(facts(),100).unwrap();let prepare=p.prepare().unwrap();let mut c=Child::accept(&prepare,&facts()).unwrap();p.admin_ready(&c.admin_ready().unwrap()).unwrap();let go=p.go([9;32]).unwrap();
        let bad=changed(&go,|f|if let Frame::Go{request,ready,stopped}=f{match mode{0=>*request=[20;32],1=>*ready=[20;32],_=>*stopped=[0;32]}});assert!(c.go(&bad).is_err());assert!(c.go(&go).is_err());assert!(c.observe(Step::Runtime).is_err());
    }
}
#[test]fn macos_release_mutation_wire_observations_reject_replay_skip_drift_and_direction(){
    for mode in 0..5{
        let(mut p,mut c)=pair();let request=c.observe(Step::Runtime).unwrap();
        let bad=changed(&request,|f|if let Frame::Observe{session,sequence,step,previous}=f{match mode{0=>*session=[20;32],1=>*sequence=0,2=>*sequence=2,3=>*step=Step::Commit,_=>*previous=[20;32]}});
        assert!(p.observe(&bad).is_err());assert!(p.observe(&request).is_err());
    }
    let(mut p,mut c)=pair();let first=c.observe(Step::Runtime).unwrap();p.observe(&first).unwrap();c.observed(&p.observed([10;32]).unwrap()).unwrap();assert!(p.observe(&first).is_err());
    let(mut p,mut c)=pair();let request=c.observe(Step::Runtime).unwrap();p.observe(&request).unwrap();let ack=p.observed([10;32]).unwrap();assert!(p.observe(&ack).is_err());assert!(c.go(&request).is_err());
}
#[test]fn macos_release_mutation_wire_observation_ack_binds_exact_request_and_session(){
    for mode in 0..3{
        let(mut p,mut c)=pair();p.observe(&c.observe(Step::Runtime).unwrap()).unwrap();let ack=p.observed([10;32]).unwrap();
        let bad=changed(&ack,|f|if let Frame::Observed{session,request,witness}=f{match mode{0=>*session=[20;32],1=>*request=[20;32],_=>*witness=[0;32]}});
        assert!(c.observed(&bad).is_err());assert!(c.observed(&ack).is_err());assert!(c.observe(Step::Code).is_err());
    }
    let(mut p,mut c)=pair();p.observe(&c.observe(Step::Runtime).unwrap()).unwrap();let ack=p.observed([10;32]).unwrap();let(mut other,mut other_c)=pair();other.observe(&other_c.observe(Step::Runtime).unwrap()).unwrap();assert!(other_c.observed(&ack).is_err());
}
#[test]fn macos_release_mutation_wire_pending_observation_and_step_order_cannot_be_skipped(){
    let(mut p,mut c)=pair();let request=c.observe(Step::Runtime).unwrap();p.observe(&request).unwrap();assert!(p.observe(&request).is_err());assert!(p.observed([10;32]).is_err());
    let(_,mut c)=pair();c.observe(Step::Runtime).unwrap();assert!(c.observe(Step::Runtime).is_err());
    for step in [Step::Code,Step::Metadata,Step::Commit,Step::Rollback]{let(_,mut c)=pair();assert!(c.observe(step).is_err());}
    let(mut p,mut c)=pair();observe(&mut p,&mut c,Step::Runtime);assert!(c.observe(Step::Metadata).is_err());
}
#[test]fn macos_release_mutation_wire_out_of_order_calls_poison_the_original_instance(){
    let mut p=Parent::new(facts(),100).unwrap();assert!(p.go([9;32]).is_err());assert!(p.prepare().is_err());
    let mut p=Parent::new(facts(),100).unwrap();let request=p.prepare().unwrap();let mut c=Child::accept(&request,&facts()).unwrap();assert!(c.closed().is_err());assert!(c.admin_ready().is_err());
    let(mut p,mut c)=pair();assert!(p.settle().is_err());assert!(p.observe(&c.observe(Step::Runtime).unwrap()).is_err());
    let(mut p,mut c)=committed();let done=c.done(Outcome::Applied,[11;32]).unwrap();p.done(&done).unwrap();assert!(c.closed().is_err());assert!(c.settle(&p.settle().unwrap()).is_err());
}
#[test]fn macos_release_mutation_wire_rounds_are_finite_and_repeated_step_is_bound_to_previous_ack(){
    let(mut p,mut c)=pair();for _ in 0..MAX_ROUNDS{observe(&mut p,&mut c,Step::Runtime);}assert_eq!(c.sequence,MAX_ROUNDS);assert_eq!(p.sequence,MAX_ROUNDS);assert!(c.observe(Step::Runtime).is_err());
    let raw=packet(Frame::Observe{session:p.session,sequence:MAX_ROUNDS+1,step:Step::Runtime,previous:p.previous}).unwrap();assert!(p.observe(&raw).is_err());
}
#[test]fn macos_release_mutation_wire_done_settle_closed_bind_every_previous_phase(){
    for mode in 0..4{
        let(mut p,mut c)=committed();let done=c.done(Outcome::Applied,[11;32]).unwrap();
        let bad=changed(&done,|f|if let Frame::Done{session,sequence,previous,evidence,..}=f{match mode{0=>*session=[20;32],1=>*sequence-=1,2=>*previous=[20;32],_=>*evidence=[0;32]}});
        assert!(p.done(&bad).is_err());assert!(p.done(&done).is_err());assert!(p.settle().is_err());
    }
    for mode in 0..2{
        let(mut p,mut c)=committed();p.done(&c.done(Outcome::Applied,[11;32]).unwrap()).unwrap();let settle=p.settle().unwrap();
        let bad=changed(&settle,|f|if let Frame::Settle{session,done}=f{if mode==0{*session=[20;32]}else{*done=[20;32]}});assert!(c.settle(&bad).is_err());assert!(c.settle(&settle).is_err());assert!(c.closed().is_err());
    }
    for mode in 0..2{
        let(mut p,mut c)=committed();p.done(&c.done(Outcome::Applied,[11;32]).unwrap()).unwrap();c.settle(&p.settle().unwrap()).unwrap();let closed=c.closed().unwrap();
        let bad=changed(&closed,|f|if let Frame::Closed{session,settle}=f{if mode==0{*session=[20;32]}else{*settle=[20;32]}});assert!(p.closed(&bad).is_err());assert!(p.closed(&closed).is_err());
    }
}
#[test]fn macos_release_mutation_wire_channel_requires_both_final_half_closes(){
    use crate::proxy::service_check::Channel;
    let(mut parent,endpoint)=Channel::pair().unwrap();let end=Instant::now()+std::time::Duration::from_secs(3);let guard=move||->Result<()>{if Instant::now()>=end{Err(denied())}else{Ok(())}};
    let worker=std::thread::spawn(move||{
        let mut channel=Channel::fixture(endpoint).unwrap();let mut child=Child::accept(&channel.receive_frame(&guard).unwrap(),&facts()).unwrap();
        channel.send_frame(&child.admin_ready().unwrap(),&guard).unwrap();child.go(&channel.receive_frame(&guard).unwrap()).unwrap();
        for step in [Step::Runtime,Step::Code,Step::Metadata,Step::Commit]{channel.send_frame(&child.observe(step).unwrap(),&guard).unwrap();child.observed(&channel.receive_frame(&guard).unwrap()).unwrap();}
        channel.send_frame(&child.done(Outcome::Applied,[11;32]).unwrap(),&guard).unwrap();child.settle(&channel.receive(&guard).unwrap()).unwrap();
        channel.send(&child.closed().unwrap(),&guard).unwrap();channel.close().unwrap();
    });
    let mut state=Parent::new(facts(),100).unwrap();parent.send_frame(&state.prepare().unwrap(),&guard).unwrap();state.admin_ready(&parent.receive_frame(&guard).unwrap()).unwrap();parent.send_frame(&state.go([9;32]).unwrap(),&guard).unwrap();
    for _ in 0..4{state.observe(&parent.receive_frame(&guard).unwrap()).unwrap();parent.send_frame(&state.observed([10;32]).unwrap(),&guard).unwrap();}
    state.done(&parent.receive_frame(&guard).unwrap()).unwrap();parent.send(&state.settle().unwrap(),&guard).unwrap();state.closed(&parent.receive(&guard).unwrap()).unwrap();parent.close().unwrap();worker.join().unwrap();
}
