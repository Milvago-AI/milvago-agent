use crate::model::{Gate,Language,literal};
use agent::proxy::{ReviewOutcome,ReviewSession};
use std::{ffi::c_void,panic::{catch_unwind,AssertUnwindSafe},sync::Mutex};

#[repr(C)]
struct Slice{bytes:*const u8,length:usize}
impl Slice{fn new(value:&str)->Self{Self{bytes:value.as_ptr(),length:value.len()}}}
struct Pending{session:Option<ReviewSession>,gate:Gate}
struct Context{pending:Mutex<Pending>}

// The native function borrows all buffers and context for its entire blocking
// run. It joins its response worker before returning, including exception paths.
unsafe extern "C"{
    fn mlv_review_run(host:Slice,reason:Slice,texts:*const Slice,text_count:usize,transformed:i32,
        labels:*const Slice,label_count:usize,context:*mut c_void,
        respond:extern "C" fn(*mut c_void,i32)->i32,remaining:extern "C" fn(*mut c_void)->u64)->i32;
}
extern "C" fn remaining(context:*mut c_void)->u64{
    catch_unwind(AssertUnwindSafe(||{
        if context.is_null(){return 0;}
        // Native code only calls with the live Context borrowed by run().
        let context=unsafe{&*context.cast::<Context>()};
        let Ok(pending)=context.pending.try_lock() else{return 0;};
        pending.session.as_ref().and_then(ReviewSession::remaining).map_or(0,|left|left.as_millis().min(30_000) as u64)
    })).unwrap_or(0)
}
extern "C" fn respond(context:*mut c_void,action:i32)->i32{
    catch_unwind(AssertUnwindSafe(||{
        if context.is_null(){return 2;}
        let context=unsafe{&*context.cast::<Context>()};
        let Ok(mut pending)=context.pending.lock() else{return 2;};
        let live=pending.session.as_ref().and_then(ReviewSession::remaining).is_some();
        let choice=pending.gate.start(action,live);
        let session=pending.session.take();drop(pending);
        let outcome=match(session,choice){(Some(session),Some(approve))=>session.respond(approve),_=>ReviewOutcome::Unavailable};
        match outcome{ReviewOutcome::DecisionReceived=>0,ReviewOutcome::Cancelled=>1,ReviewOutcome::Unavailable=>2,ReviewOutcome::Unconfirmed=>3}
    })).unwrap_or(3)
}

pub fn run(){
    fn assert_thread_safe<T:Send+Sync>(){}assert_thread_safe::<Context>();
    let Ok(session)=ReviewSession::connect() else{return;};
    let host=literal(session.host());let reason=literal(session.reason());
    let texts:Vec<String>=session.texts().iter().map(|value|literal(value)).collect();
    let text_slices:Vec<_>=texts.iter().map(|value|Slice::new(value)).collect();
    let transformed=i32::from(session.transformed());
    // macOS supplies a normalized preferred language without exposing ambient
    // environment variables to the service or the verifier child.
    let language=preferred_language();let labels=language.strings();
    let label_slices:Vec<_>=labels.iter().map(|value|Slice::new(value)).collect();
    let context=Context{pending:Mutex::new(Pending{session:Some(session),gate:Gate::default()})};
    unsafe{mlv_review_run(Slice::new(&host),Slice::new(&reason),text_slices.as_ptr(),text_slices.len(),transformed,
        label_slices.as_ptr(),label_slices.len(),(&context as *const Context).cast_mut().cast(),respond,remaining);}
}

fn preferred_language()->Language{
    unsafe extern "C"{fn mlv_review_language()->i32;}
    match unsafe{mlv_review_language()}{1=>Language::Fr,2=>Language::Es,3=>Language::PtBr,_=>Language::En}
}
