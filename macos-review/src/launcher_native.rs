use crate::launcher::Gate;
use agent::proxy::ReviewLauncher;
use std::{ffi::c_void,panic::{AssertUnwindSafe,catch_unwind},sync::Mutex,time::Instant};
#[repr(C)]
struct Slice{bytes:*const u8,length:usize}
impl Slice{fn new(text:&str)->Self{Self{bytes:text.as_ptr(),length:text.len()}}}
struct Context{installation:ReviewLauncher,gate:Mutex<Gate>}
unsafe extern "C"{
    fn mlv_review_launcher_run(bundle:Slice,notification:Slice,context:*mut c_void,step:extern "C" fn(*mut c_void,i32)->i32)->i32;
}
extern "C" fn step(context:*mut c_void,event:i32)->i32{
    catch_unwind(AssertUnwindSafe(||{
        if context.is_null(){return -1;}
        let context=unsafe{&*context.cast::<Context>()};
        let Ok(mut gate)=context.gate.try_lock() else{return -1;};
        let launch=match event{
            0=>gate.poll(Instant::now()),
            1=>{gate.wake();false},2=>{gate.opened(true);false},3=>{gate.opened(false);false},
            4=>{gate.exited();false},_=>{gate.stop();return -1;},
        };
        if gate.stopped(){return -1;}
        drop(gate);
        if launch&&context.installation.check().is_err(){
            if let Ok(mut gate)=context.gate.lock(){gate.stop();}return -1;
        }
        i32::from(launch)
    })).unwrap_or(-1)
}
pub fn run(){
    let Ok(installation)=ReviewLauncher::prepare() else{return;};
    let Some(bundle)=installation.bundle().to_str().map(str::to_owned) else{return;};
    let notification=installation.notification();let context=Context{installation,gate:Mutex::new(Gate::new(Instant::now()))};
    unsafe{mlv_review_launcher_run(Slice::new(&bundle),Slice::new(&notification),(&context as *const Context).cast_mut().cast(),step);}
}
