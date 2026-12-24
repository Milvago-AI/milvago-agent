//! Separate browser data channel. This never authorizes an application proxy flow.
//! Installed role requirements and the fixed App Group service name come from
//! the platform adapter, not from browser JSON. No import starts a listener.
use std::{collections::HashMap, sync::{Arc, Mutex, atomic::{AtomicBool, Ordering}}, time::{Duration, Instant, SystemTime}};

pub const MAX_FRAME: usize = 128 * 1024;
const MAX_TIME: Duration = Duration::from_secs(8);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error { Configuration, Unavailable, Expired, Refused }

/// Connection credentials supplied by Foundation, never decoded from data.
/// These identify a connection, not a person or an individual browser tab.
pub struct Peer { uid: u32, pid: i32, session: u32 }
impl Peer {
    pub fn uid(&self) -> u32 { self.uid }
    pub fn pid(&self) -> i32 { self.pid }
    pub fn audit_session(&self) -> u32 { self.session }
}

pub struct Deadline { mono: Instant, wall: SystemTime, raw: Option<u64>, closed: AtomicBool }
impl Deadline {
    pub fn new() -> Result<Self, Error> {
        #[cfg(target_os = "macos")]
        let raw = {
            unsafe extern "C" { fn mlv_browser_continuous_ns() -> u64; }
            let now = unsafe { mlv_browser_continuous_ns() };
            Some(now.checked_add(MAX_TIME.as_nanos() as u64).filter(|_| now != 0).ok_or(Error::Unavailable)?)
        };
        #[cfg(not(target_os = "macos"))]
        let raw = None;
        let mono = Instant::now();
        let wall = SystemTime::now();
        Ok(Self { mono: mono + MAX_TIME, wall: wall + MAX_TIME, raw, closed: AtomicBool::new(false) })
    }
    fn sample(&self) -> Result<Duration, Error> {
        let raw = if self.raw.is_some() {
            #[cfg(target_os = "macos")]
            { unsafe extern "C" { fn mlv_browser_continuous_ns() -> u64; } Some(unsafe { mlv_browser_continuous_ns() }) }
            #[cfg(not(target_os = "macos"))]
            { Some(0) }
        } else { None };
        self.at(Instant::now(), SystemTime::now(), raw)
    }
    fn at(&self, mono: Instant, wall: SystemTime, raw: Option<u64>) -> Result<Duration, Error> {
        if self.closed.load(Ordering::Acquire) { return Err(Error::Expired); }
        let result = (|| {
            let m = self.mono.checked_duration_since(mono).ok_or(Error::Expired)?;
            let w = self.wall.duration_since(wall).map_err(|_| Error::Expired)?;
            if m.is_zero() || w.is_zero() { return Err(Error::Expired); }
            if m > MAX_TIME || w > MAX_TIME { return Err(Error::Configuration); }
            let mut left = m.min(w);
            if let Some(end) = self.raw {
                let now = raw.filter(|n| *n != 0).ok_or(Error::Unavailable)?;
                let n = end.checked_sub(now).filter(|n| *n != 0).ok_or(Error::Expired)?;
                left = left.min(Duration::from_nanos(n));
            }
            Ok(left)
        })();
        if result.is_err() { self.closed.store(true, Ordering::Release); }
        result
    }
    pub fn remaining(&self) -> Result<Duration, Error> { self.sample() }
    #[cfg(target_os = "macos")]
    fn from_native_end(end: u64) -> Result<Self, Error> {
        let mut value = Self::new()?;
        let own_end = value.raw.ok_or(Error::Unavailable)?;
        if end == 0 || end > own_end { return Err(Error::Configuration); }
        value.raw = Some(end);
        value.remaining()?;
        Ok(value)
    }
}

fn inputs(service: &str, requirement: &str) -> Result<(), Error> {
    if service.is_empty() || service.len() > 127 || !service.bytes().all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
        || requirement.is_empty() || requirement.len() > 1024 || !requirement.is_ascii()
        || requirement.bytes().any(|b| b < 32 || b == 127) { return Err(Error::Configuration); }
    Ok(())
}
fn frame(bytes: &[u8]) -> Result<(), Error> {
    if bytes.is_empty() || bytes.len() > MAX_FRAME { Err(Error::Configuration) } else { Ok(()) }
}

pub trait Handler: Send + Sync + 'static {
    /// The adapter must overwrite caller identity and restrict operations before
    /// existing browser dispatch. A byte frame grants no SYSTEM or proxy role.
    fn request(&self, peer: &Peer, data: &[u8], deadline: &Deadline) -> Result<Vec<u8>, Error>;
}
impl<F> Handler for F where F: Fn(&Peer, &[u8], &Deadline) -> Result<Vec<u8>, Error> + Send + Sync + 'static {
    fn request(&self, peer: &Peer, data: &[u8], deadline: &Deadline) -> Result<Vec<u8>, Error> { self(peer, data, deadline) }
}
struct Account { active: usize, tokens: f64, at: Instant }
#[derive(Default)]
struct Budget { active: usize, accounts: HashMap<u32, Account> }
impl Budget {
    fn open(&mut self, uid: u32, now: Instant) -> bool {
        if uid == 0 || uid == u32::MAX || self.active >= 32 { return false; }
        if !self.accounts.contains_key(&uid) {
            if self.accounts.len() >= 1024 {
                self.accounts.retain(|_, a| a.active != 0 || now.checked_duration_since(a.at).is_none_or(|d| d < Duration::from_secs(60)));
            }
            if self.accounts.len() >= 1024 { return false; }
            self.accounts.insert(uid, Account { active: 0, tokens: 60.0, at: now });
        }
        let a = self.accounts.get_mut(&uid).unwrap();
        if a.active >= 8 { return false; }
        a.active += 1; self.active += 1;
        // A connect/disconnect without an RPC must not buy a fresh rate budget.
        if !self.charge(uid, now) { self.close(uid); return false; }
        true
    }
    fn charge(&mut self, uid: u32, now: Instant) -> bool {
        let Some(a) = self.accounts.get_mut(&uid) else { return false; };
        if a.active == 0 { return false; }
        let Some(elapsed) = now.checked_duration_since(a.at) else { return false; };
        a.tokens = (a.tokens + elapsed.as_secs_f64() * 20.0).min(60.0); a.at = now;
        if a.tokens < 1.0 { return false; }
        a.tokens -= 1.0; true
    }
    fn close(&mut self, uid: u32) -> bool {
        let Some(a) = self.accounts.get_mut(&uid) else { return false; };
        if a.active == 0 || self.active == 0 { return false; }
        a.active -= 1; self.active -= 1; true
    }
}
#[cfg(target_os = "macos")]
static PROCESS_BUDGET: std::sync::OnceLock<Arc<Mutex<Budget>>> = std::sync::OnceLock::new();
struct State { closed: AtomicBool, handler: Arc<dyn Handler>, budget: Arc<Mutex<Budget>> }
impl State {
    #[cfg(any(target_os = "macos", test))]
    fn gate(&self, uid: u32, phase: i32) -> bool {
        let Ok(mut budget) = self.budget.lock() else { self.closed.store(true, Ordering::Release); return false; };
        // Closing must release an existing slot even after shutdown.
        if phase == 2 { return budget.close(uid); }
        if self.closed.load(Ordering::Acquire) { return false; }
        match phase { 0 => budget.open(uid, Instant::now()), 1 => budget.accounts.get(&uid).is_some_and(|a| a.active != 0), _ => false }
    }
    #[cfg(any(target_os = "macos", test))]
    fn dispatch(&self, uid: u32, pid: i32, session: u32, data: &[u8], deadline: &Deadline) -> Result<Vec<u8>, Error> {
        deadline.remaining()?;
        if self.closed.load(Ordering::Acquire) || uid == 0 || uid == u32::MAX || pid <= 0 { return Err(Error::Refused); }
        frame(data)?;
        let peer = Peer { uid, pid, session };
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.handler.request(&peer, data, deadline))) {
            Ok(result) => {
                deadline.remaining()?;
                if self.closed.load(Ordering::Acquire) { return Err(Error::Refused); }
                let answer = result?; frame(&answer)?; Ok(answer)
            },
            Err(_) => { self.closed.store(true, Ordering::Release); Err(Error::Refused) },
        }
    }
}

/// One fresh connection and one reply. Late native callbacks own their copies;
/// they never borrow the caller's result buffer or the Rust deadline.
pub fn query(service: &str, requirement: &str, data: &[u8], deadline: &Deadline) -> Result<Vec<u8>, Error> {
    deadline.remaining()?; inputs(service, requirement)?; frame(data)?;
    #[cfg(target_os = "macos")]
    {
        use std::ffi::{CString, c_void};
        let service = CString::new(service).map_err(|_| Error::Configuration)?;
        let requirement = CString::new(requirement).map_err(|_| Error::Configuration)?;
        unsafe extern "C" {
            fn mlv_browser_query(service: *const std::ffi::c_char, rule: *const std::ffi::c_char,
                data: *const u8, len: usize, out: *mut u8, cap: usize, written: *mut usize,
                context: *const c_void, fresh: extern "C" fn(*const c_void) -> u64) -> i32;
        }
        extern "C" fn fresh(context: *const c_void) -> u64 {
            std::panic::catch_unwind(|| {
                if context.is_null() { return 0; }
                unsafe { &*context.cast::<Deadline>() }.remaining().ok().map_or(0, |d| d.as_nanos() as u64)
            }).unwrap_or(0)
        }
        let mut answer = vec![0; MAX_FRAME]; let mut written = 0;
        let result = unsafe { mlv_browser_query(service.as_ptr(), requirement.as_ptr(), data.as_ptr(), data.len(),
            answer.as_mut_ptr(), answer.len(), &mut written, (deadline as *const Deadline).cast(), fresh) };
        deadline.remaining()?;
        if result != 0 || written == 0 || written > answer.len() { return Err(Error::Refused); }
        answer.truncate(written); Ok(answer)
    }
    #[cfg(not(target_os = "macos"))]
    { Err(Error::Unavailable) }
}

pub struct Server {
    state: Arc<State>,
    #[cfg(target_os = "macos")]
    handle: Option<std::ptr::NonNull<std::ffi::c_void>>,
    _thread: std::marker::PhantomData<std::rc::Rc<()>>,
}
impl Server {
    pub fn start(service: &str, requirement: &str, handler: Arc<dyn Handler>) -> Result<Self, Error> {
        inputs(service, requirement)?;
        #[cfg(target_os = "macos")]
        {
            use std::ffi::{CString, c_void};
            unsafe extern "C" {
                fn mlv_browser_listener_start(service: *const std::ffi::c_char, rule: *const std::ffi::c_char, context: *mut c_void,
                    gate: extern "C" fn(*const c_void, u32, i32) -> i32,
                    call: extern "C" fn(*const c_void, u32, i32, u32, u64, *const u8, usize, *mut u8, usize, *mut usize) -> i32,
                    release: extern "C" fn(*mut c_void)) -> *mut c_void;
            }
            extern "C" fn gate(context: *const c_void, uid: u32, phase: i32) -> i32 {
                std::panic::catch_unwind(|| {
                    if context.is_null() { return 0; }
                    i32::from(unsafe { &*context.cast::<Arc<State>>() }.gate(uid, phase))
                }).unwrap_or(0)
            }
            extern "C" fn call(context: *const c_void, uid: u32, pid: i32, session: u32, end: u64, data: *const u8, len: usize,
                out: *mut u8, cap: usize, written: *mut usize) -> i32 {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    if context.is_null() || data.is_null() || out.is_null() || written.is_null() || len == 0 || len > MAX_FRAME || cap != MAX_FRAME { return 1; }
                    let state = unsafe { &*context.cast::<Arc<State>>() };
                    let deadline = match Deadline::from_native_end(end) { Ok(d) => d, Err(_) => return 1 };
                    match state.dispatch(uid, pid, session, unsafe { std::slice::from_raw_parts(data, len) }, &deadline) {
                        Ok(answer) => { unsafe { std::ptr::copy_nonoverlapping(answer.as_ptr(), out, answer.len()); *written = answer.len(); } 0 },
                        Err(_) => 1,
                    }
                })).unwrap_or(1)
            }
            extern "C" fn release(context: *mut c_void) {
                let _ = std::panic::catch_unwind(|| { if !context.is_null() { drop(unsafe { Box::from_raw(context.cast::<Arc<State>>()) }); } });
            }
            let service = CString::new(service).map_err(|_| Error::Configuration)?;
            let rule = CString::new(requirement).map_err(|_| Error::Configuration)?;
            let budget = PROCESS_BUDGET.get_or_init(|| Arc::new(Mutex::new(Budget::default()))).clone();
            let state = Arc::new(State { closed: AtomicBool::new(false), handler, budget });
            let context = Box::into_raw(Box::new(state.clone())).cast::<c_void>();
            let raw = unsafe { mlv_browser_listener_start(service.as_ptr(), rule.as_ptr(), context, gate, call, release) };
            let handle = std::ptr::NonNull::new(raw).ok_or(Error::Unavailable)?;
            Ok(Self { state, handle: Some(handle), _thread: std::marker::PhantomData })
        }
        #[cfg(not(target_os = "macos"))]
        { let _ = handler; Err(Error::Unavailable) }
    }
    pub fn stop(&mut self) {
        self.state.closed.store(true, Ordering::Release);
        #[cfg(target_os = "macos")]
        if let Some(handle) = self.handle.take() {
            unsafe extern "C" { fn mlv_browser_listener_stop(handle: *mut std::ffi::c_void); }
            unsafe { mlv_browser_listener_stop(handle.as_ptr()); }
        }
    }
}
impl Drop for Server { fn drop(&mut self) { self.stop(); } }

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    fn state(handler: impl Handler) -> State {
        State { closed: AtomicBool::new(false), handler: Arc::new(handler), budget: Arc::new(Mutex::new(Budget::default())) }
    }
    fn deadline() -> Deadline { Deadline::new().unwrap() }
    #[test]
    fn browser_ipc_data_limits_and_native_configuration_are_closed() {
        for data in [vec![], vec![1; MAX_FRAME+1]] { assert!(frame(&data).is_err()); }
        assert!(frame(&[1]).is_ok()); assert!(frame(&vec![1; MAX_FRAME]).is_ok());
        for service in ["", "bad/name", "bad name", "bad\0name", &"x".repeat(128)] { assert!(inputs(service,"true").is_err()); }
        for rule in ["", "bad\nrule", "é", &"x".repeat(1025)] { assert!(inputs("test.synthetic.browser",rule).is_err()); }
    }
    #[test]
    fn browser_ipc_unknown_root_and_bad_pid_never_reach_browser_handler() {
        let calls=Arc::new(AtomicUsize::new(0));let held=calls.clone();
        let s=state(move|_:&Peer,_:&[u8],_:&Deadline|{held.fetch_add(1,Ordering::AcqRel);Ok(vec![1])});
        for(uid,pid)in[(0,1),(u32::MAX,1),(501,0),(501,-1)] {assert!(s.dispatch(uid,pid,1,b"{}",&deadline()).is_err());}
        assert_eq!(calls.load(Ordering::Acquire),0);
    }
    #[test]
    fn browser_ipc_peer_is_transport_identity_independent_of_json_claims() {
        let s=state(|p:&Peer,body:&[u8],_:&Deadline|{
            assert_eq!((p.uid(),p.pid(),p.audit_session()),(501,42,17));assert_eq!(body,b"{\"uid\":0,\"system\":true}");Ok(vec![7])
        });
        assert_eq!(s.dispatch(501,42,17,b"{\"uid\":0,\"system\":true}",&deadline()).unwrap(),vec![7]);
    }
    #[test]
    fn browser_ipc_empty_and_oversized_handler_answers_are_never_returned() {
        for size in [0,MAX_FRAME+1] {
            let s=state(move|_:&Peer,_:&[u8],_:&Deadline|Ok(vec![1;size]));
            assert!(s.dispatch(501,42,17,b"{}",&deadline()).is_err());
        }
    }
    #[test]
    fn browser_ipc_deadline_uses_shortest_original_clock_and_stays_closed() {
        let mono=Instant::now();let wall=SystemTime::now();
        let d=Deadline{mono:mono+Duration::from_secs(3),wall:wall+Duration::from_secs(2),raw:Some(100),closed:AtomicBool::new(false)};
        assert_eq!(d.at(mono,wall,Some(99)).unwrap(),Duration::from_nanos(1));
        assert_eq!(d.at(mono,wall,Some(101)),Err(Error::Expired));
        assert_eq!(d.at(mono,wall,Some(99)),Err(Error::Expired));
    }
    #[test]
    fn browser_ipc_sleep_between_clock_samples_cannot_replace_original_raw_cap() {
        // Raw was captured before sleep. Uptime pauses and UTC is reversed, but
        // the original continuous end still closes this call after wake.
        let d=Deadline{mono:Instant::now()+MAX_TIME,wall:SystemTime::now()+MAX_TIME,raw:Some(100),closed:AtomicBool::new(false)};
        assert_eq!(d.at(Instant::now(),SystemTime::now(),Some(101)),Err(Error::Expired));
        assert_eq!(d.remaining(),Err(Error::Expired));
    }
    #[test]
    fn browser_ipc_clock_reversal_missing_raw_and_expiry_close_before_handler() {
        let mono=Instant::now();let wall=SystemTime::now();
        for(m,w,raw)in[(mono-Duration::from_secs(1),wall+MAX_TIME,None),(mono+MAX_TIME,wall-Duration::from_secs(1),None),
            (mono+MAX_TIME+Duration::from_secs(1),wall+MAX_TIME,None),(mono+MAX_TIME,wall+MAX_TIME,Some(100))] {
            let d=Deadline{mono:m,wall:w,raw,closed:AtomicBool::new(false)};
            assert!(d.at(mono,wall,None).is_err());assert_eq!(d.remaining(),Err(Error::Expired));
        }
    }
    #[test]
    fn browser_ipc_stop_or_panic_during_dispatch_discards_late_success() {
        let closed=Arc::new(AtomicBool::new(false));let held=closed.clone();
        let s=state(move|_:&Peer,_:&[u8],_:&Deadline|{held.store(true,Ordering::Release);panic!("synthetic");});
        assert_eq!(s.dispatch(501,42,17,b"{}",&deadline()),Err(Error::Refused));
        assert!(closed.load(Ordering::Acquire));assert!(!s.gate(501,0));
        let reference=Arc::new(Mutex::new(std::sync::Weak::<State>::new()));let held=reference.clone();
        let s=Arc::new(state(move|_:&Peer,_:&[u8],_:&Deadline|{held.lock().unwrap().upgrade().unwrap().closed.store(true,Ordering::Release);Ok(vec![1])}));
        *reference.lock().unwrap()=Arc::downgrade(&s);
        assert_eq!(s.dispatch(501,42,17,b"{}",&deadline()),Err(Error::Refused));
    }
    #[test]
    fn browser_ipc_per_uid_and_global_connections_release_exactly_once() {
        let mut b=Budget::default();let now=Instant::now();
        for uid in 1..=4 {for _ in 0..8 {assert!(b.open(uid,now));}assert!(!b.open(uid,now));}
        assert!(!b.open(5,now));assert_eq!(b.active,32);
        assert!(b.close(1));assert!(b.open(5,now));
        for _ in 0..7 {assert!(b.close(1));}assert!(!b.close(1));assert_eq!(b.active,25);
    }
    #[test]
    fn browser_ipc_reconnect_without_rpc_cannot_reset_or_escape_rate_budget() {
        let mut b=Budget::default();let now=Instant::now();
        for _ in 0..60 {assert!(b.open(501,now));assert!(b.close(501));}
        assert!(!b.open(501,now));assert_eq!(b.active,0);assert!(b.open(502,now));
        assert!(b.open(501,now+Duration::from_millis(50)));assert!(b.close(501));
        assert!(!b.open(501,now-Duration::from_secs(1)));assert_eq!(b.accounts[&501].active,0);
    }
    #[test]
    fn browser_ipc_rate_metadata_is_bounded_and_inactive_entries_can_expire() {
        let mut b=Budget::default();let now=Instant::now();
        for uid in 1..=1024 {assert!(b.open(uid,now));assert!(b.close(uid));}
        assert!(!b.open(1025,now));assert_eq!(b.accounts.len(),1024);
        assert!(b.open(1025,now+Duration::from_secs(61)));assert_eq!(b.accounts.len(),1);
    }
    #[test]
    fn browser_ipc_old_stopped_listener_and_new_listener_share_live_slots() {
        let first=state(|_:&Peer,_:&[u8],_:&Deadline|Ok(vec![1]));
        let mut next=state(|_:&Peer,_:&[u8],_:&Deadline|Ok(vec![2]));
        next.budget=first.budget.clone();
        for _ in 0..8 {assert!(first.gate(501,0));}
        first.closed.store(true,Ordering::Release);
        assert!(!first.gate(502,0));assert!(!next.gate(501,0));assert!(next.gate(502,0));
        assert!(first.gate(501,2));assert!(next.gate(501,0));
        assert_eq!(next.budget.lock().unwrap().active,9);
    }
    #[cfg(not(target_os="macos"))]
    #[test]
    fn browser_ipc_other_platforms_never_fake_query_or_start_native_listener() {
        assert_eq!(query("test.synthetic.browser","true",b"{}",&deadline()),Err(Error::Unavailable));
        assert!(matches!(Server::start("test.synthetic.browser","true",Arc::new(|_:&Peer,_:&[u8],_:&Deadline|Ok(vec![1]))),Err(Error::Unavailable)));
    }
}
