//! Bounded private subprocess RPC. Only a protected installation executable is
//! accepted in production; these replies are not wire authorization credentials.
//! The supervisor owns no request plaintext, TLS session or confirmation handle.
//! No hard memory ceiling is claimed on macOS. Address/data-limit support and
//! App Sandbox/container/resource behavior require native qualification.
use super::peer::MacPeerPolicy;
use sha2::{Digest, Sha256};
#[cfg_attr(target_os = "macos", allow(unused_imports))]
use std::{ffi::OsString, fs, io::{Read,Write}, os::{fd::AsRawFd,unix::{fs::DirBuilderExt,process::CommandExt}},
    path::{Path,PathBuf}, process::{Child,Command,Stdio}, sync::{Arc,atomic::{AtomicBool,AtomicUsize,Ordering},mpsc}, time::{Duration,Instant}};

const REQUEST_MAGIC: &[u8;8] = b"MLVPCV01";
const REPLY_MAGIC: &[u8;8] = b"MLVPRV01";
pub(super) const INPUT_LIMIT: usize = 512;
const OUTPUT_SIZE: usize = 93;
const MAX_TIME: Duration = Duration::from_secs(5);
mod application;
#[cfg_attr(not(target_os = "macos"), allow(unused_imports))]
pub(super) use application::{ApplicationRequest,APPLICATION_INPUT_LIMIT,application_reply};
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
static RUNNING:AtomicUsize=AtomicUsize::new(0);
struct Running;
impl Running{fn begin()->Self{RUNNING.fetch_add(1,Ordering::AcqRel);Self}}
impl Drop for Running{fn drop(&mut self){RUNNING.fetch_sub(1,Ordering::AcqRel);}}

/// A short-lived helper must join all callers first, then drain cleanup before
/// normal process exit. This counts threads separately from the deliberately
/// burned capacity after Cleanup. A blocked OS spawn/wait has no hard drain SLA.
pub fn wait_for_workers(){
    while RUNNING.load(Ordering::Acquire)!=0{std::thread::sleep(Duration::from_millis(10));}
}
#[cfg(target_os="macos")]
mod macos;

#[derive(Debug,PartialEq,Eq)]
pub enum Error { Capacity, Expired, Protocol, Process, Refused, Cleanup }
struct Permit;
impl Permit {
    fn reserve() -> Result<Self,Error> {
        ACTIVE.try_update(Ordering::AcqRel,Ordering::Acquire,|held| (held<2).then_some(held+1)).map_err(|_|Error::Capacity)?;
        Ok(Self)
    }
}
impl Drop for Permit { fn drop(&mut self) { ACTIVE.fetch_sub(1,Ordering::AcqRel); } }

pub(super) struct Request { pub nonce:[u8;32],pub audit:[u32;8],pub uid:u32,pub policy:MacPeerPolicy,pub budget_ms:u32 }
impl Request {
    fn encode(&self) -> Vec<u8> {
        let mut bytes=Vec::with_capacity(INPUT_LIMIT);bytes.extend_from_slice(REQUEST_MAGIC);
        bytes.extend_from_slice(&self.nonce);bytes.extend_from_slice(&self.uid.to_le_bytes());
        for value in self.audit { bytes.extend_from_slice(&value.to_le_bytes()); }
        bytes.extend_from_slice(&self.budget_ms.to_le_bytes());
        let version=env!("CARGO_PKG_VERSION").as_bytes();bytes.push(version.len() as u8);bytes.extend_from_slice(version);
        let (team,id,pins)=self.policy.worker_parts();bytes.extend_from_slice(team.as_bytes());
        bytes.extend_from_slice(&(id.len() as u16).to_le_bytes());bytes.extend_from_slice(id.as_bytes());bytes.push(pins.len() as u8);
        for pin in pins { bytes.extend_from_slice(pin); } bytes
    }
    pub(super) fn decode(bytes:&[u8]) -> Result<Self,Error> {
        if bytes.len()>INPUT_LIMIT {return Err(Error::Protocol);}
        struct Cursor<'a>{bytes:&'a[u8],offset:usize}
        impl<'a> Cursor<'a>{fn take(&mut self,n:usize)->Result<&'a[u8],Error>{let end=self.offset.checked_add(n).ok_or(Error::Protocol)?;
            let part=self.bytes.get(self.offset..end).ok_or(Error::Protocol)?;self.offset=end;Ok(part)}}
        let mut c=Cursor{bytes,offset:0};if c.take(8)?!=REQUEST_MAGIC {return Err(Error::Protocol);}
        let nonce=c.take(32)?.try_into().map_err(|_|Error::Protocol)?;
        let uid=u32::from_le_bytes(c.take(4)?.try_into().map_err(|_|Error::Protocol)?);
        let mut audit=[0;8];for value in &mut audit {*value=u32::from_le_bytes(c.take(4)?.try_into().map_err(|_|Error::Protocol)?);}
        let budget_ms=u32::from_le_bytes(c.take(4)?.try_into().map_err(|_|Error::Protocol)?);
        let version_len=c.take(1)?[0] as usize;
        if version_len>32 || c.take(version_len)?!=env!("CARGO_PKG_VERSION").as_bytes() || !(1..=5000).contains(&budget_ms) || uid==u32::MAX {return Err(Error::Protocol);}
        let team=std::str::from_utf8(c.take(10)?).map_err(|_|Error::Protocol)?;
        let id_len=u16::from_le_bytes(c.take(2)?.try_into().map_err(|_|Error::Protocol)?) as usize;
        if id_len>255 {return Err(Error::Protocol);}
        let id=std::str::from_utf8(c.take(id_len)?).map_err(|_|Error::Protocol)?;
        let count=c.take(1)?[0] as usize;if !(1..=4).contains(&count){return Err(Error::Protocol);}
        let mut pins=Vec::with_capacity(count);for _ in 0..count {pins.push(c.take(20)?.try_into().map_err(|_|Error::Protocol)?);}
        if c.offset!=bytes.len(){return Err(Error::Protocol);}
        let policy=MacPeerPolicy::new(team,id,pins).map_err(|_|Error::Protocol)?;
        Ok(Self{nonce,audit,uid,policy,budget_ms})
    }
}

pub(super) fn reply(request:&Request,wire:&[u8],cdhash:Option<[u8;20]>) -> Vec<u8> {
    let mut out=Vec::with_capacity(OUTPUT_SIZE);out.extend_from_slice(REPLY_MAGIC);out.extend_from_slice(&request.nonce);
    out.extend_from_slice(&Sha256::digest(wire));out.push(u8::from(cdhash.is_none()));out.extend_from_slice(&cdhash.unwrap_or([0;20]));out
}
fn decode_reply(bytes:&[u8],request:&Request,wire:&[u8])->Result<[u8;20],Error>{
    if bytes.len()!=OUTPUT_SIZE || &bytes[..8]!=REPLY_MAGIC || bytes[8..40]!=request.nonce || bytes[40..72]!=Sha256::digest(wire)[..] {return Err(Error::Protocol);}
    let hash:[u8;20]=bytes[73..93].try_into().map_err(|_|Error::Protocol)?;
    match bytes[72] {0 if request.policy.worker_parts().2.contains(&hash)=>Ok(hash),1 if hash==[0;20]=>Err(Error::Refused),_=>Err(Error::Protocol)}
}

fn protected(path:&Path,executable:bool)->Result<(),Error>{
    use crate::protected_unix::{Leaf,verify};
    let leaf=if executable{Leaf::Executable}else{Leaf::Directory{owner:unsafe{libc::geteuid()},private:true}};
    verify(path,leaf).map(|_|()).map_err(|_|Error::Process)
}

fn signal_policy()->Result<(),Error>{
    let mut action=unsafe{std::mem::zeroed::<libc::sigaction>()};
    if unsafe{libc::sigaction(libc::SIGCHLD,std::ptr::null(),&mut action)}!=0
        || action.sa_sigaction!=libc::SIG_DFL || action.sa_flags&libc::SA_NOCLDWAIT!=0{return Err(Error::Process);}Ok(())
}

/// Construct once at service startup from the protected installed agent, its
/// sibling verifier and an empty private scratch directory. The host must not
/// install SIGCHLD handlers/auto-reaping or reap other components' children.
pub struct Verifier { executable:PathBuf,scratch:PathBuf,args:Vec<OsString>, #[cfg(test)] fixture_fork:bool, #[cfg(test)] fixture_paths:bool }
impl Verifier {
    #[cfg(all(test,target_os="macos"))]
    pub(super) fn unavailable_for_test()->Self{Self{executable:"/nonexistent/verifier".into(),scratch:"/nonexistent/verifier-scratch".into(),args:Vec::new(),fixture_fork:false,fixture_paths:false}}
    pub fn current_agent(scratch:&Path)->Result<Self,Error>{
        // XNU exempts real UID 0 from RLIMIT_NPROC. A dedicated non-root
        // service identity is mandatory; never silently weaken the fork bound.
        if unsafe{libc::getuid()}==0||unsafe{libc::getuid()}!=unsafe{libc::geteuid()}{return Err(Error::Process);}
        signal_policy()?;
        let agent=std::env::current_exe().map_err(|_|Error::Process)?;protected(&agent,true)?;
        let executable=agent.parent().ok_or(Error::Process)?.join("milvago-code-verifier");
        protected(&executable,true)?;protected(scratch,false)?;
        if fs::read_dir(scratch).map_err(|_|Error::Cleanup)?.next().is_some(){return Err(Error::Cleanup);}
        Ok(Self{executable,scratch:scratch.into(),args:Vec::new(),#[cfg(test)]fixture_fork:false,#[cfg(test)]fixture_paths:false})
    }

    pub(super) fn check(&self,policy:&MacPeerPolicy,audit:[u32;8],uid:u32,deadline:Instant)->Result<[u8;20],Error>{
        let deadline=deadline.min(Instant::now()+MAX_TIME);
        let remaining=deadline.checked_duration_since(Instant::now()).filter(|v|!v.is_zero()).ok_or(Error::Expired)?;
        let mut nonce=[0;32];rustls::crypto::ring::default_provider().secure_random.fill(&mut nonce).map_err(|_|Error::Process)?;
        let (team,id,pins)=policy.worker_parts();let policy=MacPeerPolicy::new(team,id,pins.to_vec()).map_err(|_|Error::Protocol)?;
        let request=Request{nonce,audit,uid,policy,budget_ms:remaining.as_millis().clamp(1,5000) as u32};let wire=request.encode();
        if wire.len()>INPUT_LIMIT{return Err(Error::Protocol);}
        self.submit(wire,deadline,move|bytes,wire|decode_reply(bytes,&request,wire))
    }

    pub(super) fn check_application(&self,policy:&super::application::ApplicationPolicy,audit:[u32;8],uid:u32,deadline:Instant)->Result<[u8;20],Error>{
        let deadline=deadline.min(Instant::now()+MAX_TIME);
        let remaining=deadline.checked_duration_since(Instant::now()).filter(|value|!value.is_zero()).ok_or(Error::Expired)?;
        let mut nonce=[0;32];rustls::crypto::ring::default_provider().secure_random.fill(&mut nonce).map_err(|_|Error::Process)?;
        let request=ApplicationRequest{nonce,audit,uid,budget_ms:remaining.as_millis().clamp(1,5000)as u32,policy:policy.clone()};
        let wire=request.encode();if wire.len()>APPLICATION_INPUT_LIMIT{return Err(Error::Protocol);}
        // Recheck syntax/account before spending a shared subprocess slot.
        ApplicationRequest::decode(&wire)?;
        self.submit(wire,deadline,move|bytes,wire|application::decode_application_reply(bytes,&request,wire))
    }

    fn submit<T:Send+'static>(&self,wire:Vec<u8>,deadline:Instant,decode:impl FnOnce(&[u8],&[u8])->Result<T,Error>+Send+'static)->Result<T,Error>{
        if deadline<=Instant::now(){return Err(Error::Expired);}
        let permit=Permit::reserve()?;
        let executable=self.executable.clone();let base=self.scratch.clone();let args=self.args.clone();
        #[cfg(test)]let fixture_fork=self.fixture_fork;
        #[cfg(not(test))]let fixture_fork=false;
        #[cfg(test)]let check_paths=!self.fixture_paths;
        #[cfg(not(test))]let check_paths=true;
        let cancel=Arc::new(AtomicBool::new(false));let worker_cancel=cancel.clone();let (send,receive)=mpsc::sync_channel(1);
        let running=Running::begin();
        std::thread::Builder::new().name("proxy-code-verifier".into()).spawn(move||{
            let _running=running;
            // This thread retains the bounded worker permit through cleanup,
            // including a slow OS spawn/wait. No session or plaintext is captured.
            let result=run_job(&executable,&args,&base,&wire,deadline,&worker_cancel,fixture_fork,check_paths);
            if matches!(result,Err(Error::Cleanup)){std::mem::forget(permit);}else{drop(permit);}
            let result=result.and_then(|bytes|decode(&bytes,&wire));let _=send.send(result);
        }).map_err(|_|Error::Process)?;
        let wait=deadline.saturating_duration_since(Instant::now());
        match receive.recv_timeout(wait){Ok(value) if Instant::now()<deadline=>value,Ok(_)=>Err(Error::Expired),Err(_)=>{cancel.store(true,Ordering::Release);Err(Error::Expired)}}
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    static LOCK:std::sync::Mutex<()>=std::sync::Mutex::new(());
    const SCRIPT:&str=r#"import hashlib,os,sys,time
mode=sys.argv[1]
if mode.startswith('descriptor:'):
 try:os.fstat(int(mode.split(':')[1]))
 except OSError as error:
  if error.errno!=9:sys.exit(12)
 else:sys.exit(11)
if mode=='no_read':
 time.sleep(30)
data=sys.stdin.buffer.read(1025)
nonce=data[8:40]
digest=hashlib.sha256(data).digest()
status=0
pin=bytes([7])*20
if mode=='nonce':nonce=bytes([0])*32
if mode=='digest':digest=bytes([0])*32
if mode=='refuse':status=1;pin=bytes(20)
magic=b'MLVPRA01' if data[:8]==b'MLVPCA01' else b'MLVPRV01'
if mode=='helper_reply':magic=b'MLVPRV01'
if mode=='application_reply':magic=b'MLVPRA01'
out=magic+nonce+digest+bytes([status])+pin
if mode=='extra':out+=b'x'
if mode=='environment' and 'MILVAGO_SYNTHETIC_PARENT_SECRET' in os.environ:sys.exit(9)
if mode=='slow':
 for byte in out:
  sys.stdout.buffer.write(bytes([byte]));sys.stdout.buffer.flush();time.sleep(.02)
else:
 sys.stdout.buffer.write(out);sys.stdout.buffer.flush()
if mode=='hang':time.sleep(30)
if mode=='descendant':
 if os.fork()==0:time.sleep(30);os._exit(0)
 os._exit(0)
if mode=='exit':sys.exit(7)
"#;
    fn policy()->MacPeerPolicy{MacPeerPolicy::new("AAAAAAAAAA","test.synthetic.helper",vec![[7;20]]).unwrap()}
    fn request()->Request{Request{nonce:[3;32],audit:[10,11,12,13,14,15,16,17],uid:501,policy:policy(),budget_ms:1000}}
    fn settled(){let end=Instant::now()+Duration::from_secs(3);while ACTIVE.load(Ordering::Acquire)!=0&&Instant::now()<end{std::thread::sleep(Duration::from_millis(10));}assert_eq!(ACTIVE.load(Ordering::Acquire),0);}
    fn fixture(mode:&str,budget:Duration)->Result<[u8;20],Error>{fixture_frame(mode,budget,false)}
    fn fixture_frame(mode:&str,budget:Duration,application:bool)->Result<[u8;20],Error>{
        use std::os::unix::fs::PermissionsExt;
        let directory=tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(),fs::Permissions::from_mode(0o700)).unwrap();
        let script=directory.path().join("fixed-fixture.py");fs::write(&script,SCRIPT).unwrap();
        let scratch=directory.path().join("jobs");fs::DirBuilder::new().mode(0o700).create(&scratch).unwrap();
        let verifier=Verifier{executable:"/usr/bin/python3".into(),scratch:scratch.clone(),args:vec!["-I".into(),"-S".into(),script.into_os_string(),mode.into()],fixture_fork:mode=="descendant",fixture_paths:true};
        let result=if application{verifier.check_application(&crate::proxy::application::tests::fixture(),[10,11,12,13,14,15,16,17],501,Instant::now()+budget)}
            else{verifier.check(&policy(),[10,11,12,13,14,15,16,17],501,Instant::now()+budget)};
        wait_for_workers();
        assert_eq!(RUNNING.load(Ordering::Acquire), 0);
        let jobs = fs::read_dir(&scratch).unwrap().count();
        assert_eq!(ACTIVE.load(Ordering::Acquire), 0, "mode={mode} result={result:?} jobs={jobs}");
        assert_eq!(jobs, 0, "mode={mode} result={result:?}");
        result
    }
    fn expected_failure(mode: &str) -> Error {
        match mode {
            "exit" => Error::Process,
            "refuse" => Error::Refused,
            "extra" | "nonce" | "digest" | "helper_reply" => Error::Protocol,
            _ => panic!("unexpected mode {mode}"),
        }
    }

    #[test]
    fn proxy_application_supervisor_shares_limits_cleanup_and_refuses_helper_results(){
        let _guard=LOCK.lock().unwrap();assert_eq!(fixture_frame("valid",Duration::from_secs(2),true),Ok([7;20]));
        for mode in ["nonce","digest","extra","exit","refuse","helper_reply"]{assert_eq!(fixture_frame(mode,Duration::from_secs(2),true),Err(expected_failure(mode)),"{mode}");}
        assert_eq!(fixture_frame("hang",Duration::from_millis(100),true),Err(Error::Expired));
        assert_eq!(fixture("application_reply",Duration::from_secs(2)),Err(Error::Protocol));
    }
    #[test]
    fn proxy_worker_protocol_is_closed_and_bound_to_input_nonce_and_version(){
        let _guard=LOCK.lock().unwrap();let request=request();let wire=request.encode();assert!(Request::decode(&wire).is_ok());
        let good=reply(&request,&wire,Some([7;20]));assert_eq!(decode_reply(&good,&request,&wire),Ok([7;20]));
        for length in 0..wire.len(){assert!(Request::decode(&wire[..length]).is_err());}
        let mut extra=wire.clone();extra.push(0);assert!(Request::decode(&extra).is_err());
        let mut version=wire.clone();version[81]^=1;assert!(Request::decode(&version).is_err());
        for index in [0,8,40,72,73]{let mut bad=good.clone();bad[index]^=1;assert!(decode_reply(&bad,&request,&wire).is_err());}
        let mut extra=good.clone();extra.push(0);assert!(decode_reply(&extra,&request,&wire).is_err());
        assert_eq!(decode_reply(&reply(&request,&wire,None),&request,&wire),Err(Error::Refused));
    }
    #[test]
    fn proxy_worker_accepts_only_a_complete_successful_owned_reply(){let _guard=LOCK.lock().unwrap();assert_eq!(fixture("valid",Duration::from_secs(2)),Ok([7;20]));}
    #[test]
    fn proxy_worker_rejects_wrong_nonce_digest_extra_bytes_and_exit_status(){let _guard=LOCK.lock().unwrap();for mode in ["nonce","digest","extra","exit","refuse"]{assert_eq!(fixture(mode,Duration::from_secs(2)),Err(expected_failure(mode)),"{mode}");}}
    #[test]
    fn proxy_worker_timeout_releases_caller_and_cleans_its_job(){let _guard=LOCK.lock().unwrap();for mode in ["no_read","hang","slow"]{assert_eq!(fixture(mode,Duration::from_millis(100)),Err(Error::Expired));}}
    #[test]
    fn proxy_worker_kills_private_group_before_reaping_the_leader(){let _guard=LOCK.lock().unwrap();assert_eq!(fixture("descendant",Duration::from_secs(2)),Ok([7;20]));}
    // Each process-wide test runs alone. A module mutex cannot protect other
    // tests from SIGCHLD changes or make mutating the parent environment safe.
    fn isolated_fixture(name: &str, parent_marker: bool) -> bool {
        const SELECTOR: &str = "MILVAGO_WORKER_TEST_CASE";
        let case = format!("proxy::worker::tests::{name}");
        let args = ["--exact", &case, "--test-threads=1", "--format=pretty"];
        if std::env::var_os(SELECTOR).is_some() {
            assert_eq!(std::env::var(SELECTOR).unwrap(), case);
            assert!(std::env::args_os().skip(1).eq(args.iter().map(OsString::from)));
            return true;
        }
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(args).env_clear().env(SELECTOR, &case)
            .env("PATH", "/usr/bin:/bin").stdin(Stdio::null());
        for key in ["HOME", "CFFIXED_USER_HOME", "TMPDIR"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        if parent_marker {
            command.env("MILVAGO_SYNTHETIC_PARENT_SECRET", "synthetic");
        }
        let output = command.output().unwrap();
        let log = String::from_utf8_lossy(&output.stdout);
        let passed = format!("test {case} ... ok");
        assert!(output.status.success() && log.lines().any(|line| line == passed),
            "isolated {name} failed: {}\n{log}\n{}", output.status, String::from_utf8_lossy(&output.stderr));
        false
    }

    #[test]
    fn proxy_worker_never_inherits_the_parent_environment() {
        if !isolated_fixture("proxy_worker_never_inherits_the_parent_environment", true) { return; }
        assert_eq!(std::env::var("MILVAGO_SYNTHETIC_PARENT_SECRET").unwrap(), "synthetic");
        assert_eq!(fixture("environment", Duration::from_secs(2)), Ok([7;20]));
    }
    #[test]
    fn proxy_worker_capacity_and_expiry_do_not_start_extra_jobs(){let _guard=LOCK.lock().unwrap();settled();let first=Permit::reserve().unwrap();let second=Permit::reserve().unwrap();assert!(matches!(Permit::reserve(),Err(Error::Capacity)));drop((first,second));
        let verifier=Verifier{executable:"/nonexistent/program".into(),scratch:"/nonexistent/scratch".into(),args:Vec::new(),fixture_fork:false,fixture_paths:false};
        assert_eq!(verifier.check(&policy(),[0;8],501,Instant::now()),Err(Error::Expired));assert_eq!(ACTIVE.load(Ordering::Acquire),0);}

    #[test]
    fn proxy_worker_refuses_auto_reaping_without_starting_a_child(){
        if !isolated_fixture("proxy_worker_refuses_auto_reaping_without_starting_a_child", false) { return; }
        settled();
        let mut old=unsafe{std::mem::zeroed::<libc::sigaction>()};
        let mut ignore=unsafe{std::mem::zeroed::<libc::sigaction>()};ignore.sa_sigaction=libc::SIG_IGN;
        assert_eq!(unsafe{libc::sigaction(libc::SIGCHLD,&ignore,&mut old)},0);
        struct Restore(libc::sigaction);impl Drop for Restore{fn drop(&mut self){unsafe{libc::sigaction(libc::SIGCHLD,&self.0,std::ptr::null_mut());}}}
        let restore=Restore(old);assert_eq!(fixture("valid",Duration::from_secs(2)),Err(Error::Process));drop(restore);
    }

    #[test]
    fn proxy_worker_lost_child_ownership_never_issues_a_later_group_kill(){
        let _guard=LOCK.lock().unwrap();settled();
        let program=if cfg!(target_os="macos"){"/usr/bin/true"}else{"/bin/true"};
        let mut child=Command::new(program).env_clear().stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        child.wait().unwrap();let mut owned=OwnedChild{child:Some(Process::Standard(child)),lost:false};
        assert_eq!(owned.stop(),Err(Error::Cleanup));assert!(owned.lost);
    }

    #[cfg(target_os="macos")]
    #[test]
    fn macos_worker_stopped_group_is_not_complete_on_denied_signal(){
        use crate::proxy::child_status::{self,Event};
        use std::os::unix::process::ExitStatusExt;
        let _guard=LOCK.lock().unwrap();settled();
        let child=Command::new("/bin/sleep").arg("30").env_clear().process_group(0)
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let pid=child.id() as libc::pid_t;
        assert!(pid>1 && unsafe{libc::getpgid(pid)}==pid);
        let mut owned=OwnedChild{child:Some(Process::Standard(child)),lost:false};
        // SAFETY: this test still owns the unreaped child in its private group.
        assert_eq!(unsafe{libc::kill(pid,libc::SIGSTOP)},0);
        let end=Instant::now()+Duration::from_secs(2);
        while child_status::observe(pid)==Some(Event::Quiet){
            assert!(Instant::now()<end);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(child_status::observe(pid),Some(Event::Nonterminal));
        assert!(!owned.observe().unwrap());
        let denied=std::io::Error::from_raw_os_error(libc::EPERM);
        assert_eq!(owned.stop_with_signal(|_|Err(denied)),Err(Error::Cleanup));
        assert!(owned.child.is_some() && !owned.lost);
        assert_eq!(owned.stop().unwrap().signal(),Some(libc::SIGKILL));
        assert!(owned.child.is_none() && !owned.lost);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_worker_denial_requires_terminal_evidence_and_stops_on_lost_ownership() {
        let mut delayed = [Ok(false), Ok(false), Ok(true)].into_iter();
        assert_eq!(exit_after_denial(|| delayed.next().unwrap()), Ok(true));
        assert!(delayed.next().is_none());

        let mut lost = [Ok(false), Err(Error::Cleanup), Ok(true)].into_iter();
        assert_eq!(exit_after_denial(|| lost.next().unwrap()), Err(Error::Cleanup));
        assert_eq!(lost.next(), Some(Ok(true)));
        let mut checks = 0;
        assert_eq!(exit_after_denial(|| { checks += 1; Ok(false) }), Ok(false));
        assert_eq!(checks, 26);
    }


    #[cfg(target_os="macos")]
    #[test]
    fn macos_worker_rechecks_exit_during_group_signal(){
        let _guard=LOCK.lock().unwrap();settled();
        let mut child=Command::new("/bin/cat").env_clear().process_group(0)
            .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let input=child.stdin.take().unwrap();
        let pid=child.id() as libc::pid_t;
        assert!(pid>1 && unsafe{libc::getpgid(pid)}==pid);
        let mut owned=OwnedChild{child:Some(Process::Standard(child)),lost:false};
        let denied=||std::io::Error::from_raw_os_error(libc::EPERM);
        assert_eq!(owned.stop_with_signal(|_|Err(denied())),Err(Error::Cleanup));
        assert!(!owned.observe().unwrap());
        let status=owned.stop_with_signal(|leader|{
            assert_eq!(leader,pid);
            drop(input);
            let end=Instant::now()+Duration::from_secs(3);
            while !exited(pid as u32).unwrap(){
                assert!(Instant::now()<end);
                std::thread::sleep(Duration::from_millis(2));
            }
            Err(denied())
        }).unwrap();
        assert!(status.success() && owned.child.is_none() && !owned.lost);
    }

    #[cfg(target_os="macos")]
    #[test]
    fn macos_worker_spawn_never_inherits_an_ambient_descriptor(){
        use std::os::fd::{AsRawFd,FromRawFd,OwnedFd};
        let _guard=LOCK.lock().unwrap();settled();
        let dummy=fs::File::open("/dev/null").unwrap();
        // A deliberately inheritable descriptor above stdio, without overwriting
        // an existing FD. The fixture child must observe EBADF for this number.
        let fd=unsafe{libc::fcntl(dummy.as_raw_fd(),libc::F_DUPFD,100)};assert!(fd>=100);
        let ambient=unsafe{OwnedFd::from_raw_fd(fd)};
        assert_eq!(fixture(&format!("descriptor:{}",ambient.as_raw_fd()),Duration::from_secs(2)),Ok([7;20]));
    }
}

fn nonblocking(fd:i32)->Result<(),Error>{let flags=unsafe{libc::fcntl(fd,libc::F_GETFL)};
    if flags<0||unsafe{libc::fcntl(fd,libc::F_SETFL,flags|libc::O_NONBLOCK)}<0{Err(Error::Process)}else{Ok(())}}

#[cfg(target_os="macos")]
fn exited(pid:u32)->Result<bool,Error>{
    use super::child_status::{self,Event};
    let pid=libc::pid_t::try_from(pid).map_err(|_|Error::Cleanup)?;
    Ok(child_status::observe(pid).ok_or(Error::Cleanup)?==Event::Exited)
}
#[cfg(not(target_os="macos"))]
fn exited(pid:u32)->Result<bool,Error>{
    let mut info=unsafe{std::mem::zeroed::<libc::siginfo_t>()};
    if unsafe{libc::waitid(libc::P_PID,pid,&mut info,libc::WEXITED|libc::WNOHANG|libc::WNOWAIT)}!=0{return Err(Error::Cleanup);}
    #[cfg(target_os="linux")]let observed=unsafe{info.si_pid()};
    #[cfg(not(target_os="linux"))]let observed=info.si_pid;
    Ok(observed==pid as i32)
}
enum Process {
    Standard(Child),
    #[cfg(target_os="macos")]
    Native(libc::pid_t),
}
impl Process {
    fn id(&self)->u32{match self{Self::Standard(child)=>child.id(),#[cfg(target_os="macos")]Self::Native(pid)=>*pid as u32}}
    fn wait(&mut self)->std::io::Result<std::process::ExitStatus>{match self{
        Self::Standard(child)=>child.wait(),
        #[cfg(target_os="macos")]
        Self::Native(pid)=>{
            use std::os::unix::process::ExitStatusExt;
            let mut status=0;
            loop{
                let result=unsafe{libc::waitpid(*pid,&mut status,0)};
                if result==*pid{return Ok(std::process::ExitStatus::from_raw(status));}
                let error=std::io::Error::last_os_error();if error.kind()!=std::io::ErrorKind::Interrupted{return Err(error);}
            }
        }
    }}
}
// Darwin can deny the group signal while the leader is exiting, before
// waitid reports a terminal event. Keep the PID and permit until the final
// group check. Never retry a signal here or treat an observation error as exit.
#[cfg(target_os = "macos")]
fn exit_after_denial(mut observe: impl FnMut() -> Result<bool, Error>) -> Result<bool, Error> {
    for _ in 0..25 {
        if observe()? {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    observe()
}

struct OwnedChild {child:Option<Process>,lost:bool}
impl OwnedChild {
    fn observe(&mut self)->Result<bool,Error>{
        let pid=self.child.as_ref().ok_or(Error::Cleanup)?.id();
        match signal_policy().and_then(|_|exited(pid)){Ok(value)=>Ok(value),Err(_)=>{self.lost=true;Err(Error::Cleanup)}}
    }
    fn stop(&mut self)->Result<std::process::ExitStatus,Error>{
        self.stop_with_signal(|pid|{
            if unsafe{libc::kill(-pid,libc::SIGKILL)}==0{Ok(())}
            else{Err(std::io::Error::last_os_error())}
        })
    }
    fn stop_with_signal(&mut self,signal:impl FnOnce(libc::pid_t)->std::io::Result<()>)->Result<std::process::ExitStatus,Error>{
        if self.lost{return Err(Error::Cleanup);}
        // WNOWAIT keeps the private group leader's PID reserved until wait.
        self.observe()?;
        let pid=self.child.as_ref().ok_or(Error::Cleanup)?.id() as libc::pid_t;
        if pid<=1{return Err(Error::Cleanup);}
        if let Err(error)=signal(pid){
            match error.raw_os_error(){
                Some(libc::ESRCH)=>{},
                #[cfg(target_os="macos")]
                Some(libc::EPERM)=>{
                    let terminal = exit_after_denial(|| self.observe())?;
                    if !macos::only_exited_leader(pid, terminal) { return Err(Error::Cleanup); }
                }
                _=>return Err(Error::Cleanup),
            }
        }
        let child=self.child.as_mut().ok_or(Error::Cleanup)?;
        let result=match child.wait(){Ok(value)=>value,Err(_)=>{self.lost=true;return Err(Error::Cleanup);}};self.child.take();Ok(result)
    }
}
impl Drop for OwnedChild {fn drop(&mut self){if self.child.is_some()&&!self.lost{let _=self.stop();}}}

fn run_job(executable:&Path,args:&[OsString],base:&Path,input:&[u8],deadline:Instant,cancel:&AtomicBool,fixture_fork:bool,check_paths:bool)->Result<Vec<u8>,Error>{
    if check_paths{protected(executable,true)?;protected(base,false)?;}
    let mut nonce=[0;16];rustls::crypto::ring::default_provider().secure_random.fill(&mut nonce).map_err(|_|Error::Process)?;
    let name:String=nonce.iter().map(|v|format!("{v:02x}")).collect();let directory=base.join(format!("verify-job-{name}"));
    fs::DirBuilder::new().mode(0o700).create(&directory).map_err(|_|Error::Process)?;
    let mut owned=OwnedChild{child:None,lost:false};
    let result=(||{
        if cancel.load(Ordering::Acquire)||Instant::now()>=deadline{return Err(Error::Expired);}
        signal_policy()?;
        // Establish that POSIX/ACL permissions allow this identity to create a
        // file here before the sandboxed worker performs its denial preflight.
        let probe=directory.join("sandbox-write-probe");
        drop(fs::File::create_new(&probe).map_err(|_|Error::Process)?);
        fs::remove_file(&probe).map_err(|_|Error::Cleanup)?;
        let (mut incoming,outgoing)=spawn_job(executable,args,&directory,fixture_fork,check_paths,&mut owned)?;
        let mut outgoing=Some(outgoing);
        nonblocking(incoming.as_raw_fd())?;nonblocking(outgoing.as_ref().ok_or(Error::Process)?.as_raw_fd())?;
        let (mut written,mut eof,mut output)=(0,false,Vec::with_capacity(OUTPUT_SIZE));let mut finished=None;
        loop{
            if cancel.load(Ordering::Acquire)||Instant::now()>=deadline{return Err(Error::Expired);}
            if let Some(stream)=outgoing.as_mut(){match stream.write(&input[written..]){Ok(0)=>return Err(Error::Process),Ok(n)=>{written+=n;},Err(e) if e.kind()==std::io::ErrorKind::WouldBlock=>{},Err(_)=>return Err(Error::Process)}
                if written==input.len(){outgoing.take();}}
            let mut bytes=[0;OUTPUT_SIZE+1];match incoming.read(&mut bytes){Ok(0)=>eof=true,Ok(n)=>{if output.len()+n>OUTPUT_SIZE{return Err(Error::Protocol);}output.extend_from_slice(&bytes[..n]);},Err(e) if e.kind()==std::io::ErrorKind::WouldBlock=>{},Err(_)=>return Err(Error::Process)}
            if finished.is_none() && owned.observe()?{finished=Some(owned.stop()?);}
            if eof && finished.is_some(){break;}
            let mut descriptor=libc::pollfd{fd:if eof{-1}else{incoming.as_raw_fd()},events:libc::POLLIN,revents:0};
            let result=unsafe{libc::poll(&mut descriptor,1,10)};if result<0{return Err(Error::Process);}
        }
        if written!=input.len() || !finished.ok_or(Error::Process)?.success(){return Err(Error::Process);}
        Ok(output)
    })();
    if owned.lost{return Err(Error::Cleanup);}
    if owned.child.is_some(){owned.stop().map_err(|_|Error::Cleanup)?;}
    // A qualified verifier must not create entries in this transport directory. A
    // nonempty job directory is retained and closes the global worker budget;
    // never recursively traverse unexpected child-produced entries.
    fs::remove_dir(&directory).map_err(|_|Error::Cleanup)?;result
}

fn spawn_job(executable:&Path,args:&[OsString],directory:&Path,fixture_fork:bool,check_paths:bool,owned:&mut OwnedChild)->Result<(fs::File,fs::File),Error>{
    #[cfg(target_os="macos")]{
        let _=fixture_fork;
        // CLOEXEC_DEFAULT closes ambient descriptors atomically at spawn,
        // including sockets another thread has not yet marked CLOEXEC.
        return macos::spawn(executable,args,directory,check_paths,owned);
    }
    #[cfg(not(target_os="macos"))]{
        let _=check_paths;
        use std::os::fd::OwnedFd;
        let mut command=Command::new(executable);command.args(args).env_clear().env("PATH","/usr/bin:/bin").env("HOME",directory)
            .env("TMPDIR",directory).env("MILVAGO_VERIFY_SCRATCH",directory).current_dir(directory).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        unsafe{command.pre_exec(move||{
            if libc::setsid()<0{return Err(std::io::Error::last_os_error());}
            child_limits(fixture_fork)
        });}
        let child=command.spawn().map_err(|_|Error::Process)?;owned.child=Some(Process::Standard(child));
        let Some(Process::Standard(child))=owned.child.as_mut() else{return Err(Error::Process);};
        let incoming=child.stdout.take().ok_or(Error::Process)?;let outgoing=child.stdin.take().ok_or(Error::Process)?;
        Ok((fs::File::from(OwnedFd::from(incoming)),fs::File::from(OwnedFd::from(outgoing))))
    }
}

fn child_limits(fixture_fork:bool)->std::io::Result<()>{
    for (kind,value) in [(libc::RLIMIT_CPU,5),(libc::RLIMIT_NOFILE,64),(libc::RLIMIT_FSIZE,0),(libc::RLIMIT_CORE,0)]{
        let limit=libc::rlimit{rlim_cur:value,rlim_max:value};
        if unsafe{libc::setrlimit(kind,&limit)}!=0{return Err(std::io::Error::last_os_error());}
    }
    if !fixture_fork{let limit=libc::rlimit{rlim_cur:0,rlim_max:0};
        if unsafe{libc::setrlimit(libc::RLIMIT_NPROC,&limit)}!=0{return Err(std::io::Error::last_os_error());}}
    Ok(())
}

#[cfg(target_os="macos")]
pub(super) fn initialize_child()->Result<(),Error>{
    if unsafe{libc::getuid()}==0||unsafe{libc::getuid()}!=unsafe{libc::geteuid()}{return Err(Error::Process);}
    child_limits(false).map_err(|_|Error::Process)?;
    unsafe{libc::signal(libc::SIGALRM,libc::SIG_DFL);libc::alarm(6);}
    Ok(())
}
