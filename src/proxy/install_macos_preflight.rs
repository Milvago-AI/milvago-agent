//! Read-only startup check under the service's real credentials. A successful
//! check is neither an activation receipt nor permission to load native code.
use super::{Account,Result};
use crate::{macos_proxy_binding::Binding,protected_unix::Directory};
use crate::proxy::service_check::{self,Facts,Request,Channel};
use std::time::{Duration,Instant};

#[cfg(any(target_os="macos",all(test,target_os="linux")))]
#[path="install_macos_preflight_native.rs"]
mod native;

#[cfg(target_os="macos")]
pub(in crate::proxy) fn begin_service(uid:u32,gid:u32)->Result<()>{
    // Numeric IDs come from the exact Root-owned launchd document. Do not
    // perform NSS/OD lookups, open state or start threads while still Root.
    native::drop_to(uid,gid)?;
    // OpenDirectory may start system worker threads. Seal inherited file
    // descriptors while startup is still single-threaded and unprivileged.
    crate::child_process::initialize()?;
    let account=Account::installed(uid)?;
    if account.gid!=gid{return Err("macOS service startup group changed".into());}
    native::verify_transition(uid,gid)
}
#[cfg(target_os="macos")]
pub(in crate::proxy) fn verify_service_credentials(uid:u32,gid:u32)->Result<()>{native::verify_transition(uid,gid)}

struct Expected{node:(u64,u64),persistent:crate::macos_file_identity::PersistentIdentity,anchor:Vec<u8>,runtime:Vec<u8>,binding:Binding}
impl Expected{
    fn capture(base:&Directory)->Result<Self>{
        Self::capture_with(base,|dir|Ok(crate::proxy::runtime::read_client(dir)?))
    }
    fn capture_with(base:&Directory,read_pins:impl FnOnce(&Directory)->Result<crate::proxy::runtime::ClientPins>)->Result<Self>{
        let anchor=base.read("anchor.json",crate::macos_proxy_binding::LIMIT,false)?;
        let binding=Binding::parse(&anchor,crate::extension_update::EDITION)?;
        let runtime=base.read("runtime.json",16384,false)?;
        let pins=read_pins(base)?;
        if pins.service_uid()!=binding.enrollment.agent_uid{return Err("macOS service requirements disagree".into());}
        let expected=Self{node:base.object_identity()?,persistent:base.persistent_identity()?,anchor,runtime,binding};
        expected.check(base)?;Ok(expected)
    }
    fn check(&self,base:&Directory)->Result<()>{
        if base.object_identity()?!=self.node||base.read("anchor.json",crate::macos_proxy_binding::LIMIT,false)?!=self.anchor
            ||base.read("runtime.json",16384,false)?!=self.runtime{return Err("macOS service requirements changed".into());}Ok(())
    }
    fn facts(&self,account:Account,machine:&str)->Facts{
        Facts{uid:account.uid,gid:account.gid,user:account.user_record,group:account.group_record,directory:self.persistent,
            anchor:service_check::public_digest(&self.anchor),runtime:service_check::public_digest(&self.runtime),machine:service_check::public_digest(machine.as_bytes()),
            installation:[0;32],authority:[0;32],policy:[0;32],catalogue:[0;32],generation:0,scope:[0;32],tls:None}
    }
}
fn remaining(deadline:Instant)->Result<()>{
    if Instant::now()>=deadline{return Err("macOS service preflight expired".into());}Ok(())
}

fn measure_inputs(expected:&Expected,base:&Directory,account:Account,machine:&str,claimed:Option<&Facts>,inputs:&crate::proxy::policy::VerifiedInputs,deadline:Instant,
    select:impl FnOnce(&crate::proxy::policy::VerifiedInputs)->Result<Vec<String>>)->Result<Facts>{
    remaining(deadline)?;expected.check(base)?;let mut facts=expected.facts(account,machine);facts.bind_inputs(inputs);
    let hosts=select(inputs)?;facts.scope=service_check::scope(&hosts)?;
    if let Some(expected) = claimed {
        let mut claimed = expected.clone();
        claimed.tls = None;
        if claimed != facts || hosts.is_empty() != expected.tls.is_none() {
            return Err("macOS service inputs differ from Root Source".into());
        }
    }
    let installation=inputs.installation_digest().iter().map(|byte|format!("{byte:02x}")).collect::<String>();
    facts.tls=crate::proxy::tls_material::generation::preflight_current(base,&hosts,&installation,account.uid,
        ||remaining(deadline).and_then(|_|expected.check(base)).map_err(|_|crate::proxy::tls_material::Error::Source))
        .map_err(|_|"macOS service current TLS unavailable")?;
    inputs.remaining_at(Instant::now(),milvago_browser_agent::Timestamp::now())?;expected.check(base)?;remaining(deadline)?;Ok(facts)
}

/// Internal fresh-exec role only. The caller's request carries expectations;
/// every returned fact is measured again from public data and service readers.
#[cfg(target_os="macos")]
pub(super) fn worker()->Result<()>{
    let deadline=Instant::now()+Duration::from_secs(30);let mut channel=Channel::inherited()?;
    let request=Request::parse(&channel.receive(||remaining(deadline))?)?;
    let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    let base=Directory::open(&path,0,false)?;let expected=Expected::capture(&base)?;base.close()?;
    let(uid,gid)=(expected.binding.enrollment.agent_uid,expected.binding.enrollment.agent_gid);
    if request.expected.uid!=uid||request.expected.gid!=gid{return Err("macOS service request account changed".into());}
    remaining(deadline)?;native::drop_to_channel(uid,gid,&channel)?;
    let facts = observe_installed(&path, &expected, Some(&request), deadline)?;
    let reply=request.reply(facts)?;
    channel.send(&reply,||remaining(deadline))?;channel.close()?;remaining(deadline)
}

#[cfg(target_os="macos")]
fn observe_installed(path: &std::path::Path, expected: &Expected, request: Option<&Request>, deadline: Instant) -> Result<Facts> {
    remaining(deadline)?;
    let base=Directory::open(path,0,false)?;expected.check(&base)?;
    let uid = expected.binding.enrollment.agent_uid;
    let gid = expected.binding.enrollment.agent_gid;
    let account=Account::installed(uid)?;
    let machine=format!("macos|{}",crate::macos::platform_uuid().ok_or("macOS service machine unavailable")?);
    if account.gid!=gid{return Err("macOS service request group changed".into());}
    let jobs = request.map_or(service_check::JobState::Published, |request| request.jobs);
    crate::proxy::runtime::verify_preflight(jobs)?;let mut observed=None;
    let result = super::super::installed::preflight_macos(&expected.binding,|inputs|{
        // Every fact comes from installed readers; the request only limits
        // which exact observation the original Root operation will accept.
        let facts=measure_inputs(expected,&base,account,&machine,request.map(|request| &request.expected),inputs,deadline,
            |inputs|crate::proxy::routing_scope::RoutingScope::installed(inputs).map(|scope|scope.native_tls_hosts()).map_err(|_|"macOS routing requirements unavailable".into()))?;
        if Account::installed(uid)?!=account{return Err("macOS service account changed".into());}
        crate::proxy::runtime::verify_preflight(jobs)?;expected.check(&base)?;remaining(deadline)?;observed=Some(facts);Ok(())
    });
    let closed = base.close();
    result?;
    closed?;
    remaining(deadline)?;
    observed.ok_or_else(|| "macOS service observation missing".into())
}

#[cfg(target_os="macos")]
pub(in crate::proxy) fn verify_running_facts(commitment: [u8; 32], deadline: Instant) -> Result<()> {
    remaining(deadline)?;
    if commitment == [0; 32] { return Err("missing prepared service facts".into()); }
    let path = std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    let base = Directory::open(&path, 0, false)?;
    let expected = Expected::capture(&base)?;
    base.close()?;
    let observed = observe_installed(&path, &expected, None, deadline)?;
    if observed.commitment()? != commitment { return Err("running service facts differ from preparation".into()); }
    remaining(deadline)
}

#[path="install_macos_preflight_bound.rs"]
pub(super) mod bound;
#[path="install_macos_preflight_release.rs"]
pub(super) mod release;
#[cfg(target_os="macos")]
pub(super) fn release_worker(reader:crate::proxy::install_operation::ReleaseReader)->Result<()>{release::worker(reader)}
#[cfg(target_os="macos")]
pub(super) fn parent_release_worker()->Result<()>{release::worker_parent()}
#[cfg(target_os="macos")]
pub(super) fn installed(source:super::Source,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{bound::installed(source,observe)}

#[cfg(all(test,target_os="linux"))]
pub(super) fn fixture_worker(path:&std::path::Path,mode:&str,account:Account,machine:&str)->Result<()>{
    use std::os::unix::fs::MetadataExt;
    let deadline=Instant::now()+Duration::from_secs(30);let mut channel=Channel::inherited()?;
    let request=release::FixtureRequest::parse(&channel.receive(||remaining(deadline))?,mode.starts_with("nonce-release-"),mode.starts_with("nonce-parent-"))?;
    let base=Directory::open(path,0,false)?;
    let enrolled = matches!(mode, "start-enrolled-no-tls" | "start-enrolled-tls" | "start-enrolled-subset");
    let expected=if enrolled {
        Expected::capture_with(&base,|dir|Ok(crate::proxy::runtime::fixture_predecessor(dir)?))?
    } else { Expected::capture(&base)? };
    base.close()?;
    let release=if mode.starts_with("release-")||mode.starts_with("nonce-release-")||mode.starts_with("nonce-parent-"){
        let base=Directory::open(path,0,false)?;
        let snapshot=crate::proxy::service_release_read::Snapshot::capture(&base);let closed=base.close();
        let snapshot=snapshot?;closed?;Some(snapshot)
    }else{None};
    request.check_snapshot(release.as_ref(),path)?;
    native::fixture_drop_ids(account.uid,account.gid)?;
    let status=std::fs::read_to_string("/proc/self/status")?;
    for line in status.lines(){if ["CapEff:","CapPrm:","CapInh:","CapAmb:"].iter().any(|key|line.starts_with(key)){
        assert_eq!(u64::from_str_radix(line.split_whitespace().nth(1).ok_or("fixture capability field missing")?,16)?,0);
    }}
    for fd in 3..1024{assert_eq!(unsafe{libc::fcntl(fd,libc::F_GETFD)},-1,"ambient descriptor reached service fixture");}
    if enrolled || matches!(mode, "nonce-release-current-policy-no-tls" | "start-renewal-no-tls") {
        let base=Directory::open(path,0,false)?;let bytes=base.read("fixture-policy-current.json",256*1024,false)?;base.close()?;
        let request:serde_json::Value=serde_json::from_slice(&bytes)?;
        let policy:crate::Envelope=serde_json::from_value(request["policy"].clone())?;let catalogue:crate::Envelope=serde_json::from_value(request["catalogue"].clone())?;
        let store=crate::Store::open(&path.join("state"))?;let mut state=store.load()?;
        let p=crate::shadow::verify(&policy,&state.public_key,state.shadow_revision,milvago_browser_agent::Timestamp::now())?;
        let c=crate::detection::verify(&catalogue,&state.public_key,state.detection.revision,&state.detection.content_hash,milvago_browser_agent::Timestamp::now())?;
        state.shadow_revision=p.revision;state.shadow_policy=Some(policy);state.detection.revision=c.header.revision;state.detection.content_hash=c.header.content_hash.clone();state.detection.envelope=Some(catalogue);store.save(&state)?;
    }
    if mode.ends_with("changed-credential"){
        let store=crate::Store::open(&path.join("state"))?;let mut state=store.load()?;state.credential="changed-service-credential".into();state.authorization_generation=state.authorization_generation.checked_add(1).ok_or("fixture generation exhausted")?;store.save(&state)?;
    }
    if mode.ends_with("bad-key"){std::fs::write(path.join("proxy-tls/keys/leaf-0.pk8"),b"invalid service key")?;}
    let before=std::fs::read(path.join("state/state.bin"))?;
    let tls_before = if (release.is_some() || enrolled) && !mode.ends_with("no-tls") {
        Some(zeroize::Zeroizing::new(std::fs::read(path.join("proxy-tls/keys/leaf-0.pk8"))?))
    } else { None };
    let base=Directory::open(path,0,false)?;let mut observed=None;
    let check_jobs=||->Result<()>{
        if let Some(snapshot)=&release{return snapshot.inspect_prepared(&base,account.uid,account.gid);}
        if request.jobs()!=service_check::JobState::Published{
            let pins=crate::proxy::runtime::read_client(&base)?;
            let(team,_,_)=pins.agent().worker_parts();
            let bundle=crate::proxy::service_jobs::Bundle::new(pins.digest(),team,account.uid,account.gid)?;
            crate::proxy::service_jobs::verify_bundle(&base,&bundle)?;
            crate::proxy::tls_policy_mailbox::verify_writer(&base,account.gid)?;
            assert_eq!(std::fs::File::open(path.join(crate::proxy::tls_policy_mailbox::NAME)).unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied);
            let global=Directory::open(&path.join("LaunchDaemons"),0,false)?;
            if request.jobs() == service_check::JobState::Recovering {
                crate::proxy::service_launchd::recovery_at(&base, &global, &bundle)?;
            } else {
                crate::proxy::service_launchd::require_undiscovered(&base, &global)?;
            }
            global.close()?;
        }
        Ok(())
    };
    let inspect=|inputs:&crate::proxy::policy::VerifiedInputs|->Result<()>{
        check_jobs()?;
        let hosts = match mode {
            "start-enrolled-subset" => vec!["a.example.com".into()],
            name if name.ends_with("no-tls") => vec![],
            _ => vec!["a.example.com".into(), "b.example.com".into()],
        };
        let measured = measure_inputs(&expected,&base,account,machine,Some(request.expected()),inputs,deadline,|_|Ok(hosts.clone()))?;
        let independent = measure_inputs(&expected,&base,account,machine,None,inputs,deadline,|_|Ok(hosts))?;
        assert_eq!(measured.commitment()?, independent.commitment()?);
        observed=Some(measured);
        check_jobs()
    };
    let result=if let Some(snapshot)=&release{
        assert!(super::super::installed::fixture_macos_root_preflight(path,machine,|_|Ok(())).is_err());
        super::super::installed::fixture_macos_release_preflight(path,machine,snapshot,inspect)
    }else{super::super::installed::fixture_macos_root_preflight(path,machine,inspect)};
    // Non-secret bounded fixture oracle, readable by Root without bypassing
    // the service's private state permissions. It precedes EOF on refusal.
    let outcome=path.join("proof-result/outcome");
    std::fs::write(&outcome,if result.is_ok(){b"ACCEPTED".as_slice()}else{b"REFUSED!".as_slice()})?;
    {use std::os::unix::fs::PermissionsExt;std::fs::set_permissions(&outcome,std::fs::Permissions::from_mode(0o644))?;}
    if let Some(proof)=request.nonce_proof()?{
        use std::io::Write;
        let pending=path.join("proof-result/release-observed.pending");let published=path.join("proof-result/release-observed");
        let mut file=std::fs::OpenOptions::new().write(true).create_new(true).open(&pending)?;file.write_all(proof.as_bytes())?;drop(file);
        {use std::os::unix::fs::PermissionsExt;std::fs::set_permissions(&pending,std::fs::Permissions::from_mode(0o644))?;}
        std::fs::rename(pending,published)?;
    }
    assert_eq!(std::fs::read(path.join("state/state.bin"))?,before);
    if let Some(before) = tls_before {
        let after = zeroize::Zeroizing::new(std::fs::read(path.join("proxy-tls/keys/leaf-0.pk8"))?);
        assert!(after.as_slice() == before.as_slice(), "TLS fixture key changed");
    }
    result?;
    assert!(std::fs::read(path.join("installation/provision.json")).is_err());
    let metadata=std::fs::metadata(path.join("state/state.key"))?;assert_eq!((metadata.uid(),metadata.gid(),metadata.mode()&0o7777),(account.uid,account.gid,0o600));
    assert_eq!(unsafe{libc::setuid(0)},-1);assert_eq!(unsafe{libc::setgid(0)},-1);
    base.close()?;let mut reply=request.reply(observed.ok_or("fixture observation missing")?,release.as_ref(),mode,path)?;
    if mode=="wrong-reply"{reply.push(b' ');}
    if mode=="malformed-reply"{reply[0]=b'[';}
    if mode.ends_with("no-eof"){channel.send_frame(&reply,||remaining(deadline))?;loop{unsafe{libc::pause();}}}
    if mode.ends_with("trailing-frame"){channel.send_frame(&reply,||remaining(deadline))?;channel.send(b"extra",||remaining(deadline))?;}
    else{channel.send(&reply,||remaining(deadline))?;}
    channel.close()?;
    if mode.ends_with("reply-then-fail"){return Err("fixture late failure".into());}remaining(deadline)
}

#[cfg(test)]
#[path="install_macos_preflight_tests.rs"]
mod tests;
