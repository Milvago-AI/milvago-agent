//! Check a Unix connection's kernel peer against the installed helper identity.
//! This is not per-message sender attestation: descriptor handoff, private document
//! binding and the person's approval require the separately qualified IPC adapter.
//! Security.framework runs in an owned, deadline-supervised verifier or installer
//! child. The installer path accepts only a native Mach receiver's kernel token.
//! Native signing/profile/resource behavior still needs qualification before use.
use super::peer::{MacPeerPolicy, PeerError};
use core_foundation::{
    base::{CFGetTypeID, CFRelease, CFTypeRef, TCFType},
    boolean::{CFBooleanGetTypeID, kCFBooleanFalse},
    data::{CFData, CFDataGetBytePtr, CFDataGetLength, CFDataGetTypeID},
    dictionary::{CFDictionary, CFDictionaryGetCount, CFDictionaryGetTypeID, CFDictionaryGetValue, CFDictionaryRef},
    number::{CFNumberGetTypeID, CFNumberGetValue, kCFNumberSInt64Type},
    string::{CFString, CFStringRef},
};
use sha2::{Digest, Sha256};
use std::{ffi::c_void, os::{fd::AsRawFd, unix::net::UnixStream}, time::Instant};

#[path="macos_application.rs"]
mod application;
#[path="macos_processes.rs"]
pub(super) mod processes;
pub(super) use application::{ConnectedApplication,inspect_application_audit,current_system as current_application_system};

type SecCodeRef = *mut c_void;
type SecRequirementRef = *mut c_void;
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct AuditToken { values: [u32;8] }

#[link(name = "bsm")]
unsafe extern "C" {
    fn audit_token_to_euid(token: AuditToken) -> libc::uid_t;
    fn audit_token_to_ruid(token: AuditToken) -> libc::uid_t;
    fn audit_token_to_pid(token: AuditToken) -> libc::pid_t;
    fn audit_token_to_asid(token:AuditToken)->u32;
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecGuestAttributeAudit: CFStringRef;
    static kSecCodeInfoFlags: CFStringRef;
    static kSecCodeInfoUnique: CFStringRef;
    static kSecCodeInfoEntitlements: CFStringRef;
    static kSecCodeInfoEntitlementsDict: CFStringRef;
    fn SecRequirementCreateWithString(text: CFStringRef, flags: u32, result: *mut SecRequirementRef) -> i32;
    fn SecCodeCopyGuestWithAttributes(host: SecCodeRef, attributes: CFDictionaryRef, flags: u32, result: *mut SecCodeRef) -> i32;
    fn SecCodeCheckValidity(code: SecCodeRef, flags: u32, requirement: SecRequirementRef) -> i32;
    // The public API accepts a dynamic SecCode too; its static origin is
    // processed internally, after dynamic validity has been checked.
    fn SecCodeCopySigningInformation(code: CFTypeRef, flags: u32, information: *mut CFDictionaryRef) -> i32;
    fn SecCodeCopySelf(flags:u32,result:*mut SecCodeRef)->i32;
}

struct OwnedCf(CFTypeRef);
impl Drop for OwnedCf { fn drop(&mut self) { unsafe { CFRelease(self.0); } } }
fn checked(status: i32, value: CFTypeRef, error: PeerError) -> Result<OwnedCf, PeerError> {
    if status != 0 || value.is_null() { return Err(error); }
    Ok(OwnedCf(value))
}
fn fresh(deadline: Instant) -> Result<(), PeerError> {
    if Instant::now() >= deadline { Err(PeerError::Expired) } else { Ok(()) }
}

fn token(stream: &UnixStream) -> Result<AuditToken, PeerError> {
    let mut token = AuditToken { values: [u32::MAX;8] };
    let mut length = size_of::<AuditToken>() as libc::socklen_t;
    let status = unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_LOCAL, libc::LOCAL_PEERTOKEN,
        std::ptr::from_mut(&mut token).cast(), &mut length) };
    if status != 0 || length as usize != size_of::<AuditToken>() { return Err(PeerError::KernelPeer); }
    let (mut uid, mut gid) = (u32::MAX, u32::MAX);
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0
        || uid == u32::MAX || unsafe { audit_token_to_euid(token) } != uid
        || unsafe { audit_token_to_pid(token) } <= 0
    { return Err(PeerError::KernelPeer); }
    Ok(token)
}

/// Kernel socket observation only; no signature, later-frame sender or flow proof.
pub(super) fn kernel_socket_audit(stream:&UnixStream)->Result<[u32;8],PeerError>{token(stream).map(|token|token.values)}
pub(super) fn kernel_audit_session(values:[u32;8])->u32{unsafe{audit_token_to_asid(AuditToken{values})}}
pub(super) fn kernel_audit_real_uid(values:[u32;8])->Result<u32,PeerError>{
    let uid=unsafe{audit_token_to_ruid(AuditToken{values})};if uid==u32::MAX{return Err(PeerError::KernelPeer);}Ok(uid)
}

fn get(dictionary: CFDictionaryRef, key: CFStringRef) -> CFTypeRef {
    unsafe { CFDictionaryGetValue(dictionary, key.cast()) }
}

fn signing_facts(info: CFDictionaryRef) -> Result<(u32, [u8;20]), PeerError> {
    let flags = get(info, unsafe { kSecCodeInfoFlags });
    if flags.is_null() || unsafe { CFGetTypeID(flags) } != unsafe { CFNumberGetTypeID() } { return Err(PeerError::SigningInformation); }
    let mut number = -1i64;
    if !unsafe { CFNumberGetValue(flags.cast(), kCFNumberSInt64Type, std::ptr::from_mut(&mut number).cast()) }
        || !(0..=u32::MAX as i64).contains(&number)
    { return Err(PeerError::SigningInformation); }
    let unique = get(info, unsafe { kSecCodeInfoUnique });
    if unique.is_null() || unsafe { CFGetTypeID(unique) } != unsafe { CFDataGetTypeID() }
        || unsafe { CFDataGetLength(unique.cast()) } != 20
    { return Err(PeerError::SigningInformation); }
    let bytes = unsafe { CFDataGetBytePtr(unique.cast()) };
    if bytes.is_null() { return Err(PeerError::SigningInformation); }
    let mut cdhash = [0;20];
    cdhash.copy_from_slice(unsafe { std::slice::from_raw_parts(bytes, 20) });
    Ok((number as u32, cdhash))
}

fn hardening(info: CFDictionaryRef) -> Result<(u32, [u8;20]), PeerError> {
    let facts=signing_facts(info)?;
    let entitlements = get(info, unsafe { kSecCodeInfoEntitlementsDict });
    if entitlements.is_null() {
        // An opaque/non-dictionary entitlement blob cannot silently mean that
        // dangerous entitlements are absent.
        if !get(info, unsafe { kSecCodeInfoEntitlements }).is_null() { return Err(PeerError::Hardening); }
    } else {
        if unsafe { CFGetTypeID(entitlements) } != unsafe { CFDictionaryGetTypeID() } { return Err(PeerError::Hardening); }
        for name in ["get-task-allow", "com.apple.security.get-task-allow", "com.apple.security.cs.disable-library-validation",
            "com.apple.security.cs.allow-dyld-environment-variables", "com.apple.security.cs.allow-jit",
            "com.apple.security.cs.allow-unsigned-executable-memory", "com.apple.security.cs.disable-executable-page-protection"] {
            let key = CFString::new(name);
            let value = get(entitlements.cast(), key.as_concrete_TypeRef());
            if !value.is_null() && (unsafe { CFGetTypeID(value) } != unsafe { CFBooleanGetTypeID() }
                || value != unsafe { kCFBooleanFalse }.cast()) { return Err(PeerError::Hardening); }
        }
    }
    Ok(facts)
}

/// An in-process observation of the signed process at connection validation.
/// No Debug/Clone/serialization or wire constructor; this alone never grants an
/// application transfer or asserts which process sent a later frame on the FD.
pub struct ConnectedPeer { token: AuditToken, policy: [u8;32], cdhash: [u8;20], uid: u32 }
impl ConnectedPeer {
    pub fn uid(&self) -> u32 { self.uid }
    pub(super) fn matches_policy(&self,policy:&MacPeerPolicy)->bool{self.policy==policy.digest()}
pub(super) fn kernel_audit(&self)->[u32;8]{self.token.values}
    pub(super) fn retained(&self)->Self{Self{token:self.token,policy:self.policy,cdhash:self.cdhash,uid:self.uid}}
    pub(super) fn matches_kernel_audit(&self,values:[u32;8])->bool{self.token.values==values}

    pub fn process_digest(&self) -> [u8;32] {
        let mut hash = Sha256::new(); hash.update(b"milvago.proxy.macos.peer.v1\0");
        for value in self.token.values { hash.update(value.to_ne_bytes()); }
        hash.update(self.policy); hash.update(self.cdhash); hash.finalize().into()
    }
    pub fn recheck(&self, stream: &UnixStream, policy: &MacPeerPolicy, deadline: Instant, verifier: &super::worker::Verifier) -> Result<(), PeerError> {
        let current = inspect_connection(stream, policy, self.uid, deadline, verifier)?;
        if current.token != self.token || current.policy != self.policy || current.cdhash != self.cdhash { return Err(PeerError::Changed); }
        fresh(deadline)
    }
}

/// The expected account and policy must come from the authenticated installation
/// and session adapter. Never infer them from a page, request PID or bundle name.
pub fn inspect_connection(stream: &UnixStream, policy: &MacPeerPolicy, expected_uid: u32, deadline: Instant, verifier: &super::worker::Verifier) -> Result<ConnectedPeer, PeerError> {
    fresh(deadline)?;
    let audit = token(stream)?;
    let peer = inspect_kernel_audit(audit.values, policy, expected_uid, deadline, verifier)?;
    if token(stream)? != audit { return Err(PeerError::Changed); }
    fresh(deadline)?;
    Ok(peer)
}

// Only native kernel-receive adapters may supply these values. No public
// constructor accepts an audit token from a client payload.
pub(super) fn kernel_audit_identity(values: [u32;8]) -> Result<(u32,u32), PeerError> {
    let audit = AuditToken { values };
    let uid = unsafe { audit_token_to_euid(audit) };
    let pid = unsafe { audit_token_to_pid(audit) };
    if uid == u32::MAX || pid <= 0 { return Err(PeerError::KernelPeer); }
    Ok((uid,pid as u32))
}

pub(super) fn inspect_kernel_audit(values: [u32;8], policy: &MacPeerPolicy, expected_uid: u32, deadline: Instant, verifier: &super::worker::Verifier) -> Result<ConnectedPeer, PeerError> {
    fresh(deadline)?;let (uid,_)=kernel_audit_identity(values)?;
    if uid!=expected_uid || uid==u32::MAX{return Err(PeerError::Account);}
    let cdhash=verifier.check(policy,values,uid,deadline).map_err(|error|if error==super::worker::Error::Expired{PeerError::Expired}else{PeerError::Worker})?;
    let policy=policy.digest();fresh(deadline)?;
    Ok(ConnectedPeer{token:AuditToken{values},uid,policy,cdhash})
}

fn inspect_locally(values: [u32;8], policy: &MacPeerPolicy, expected_uid: u32, deadline: Instant) -> Result<ConnectedPeer, PeerError> {
    fresh(deadline)?;
    let audit = AuditToken { values };
    let (uid,_) = kernel_audit_identity(values)?;
    if expected_uid == u32::MAX || uid != expected_uid { return Err(PeerError::Account); }
    let text = CFString::new(&policy.requirement());
    let mut requirement = std::ptr::null_mut();
    let status = unsafe { SecRequirementCreateWithString(text.as_concrete_TypeRef(), 0, &mut requirement) };
    let requirement = checked(status, requirement, PeerError::Requirement)?;
    let key = unsafe { CFString::wrap_under_get_rule(kSecGuestAttributeAudit) };
    let bytes: Vec<u8> = audit.values.iter().flat_map(|value| value.to_ne_bytes()).collect();
    let data = CFData::from_buffer(&bytes);
    let attributes = CFDictionary::from_CFType_pairs(&[(key, data.as_CFType())]);
    let mut code = std::ptr::null_mut();
    fresh(deadline)?;
    let status = unsafe { SecCodeCopyGuestWithAttributes(std::ptr::null_mut(), attributes.as_concrete_TypeRef(), 0, &mut code) };
    let code = checked(status, code, PeerError::Signature)?;
    fresh(deadline)?;
    if unsafe { SecCodeCheckValidity(code.0.cast_mut(), 0, requirement.0.cast_mut()) } != 0 { return Err(PeerError::Signature); }
    fresh(deadline)?;
    let mut info = std::ptr::null();
    let status = unsafe { SecCodeCopySigningInformation(code.0, 1 << 1, &mut info) };
    let info = checked(status, info.cast(), PeerError::SigningInformation)?;
    if unsafe { CFGetTypeID(info.0) } != unsafe { CFDictionaryGetTypeID() } { return Err(PeerError::SigningInformation); }
    let (flags, cdhash) = hardening(info.0.cast())?;
    policy.admits(flags, &cdhash)?;
    fresh(deadline)?;
    if unsafe { SecCodeCheckValidity(code.0.cast_mut(), 0, requirement.0.cast_mut()) } != 0 { return Err(PeerError::Signature); }
    fresh(deadline)?;
    let policy = policy.digest();
    fresh(deadline)?;
    Ok(ConnectedPeer { token: audit, uid, policy, cdhash })
}

// The installer already runs in its owned, deadline-supervised Root child.
// Only a native Mach receive adapter supplies this full kernel audit token.
pub(super) fn inspect_installer_audit(
    values: [u32; 8], policy: &MacPeerPolicy, expected_uid: u32, deadline: Instant,
) -> Result<ConnectedPeer, PeerError> {
    if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 || matches!(expected_uid, 0 | u32::MAX) {
        return Err(PeerError::Account);
    }
    inspect_locally(values, policy, expected_uid, deadline)
}

// The managed, non-root metadata client verifies the Root coordinator itself.
// Keep this distinct from Root-only installer and lifecycle admissions.
pub(super) fn inspect_discovery_root(values:[u32;8],policy:&MacPeerPolicy,service_uid:u32,deadline:Instant)->Result<ConnectedPeer,PeerError>{
    if service_uid==0||service_uid>i32::MAX as u32||unsafe{libc::getuid()}!=service_uid||unsafe{libc::geteuid()}!=service_uid
        ||kernel_audit_real_uid(values)?!=0||kernel_audit_identity(values)?.0!=0{return Err(PeerError::Account);}
    let peer=inspect_locally(values,policy,0,deadline)?;
    if unsafe{libc::getuid()}!=service_uid||unsafe{libc::geteuid()}!=service_uid{return Err(PeerError::Changed);}fresh(deadline)?;Ok(peer)
}

// Only the bounded Root lifecycle child calls this on its inherited unnamed
// socket. Credentials name the Root creator; no caller-supplied PID/token is used.
pub(super) fn inspect_root_parent(stream:&UnixStream,policy:&MacPeerPolicy,deadline:Instant)->Result<ConnectedPeer,PeerError>{
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(PeerError::Account);}
    let expected=unsafe{libc::getppid()};let audit=kernel_socket_audit(stream)?;
    let(uid,pid)=kernel_audit_identity(audit)?;
    if uid!=0||expected<=1||pid!=expected as u32{return Err(PeerError::KernelPeer);}
    let peer=inspect_locally(audit,policy,0,deadline)?;
    if kernel_socket_audit(stream)?!=audit||unsafe{libc::getppid()}!=expected{return Err(PeerError::Changed);}
    fresh(deadline)?;Ok(peer)
}

// A retained update owner is not this process's parent. Authenticate the real
// connected Root peer and exact installed Agent, without weakening fd0/PPID.
pub(super) fn inspect_retirement_root(stream:&UnixStream,policy:&MacPeerPolicy,deadline:Instant)->Result<ConnectedPeer,PeerError>{
    fresh(deadline)?;
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(PeerError::Account);}
    let audit=kernel_socket_audit(stream)?;
    if kernel_audit_real_uid(audit)?!=0||kernel_audit_identity(audit)?.0!=0{return Err(PeerError::Account);}
    let peer=inspect_locally(audit,policy,0,deadline)?;
    if kernel_socket_audit(stream)?!=audit||unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(PeerError::Changed);}
    fresh(deadline)?;Ok(peer)
}

// Lifecycle is a distinct Root role. Its exact App policy also permits a
// managed Root launch; UID0 never substitutes for the pinned application code.
pub(super) fn inspect_lifecycle_app(values:[u32;8],policy:&MacPeerPolicy,deadline:Instant)->Result<ConnectedPeer,PeerError>{
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(PeerError::Account);}
    let(uid,_)=kernel_audit_identity(values)?;inspect_locally(values,policy,uid,deadline)
}

// A distinct Root-only role for observational coordinator readiness. Never use
// this policy as an App fallback on an activation or retirement ingress.
pub(super) fn inspect_lifecycle_root(values:[u32;8],policy:&MacPeerPolicy,deadline:Instant)->Result<ConnectedPeer,PeerError>{
    if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(PeerError::Account);}
    inspect_locally(values,policy,0,deadline)
}

/// Internal subprocess protocol only. A caller running this command receives
/// code facts, never a confirmation or authority usable by the agent service.
pub fn worker_main()->crate::Result<()>{
    use std::io::{Read,Write};
    super::worker::initialize_child().map_err(|_|"verifier isolation unavailable")?;
    require_sandboxed_worker().map_err(|_|"verifier signing or App Sandbox unavailable")?;
    worker_write_denial().map_err(|_|"verifier filesystem isolation unavailable")?;
    let mut bytes=Vec::new();std::io::stdin().take(super::worker::APPLICATION_INPUT_LIMIT as u64+1).read_to_end(&mut bytes)?;
    if super::worker::ApplicationRequest::is_frame(&bytes){
        let request=super::worker::ApplicationRequest::decode(&bytes).map_err(|_|"invalid application verifier frame")?;
        let deadline=Instant::now()+std::time::Duration::from_millis(request.budget_ms as u64);
        let result=application::inspect_locally(request.audit,&request.policy,request.uid,deadline).ok();
        let reply=super::worker::application_reply(&request,&bytes,result);std::io::stdout().write_all(&reply)?;std::io::stdout().flush()?;return Ok(());
    }
    let request=super::worker::Request::decode(&bytes).map_err(|_|"invalid verifier frame")?;
    let deadline=Instant::now()+std::time::Duration::from_millis(request.budget_ms as u64);
    let result=inspect_locally(request.audit,&request.policy,request.uid,deadline).ok().map(|peer|peer.cdhash);
    let reply=super::worker::reply(&request,&bytes,result);std::io::stdout().write_all(&reply)?;std::io::stdout().flush()?;Ok(())
}

fn worker_write_denial()->Result<(),PeerError>{
    use std::os::unix::fs::MetadataExt;
    let directory=std::env::var_os("MILVAGO_VERIFY_SCRATCH").ok_or(PeerError::Worker)?;
    let directory=std::path::PathBuf::from(directory);
    let metadata=std::fs::symlink_metadata(&directory).map_err(|_|PeerError::Worker)?;
    if !directory.is_absolute()||!metadata.is_dir()||metadata.file_type().is_symlink()
        ||metadata.uid()!=unsafe{libc::geteuid()}||metadata.mode()&0o077!=0{return Err(PeerError::Worker);}
    let probe=directory.join("sandbox-write-probe");
    match std::fs::File::create_new(&probe){
        Err(error) if error.kind()==std::io::ErrorKind::PermissionDenied=>Ok(()),
        Ok(file)=>{drop(file);let _=std::fs::remove_file(probe);Err(PeerError::Worker)},
        Err(_)=>Err(PeerError::Worker),
    }
}

fn require_sandboxed_worker()->Result<(),PeerError>{
    // Use the supported App Sandbox established at launch by the signed helper's
    // entitlements. Do not rely on deprecated/reserved sandbox_init profiles.
    let mut own=std::ptr::null_mut();let status=unsafe{SecCodeCopySelf(0,&mut own)};
    let own=checked(status,own,PeerError::Signature)?;
    if unsafe{SecCodeCheckValidity(own.0.cast_mut(),0,std::ptr::null_mut())}!=0{return Err(PeerError::Signature);}
    let mut info=std::ptr::null();let status=unsafe{SecCodeCopySigningInformation(own.0,1<<1,&mut info)};
    let info=checked(status,info.cast(),PeerError::SigningInformation)?;
    if unsafe{CFGetTypeID(info.0)}!=unsafe{CFDictionaryGetTypeID()}{return Err(PeerError::SigningInformation);}
    let (flags,_)=hardening(info.0.cast())?;
    if flags&0x12000!=0x12000||flags&2!=0{return Err(PeerError::Hardening);}
    worker_entitlements(info.0.cast())
}

fn worker_entitlements(info:CFDictionaryRef)->Result<(),PeerError>{
    let entitlements=get(info,unsafe{kSecCodeInfoEntitlementsDict});
    if entitlements.is_null()||unsafe{CFGetTypeID(entitlements)}!=unsafe{CFDictionaryGetTypeID()}{return Err(PeerError::Hardening);}
    // The installed verifier's profile contains this one entitlement only.
    // Refuse network, filesystem, inheritance or other unexpected grants,
    // including false/ill-typed additions; a broader signed profile is not ours.
    if unsafe{CFDictionaryGetCount(entitlements.cast())}!=1{return Err(PeerError::Hardening);}
    let app=CFString::new("com.apple.security.app-sandbox");let app=get(entitlements.cast(),app.as_concrete_TypeRef());
    if app!=unsafe{core_foundation::boolean::kCFBooleanTrue}.cast(){return Err(PeerError::Hardening);}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_foundation::{base::CFType, boolean::CFBoolean, number::CFNumber};

    fn signing_info(flags: CFType, unique: CFType, entitlements: Option<CFType>, blob: Option<CFType>) -> CFDictionary<CFString, CFType> {
        let mut pairs = vec![(unsafe { CFString::wrap_under_get_rule(kSecCodeInfoFlags) }, flags),
            (unsafe { CFString::wrap_under_get_rule(kSecCodeInfoUnique) }, unique)];
        if let Some(value) = entitlements { pairs.push((unsafe { CFString::wrap_under_get_rule(kSecCodeInfoEntitlementsDict) }, value)); }
        if let Some(value) = blob { pairs.push((unsafe { CFString::wrap_under_get_rule(kSecCodeInfoEntitlements) }, value)); }
        CFDictionary::from_CFType_pairs(&pairs)
    }

    #[test]
    fn macos_worker_refuses_entitlement_expansion_and_wrong_sandbox_type(){
        let profile=|pairs:Vec<(CFString,CFType)>|{
            let entitlements=CFDictionary::from_CFType_pairs(&pairs);
            signing_info(CFNumber::from(0x12000i64).as_CFType(),CFData::from_buffer(&[7;20]).as_CFType(),Some(entitlements.as_CFType()),None)
        };
        let sandbox=|| (CFString::new("com.apple.security.app-sandbox"),CFBoolean::true_value().as_CFType());
        let info=profile(vec![sandbox()]);assert_eq!(worker_entitlements(info.as_concrete_TypeRef()),Ok(()));
        for value in [CFBoolean::false_value().as_CFType(),CFNumber::from(1i64).as_CFType(),CFString::new("true").as_CFType()]{
            let info=profile(vec![(CFString::new("com.apple.security.app-sandbox"),value)]);
            assert_eq!(worker_entitlements(info.as_concrete_TypeRef()),Err(PeerError::Hardening));
        }
        for key in ["com.apple.security.network.client","com.apple.security.files.user-selected.read-write","com.apple.security.inherit","test.synthetic.unknown"]{
            for value in [CFBoolean::true_value(),CFBoolean::false_value()]{
                let info=profile(vec![sandbox(),(CFString::new(key),value.as_CFType())]);
                assert_eq!(worker_entitlements(info.as_concrete_TypeRef()),Err(PeerError::Hardening));
            }
        }
        let info=profile(vec![]);assert_eq!(worker_entitlements(info.as_concrete_TypeRef()),Err(PeerError::Hardening));
    }

    #[test]
    fn macos_peer_signing_fields_and_dangerous_entitlements_are_typed() {
        let valid_flags = || CFNumber::from(0x12000i64).as_CFType();
        let valid_hash = || CFData::from_buffer(&[7;20]).as_CFType();
        let info = signing_info(valid_flags(), valid_hash(), None, None);
        assert_eq!(hardening(info.as_concrete_TypeRef()), Ok((0x12000, [7;20])));
        for flags in [CFString::new("73728").as_CFType(), CFNumber::from(-1i64).as_CFType(), CFNumber::from(1i64 << 40).as_CFType()] {
            let info = signing_info(flags, valid_hash(), None, None);
            assert_eq!(hardening(info.as_concrete_TypeRef()), Err(PeerError::SigningInformation));
        }
        for unique in [CFData::from_buffer(&[7;19]).as_CFType(), CFData::from_buffer(&[7;21]).as_CFType(), CFString::new("hash").as_CFType()] {
            let info = signing_info(valid_flags(), unique, None, None);
            assert_eq!(hardening(info.as_concrete_TypeRef()), Err(PeerError::SigningInformation));
        }
        for value in [CFBoolean::true_value().as_CFType(), CFNumber::from(0i64).as_CFType(), CFString::new("false").as_CFType()] {
            let entitlements = CFDictionary::from_CFType_pairs(&[(CFString::new("com.apple.security.cs.disable-library-validation"), value)]);
            let info = signing_info(valid_flags(), valid_hash(), Some(entitlements.as_CFType()), None);
            assert_eq!(hardening(info.as_concrete_TypeRef()), Err(PeerError::Hardening));
        }
        let entitlements = CFDictionary::from_CFType_pairs(&[(CFString::new("com.apple.security.cs.disable-library-validation"), CFBoolean::false_value())]);
        let info = signing_info(valid_flags(), valid_hash(), Some(entitlements.as_CFType()), None);
        assert!(hardening(info.as_concrete_TypeRef()).is_ok());
        let info = signing_info(valid_flags(), valid_hash(), None, Some(CFData::from_buffer(&[]).as_CFType()));
        assert_eq!(hardening(info.as_concrete_TypeRef()), Err(PeerError::Hardening));
        let info = signing_info(valid_flags(), valid_hash(), Some(CFData::from_buffer(&[]).as_CFType()), None);
        assert_eq!(hardening(info.as_concrete_TypeRef()), Err(PeerError::Hardening));
    }

    #[test]
    fn macos_peer_rejects_expired_invalid_descriptor_and_wrong_account() {
        use std::{os::fd::OwnedFd, time::Duration};
        let verifier = crate::proxy::worker::Verifier::unavailable_for_test();
        let policy = MacPeerPolicy::new("AAAAAAAAAA", "test.synthetic.helper", vec![[7;20]]).unwrap();
        let file = std::fs::File::open("/dev/null").unwrap();
        let invalid = UnixStream::from(OwnedFd::from(file));
        assert!(matches!(inspect_connection(&invalid, &policy, 501, Instant::now(), &verifier), Err(PeerError::Expired)));
        assert!(matches!(inspect_connection(&invalid, &policy, 501, Instant::now()+Duration::from_secs(2), &verifier), Err(PeerError::KernelPeer)));
        let (left, _right) = UnixStream::pair().unwrap();
        assert!(matches!(inspect_connection(&left, &policy, u32::MAX, Instant::now()+Duration::from_secs(2), &verifier), Err(PeerError::Account | PeerError::KernelPeer)));
    }
}

// Only the signed agent named by the verified runtime may create its own
// keychain item. Never derive the expected identity from the running code.
#[cfg(feature = "hybrid-channel")]
pub(crate) fn require_device_key_creator(
    policy: &MacPeerPolicy,
    deadline: Instant,
) -> Result<(), PeerError> {
    fresh(deadline)?;
    // SAFETY: the UID getters take no pointers and have no preconditions.
    if unsafe { libc::getuid() != 0 || libc::geteuid() != 0 } {
        return Err(PeerError::Account);
    }
    check_device_key_image(policy, deadline)
}

#[cfg(feature = "hybrid-channel")]
fn check_device_key_image(policy: &MacPeerPolicy, deadline: Instant) -> Result<(), PeerError> {
    use security_framework::os::macos::code_signing::{Flags, SecCode, SecRequirement};
    fresh(deadline)?;
    let expected = format!("ai.milvago.{}.agent", crate::extension_update::EDITION);
    if policy.worker_parts().1 != expected {
        return Err(PeerError::Policy);
    }
    let requirement = policy.message_requirement().parse::<SecRequirement>()
        .map_err(|_| PeerError::Requirement)?;
    let own = SecCode::for_self(Flags::empty()).map_err(|_| PeerError::Signature)?;
    own.check_validity(Flags::empty(), &requirement).map_err(|_| PeerError::Signature)?;
    fresh(deadline)?;
    let mut info = std::ptr::null();
    // SAFETY: the live code reference is owned for the duration of the call.
    // checked() owns the retained result and releases it on every exit.
    let status = unsafe { SecCodeCopySigningInformation(own.as_CFTypeRef(), 1 << 1, &mut info) };
    let info = checked(status, info.cast(), PeerError::SigningInformation)?;
    if unsafe { CFGetTypeID(info.0) } != unsafe { CFDictionaryGetTypeID() } {
        return Err(PeerError::SigningInformation);
    }
    let (flags, hash) = hardening(info.0.cast())?;
    policy.admits(flags, &hash)?;
    own.check_validity(Flags::empty(), &requirement).map_err(|_| PeerError::Signature)?;
    fresh(deadline)
}

#[cfg(all(test, feature = "hybrid-channel"))]
#[test]
fn device_key_creator_rejects_test_code_and_other_roles() {
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    let agent = format!("ai.milvago.{}.agent", crate::extension_update::EDITION);
    let pins = |id: &str| MacPeerPolicy::new("TESTTEAM12", id, vec![[33; 20]]).unwrap();
    let policy = pins(&agent);
    assert_eq!(check_device_key_image(&policy, Instant::now()), Err(PeerError::Expired));
    assert_eq!(check_device_key_image(&pins("ai.milvago.unknown.agent"), deadline), Err(PeerError::Policy));
    assert_eq!(check_device_key_image(&policy, deadline), Err(PeerError::Signature));
    assert!(require_device_key_creator(&policy, deadline).is_err());
}
