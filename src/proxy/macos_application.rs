//! Application observations produced by the bounded signed verifier subprocess.
//! A signature observation alone is not a retained flow, document or Context.
use super::*;
use crate::proxy::application::{ApplicationPolicy,ArchitectureProbe,architecture};
use std::ffi::CStr;

unsafe extern "C"{
    static kSecCodeInfoIdentifier:CFStringRef;
    static kSecCodeInfoTeamIdentifier:CFStringRef;
    static kSecCodeInfoPList:CFStringRef;
    static kSecCodeInfoStatus:CFStringRef;
}

pub(in crate::proxy) struct ConnectedApplication{audit:[u32;8],policy:[u8;32],uid:u32,cdhash:[u8;20]}
impl ConnectedApplication{
    pub(in crate::proxy) fn uid(&self)->u32{self.uid}
    pub(in crate::proxy) fn cdhash(&self)->[u8;20]{self.cdhash}
    pub(in crate::proxy) fn process_digest(&self)->[u8;32]{
        let mut hash=Sha256::new();hash.update(b"milvago.proxy.macos.application-observation.v1\0");
        for value in self.audit{hash.update(value.to_ne_bytes());}hash.update(self.policy);hash.update(self.cdhash);hash.finalize().into()
    }
    pub(in crate::proxy) fn recheck(&self,policy:&ApplicationPolicy,deadline:Instant,verifier:&crate::proxy::worker::Verifier)->Result<(),PeerError>{
        let current=inspect_application_audit(self.audit,policy,self.uid,deadline,verifier)?;
        if current.process_digest()!=self.process_digest(){return Err(PeerError::Changed);}fresh(deadline)
    }
}

/// Only an authenticated native adapter may pass the kernel NE audit token.
/// No constructor accepts client JSON as provenance or issues transfer custody.
pub(in crate::proxy) fn inspect_application_audit(audit:[u32;8],policy:&ApplicationPolicy,uid:u32,deadline:Instant,verifier:&crate::proxy::worker::Verifier)->Result<ConnectedApplication,PeerError>{
    fresh(deadline)?;let(actual,_)=kernel_audit_identity(audit)?;
    if uid==0||uid==u32::MAX||actual!=uid{return Err(PeerError::Account);}
    let cdhash=verifier.check_application(policy,audit,uid,deadline).map_err(|error|if error==crate::proxy::worker::Error::Expired{PeerError::Expired}else{PeerError::Worker})?;
    fresh(deadline)?;Ok(ConnectedApplication{audit,policy:policy.digest(),uid,cdhash})
}

fn string_equals(value:CFTypeRef,expected:&str)->bool{
    if value.is_null()||unsafe{CFGetTypeID(value)}!=CFString::type_id(){return false;}
    // Comparing against a bounded ASCII requirement avoids converting an
    // attacker-controlled signing string to an unbounded Rust allocation.
    let expected=CFString::new(expected);unsafe{core_foundation::base::CFEqual(value,expected.as_CFTypeRef())!=0}
}
fn number(value:CFTypeRef)->Result<u32,PeerError>{
    if value.is_null()||unsafe{CFGetTypeID(value)}!=unsafe{CFNumberGetTypeID()}{return Err(PeerError::SigningInformation);}
    let mut result=-1i64;
    if !unsafe{CFNumberGetValue(value.cast(),kCFNumberSInt64Type,std::ptr::from_mut(&mut result).cast())}||!(0..=u32::MAX as i64).contains(&result){return Err(PeerError::SigningInformation);}
    Ok(result as u32)
}
fn properties(info:CFDictionaryRef,policy:&ApplicationPolicy)->Result<(),PeerError>{
    let(flags,cdhash)=signing_facts(info)?;let status=number(get(info,unsafe{kSecCodeInfoStatus}))?;
    policy.admits(flags,status,&cdhash).map_err(|_|PeerError::Hardening)?;
    if !string_equals(get(info,unsafe{kSecCodeInfoIdentifier}),&policy.identifier)
        ||!string_equals(get(info,unsafe{kSecCodeInfoTeamIdentifier}),&policy.team){return Err(PeerError::Signature);}
    if policy.binary.is_none(){
        let plist=get(info,unsafe{kSecCodeInfoPList});
        if plist.is_null()||unsafe{CFGetTypeID(plist)}!=unsafe{CFDictionaryGetTypeID()}{return Err(PeerError::Version);}
        for(name,expected)in[("CFBundleVersion",&policy.bundle),("CFBundleShortVersionString",&policy.short)]{
            let key=CFString::new(name);if !string_equals(get(plist.cast(),key.as_concrete_TypeRef()),expected){return Err(PeerError::Version);}
        }
    }
    // A binary qualification label is not an observed CFBundle version. Its
    // exact CodeDirectory, signer and dynamic audit guest remain mandatory.
    let entitlements=get(info,unsafe{kSecCodeInfoEntitlementsDict});
    if entitlements.is_null(){
        if !get(info,unsafe{kSecCodeInfoEntitlements}).is_null(){return Err(PeerError::Hardening);}
    }else{
        if unsafe{CFGetTypeID(entitlements)}!=unsafe{CFDictionaryGetTypeID()}{return Err(PeerError::Hardening);}
        for name in ["get-task-allow","com.apple.security.get-task-allow","com.apple.security.cs.allow-dyld-environment-variables","com.apple.security.cs.disable-executable-page-protection"]{
            let key=CFString::new(name);let value=get(entitlements.cast(),key.as_concrete_TypeRef());
            if !value.is_null()&&(unsafe{CFGetTypeID(value)}!=unsafe{CFBooleanGetTypeID()}||value!=unsafe{kCFBooleanFalse}.cast()){return Err(PeerError::Hardening);}
        }
    }
    Ok(())
}
fn sysctl_string(name:&CStr)->Result<String,PeerError>{
    let mut bytes=[0u8;65];let mut size=bytes.len();
    if unsafe{libc::sysctlbyname(name.as_ptr(),bytes.as_mut_ptr().cast(),&mut size,std::ptr::null_mut(),0)}!=0
        ||!(2..=bytes.len()).contains(&size)||bytes[size-1]!=0||bytes[..size-1].contains(&0){return Err(PeerError::SigningInformation);}
    std::str::from_utf8(&bytes[..size-1]).map(String::from).map_err(|_|PeerError::SigningInformation)
}
fn architecture_probe(name:&CStr)->ArchitectureProbe{
    let mut value=-1i32;let mut size=size_of::<i32>();
    let status=unsafe{libc::sysctlbyname(name.as_ptr(),std::ptr::from_mut(&mut value).cast(),&mut size,std::ptr::null_mut(),0)};
    if status!=0{return if std::io::Error::last_os_error().raw_os_error()==Some(libc::ENOENT){ArchitectureProbe::Absent}else{ArchitectureProbe::Failed};}
    if size!=size_of::<i32>(){ArchitectureProbe::Failed}else{ArchitectureProbe::Value(value)}
}
pub(in crate::proxy) fn current_system()->Result<crate::detection::QualifiedSystem,PeerError>{
    let version=sysctl_string(c"kern.osproductversion")?;let build=sysctl_string(c"kern.osversion")?;
    let arm=architecture_probe(c"hw.optional.arm64");
    let (x86,translated)=if matches!(arm,ArchitectureProbe::Absent|ArchitectureProbe::Value(0)){
        (architecture_probe(c"hw.optional.x86_64"),architecture_probe(c"sysctl.proc_translated"))
    }else{(ArchitectureProbe::Failed,ArchitectureProbe::Failed)};
    let architecture=architecture(arm,x86,translated).map_err(|_|PeerError::SigningInformation)?;
    // No guessed legacy-to-new OS version mapping, Rosetta fallback, environment
    // override or caller-supplied hardware observation can widen qualification.
    Ok(crate::detection::QualifiedSystem{version,build,architecture})
}
fn system(policy:&ApplicationPolicy)->Result<(),PeerError>{
    let system=current_system()?;
    policy.matches_system(&system.version,&system.build,system.architecture).map_err(|_|PeerError::Version)
}

pub(super) fn inspect_locally(audit:[u32;8],policy:&ApplicationPolicy,uid:u32,deadline:Instant)->Result<[u8;20],PeerError>{
    fresh(deadline)?;let(actual,_)=kernel_audit_identity(audit)?;
    if uid==0||uid==u32::MAX||actual!=uid{return Err(PeerError::Account);}
    system(policy)?;fresh(deadline)?;
    let text=CFString::new(&policy.requirement());let mut requirement=std::ptr::null_mut();
    let status=unsafe{SecRequirementCreateWithString(text.as_concrete_TypeRef(),0,&mut requirement)};
    let requirement=checked(status,requirement,PeerError::Requirement)?;
    let key=unsafe{CFString::wrap_under_get_rule(kSecGuestAttributeAudit)};
    let bytes:Vec<u8>=audit.iter().flat_map(|value|value.to_ne_bytes()).collect();let data=CFData::from_buffer(&bytes);
    let attributes=CFDictionary::from_CFType_pairs(&[(key,data.as_CFType())]);
    // Resolve the full audit token again, not merely a PID or disk path. Check
    // dynamic validity around signed plist reads and repeat with a fresh guest.
    for _ in 0..2{
        fresh(deadline)?;let mut code=std::ptr::null_mut();
        let status=unsafe{SecCodeCopyGuestWithAttributes(std::ptr::null_mut(),attributes.as_concrete_TypeRef(),0,&mut code)};
        let code=checked(status,code,PeerError::Signature)?;fresh(deadline)?;
        if unsafe{SecCodeCheckValidity(code.0.cast_mut(),0,requirement.0.cast_mut())}!=0{return Err(PeerError::Signature);}
        fresh(deadline)?;let mut info=std::ptr::null();
        // Public flags: signing1<<1 and dynamic1<<3. SkipResourceDirectory1<<5
        // is deliberately absent: it is not the dynamic-information flag.
        let status=unsafe{SecCodeCopySigningInformation(code.0,(1<<1)|(1<<3),&mut info)};
        let info=checked(status,info.cast(),PeerError::SigningInformation)?;
        if unsafe{CFGetTypeID(info.0)}!=unsafe{CFDictionaryGetTypeID()}{return Err(PeerError::SigningInformation);}
        properties(info.0.cast(),policy)?;fresh(deadline)?;
        if unsafe{SecCodeCheckValidity(code.0.cast_mut(),0,requirement.0.cast_mut())}!=0{return Err(PeerError::Signature);}
    }
    system(policy)?;fresh(deadline)?;Ok(policy.cdhash)
}
