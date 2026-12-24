//! Separate read-only purpose for the newly compiled service during replacement.
//! Neither its framed response nor its snapshot is a startup/commit permit.
use super::*;
use crate::proxy::{service_check::ReleaseRequest,service_release_read::Snapshot};
#[path="install_macos_preflight_release_bound.rs"]
pub(in crate::proxy::policy::installation) mod bound;

#[cfg(target_os="macos")]
pub(super) fn worker(reader:crate::proxy::install_operation::ReleaseReader)->Result<()>{
    let deadline=Instant::now()+Duration::from_secs(30);let parent=unsafe{libc::getppid()};
    let relation=||->Result<()>{
        remaining(deadline)?;
        if unsafe{libc::getppid()}!=parent{return Err("release service parent changed".into());}
        reader.check_relation()
    };
    relation()?;let mut channel=Channel::inherited()?;
    let result:Result<()>=(||{
        let request=ReleaseRequest::parse(&channel.receive(&relation)?)?;
        let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
        let base=Directory::open(&path,0,false)?;
        let captured:Result<(Expected,Snapshot,u32,u32)>=(||{
            let expected=Expected::capture(&base)?;let snapshot=Snapshot::capture(&base)?;
            request.check_snapshot(&snapshot)?;
            let(uid,gid)=(expected.binding.enrollment.agent_uid,expected.binding.enrollment.agent_gid);
            if(request.expected.uid,request.expected.gid)!=(uid,gid){return Err("release service account changed".into());}
            let pins=crate::proxy::runtime::read_client(&base)?;
            // This authenticates the kernel socket creator and actual parent,
            // not a PID or a signing claim carried by the request.
            channel.inspect_root_parent(pins.agent(),deadline)?;
            snapshot.check(&base)?;expected.check(&base)?;relation()?;
            Ok((expected,snapshot,uid,gid))
        })();
        let closed=base.close();let(expected,snapshot,uid,gid)=captured?;closed?;
        // The strict transition still requires one thread and exactly stdio.
        // If a system framework left threads/FDs, refuse instead of weakening
        // permanent credential drop or passing Root descriptions to the service.
        native::drop_to_channel(uid,gid,&channel)?;relation()?;
        let facts=observe(&path,&expected,&request.expected,&snapshot,deadline,&relation,&|snapshot,_|request.check_snapshot(snapshot))?;
        let reply=request.reply(facts,&snapshot)?;relation()?;
        channel.send(&reply,&relation)?;relation()
    })();
    let closed=channel.close();result.and(closed)?;relation()
}

#[cfg(target_os="macos")]
fn authenticate_historical_parent(path:&std::path::Path,request:&service_check::ParentReleaseRequest,channel:&Channel,deadline:Instant,guard:&impl Fn()->Result<()>)->Result<()>{
    use super::super::{RootDirectory,runtime::AppliedReadParent};
    guard()?;let public=RootDirectory::open(path,false)?;
    let installation=match RootDirectory::open(&path.join("installation"),true){Ok(value)=>value,Err(error)=>return public.close().and(Err(error))};
    let(operation,previous,current)=request.mutation_context();let pair=(previous,current);
    let result=(||{
        let proof=AppliedReadParent::capture(&public,&installation,operation,pair,guard)?;
        let checked=proof.inspect_native(&public,&installation,operation,pair,channel,deadline,guard);
        let closed=proof.close(&public,&installation,operation,pair,guard);checked.and(closed)
    })();
    let closed=installation.close().and(public.close());result.and(closed).and(guard())
}

#[cfg(target_os="macos")]
pub(super) fn worker_parent()->Result<()>{
    use std::cell::Cell;
    let continuous=crate::proxy::clock::capture()?.ok_or("parent read continuous clock unavailable")?.cap(Duration::from_secs(30))?;
    let deadline=Instant::now()+Duration::from_secs(30);let wall=std::time::SystemTime::now();let parent=unsafe{libc::getppid()};let original_end=Cell::new(None);
    let relation=||->Result<()>{
        continuous.remaining()?;remaining(deadline)?;
        if wall.elapsed()?>=Duration::from_secs(30)||unsafe{libc::getppid()}!=parent{return Err("historical parent read lease changed".into());}
        if let Some(end)=original_end.get(){if crate::proxy::clock::now()?>=end{return Err("historical parent read original deadline expired".into());}}
        crate::proxy::install_operation::check_parent_release_service_relation()
    };
    relation()?;let mut channel=Channel::inherited()?;
    let result:Result<()>=(||{
        let request=service_check::ParentReleaseRequest::parse(&channel.receive(&relation)?)?;original_end.set(Some(request.original_end()));request.check_time(crate::proxy::clock::now()?)?;relation()?;
        let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);let base=Directory::open(&path,0,false)?;
        let captured:Result<(Expected,Snapshot,u32,u32)>=(||{
            let expected=Expected::capture(&base)?;let snapshot=Snapshot::capture(&base)?;request.check_current_snapshot(&snapshot,&base)?;
            let(uid,gid)=(expected.binding.enrollment.agent_uid,expected.binding.enrollment.agent_gid);
            if(request.expected().uid,request.expected().gid)!=(uid,gid){return Err("historical parent read account changed".into());}
            authenticate_historical_parent(&path,&request,&channel,deadline,&relation)?;
            snapshot.check(&base)?;expected.check(&base)?;relation()?;Ok((expected,snapshot,uid,gid))
        })();let closed=base.close();let(expected,snapshot,uid,gid)=captured?;closed?;
        // All private pair records/directories were closed before the same
        // strict single-thread/stdio-only permanent credential transition.
        native::drop_to_channel(uid,gid,&channel)?;relation()?;
        let facts=observe(&path,&expected,request.expected(),&snapshot,deadline,&relation,&|snapshot,root|request.check_current_snapshot(snapshot,root))?;
        let base=Directory::open(&path,0,false)?;let reply=request.reply_current(facts,&snapshot,&base);let closed=base.close();let reply=reply?;closed?;
        relation()?;channel.send(&reply,&relation)?;relation()
    })();let closed=channel.close();result.and(closed)?;relation()
}

#[cfg(target_os="macos")]
fn observe(path:&std::path::Path,expected:&Expected,facts:&Facts,snapshot:&Snapshot,deadline:Instant,relation:&impl Fn()->Result<()>,request_check:&impl Fn(&Snapshot,&Directory)->Result<()>)->Result<Facts>{
    relation()?;let base=Directory::open(path,0,false)?;
    let result:Result<Facts>=(||{
        let uid=expected.binding.enrollment.agent_uid;let gid=expected.binding.enrollment.agent_gid;
        let account=Account::installed(uid)?;
        let machine=format!("macos|{}",crate::macos::platform_uuid().ok_or("release service machine unavailable")?);
        if account.gid!=gid{return Err("release service group changed".into());}
        let check=||->Result<()>{
            relation()?;remaining(deadline)?;expected.check(&base)?;request_check(snapshot,&base)?;
            snapshot.inspect_prepared(&base,uid,gid)?;
            if Account::installed(uid)?!=account{return Err("release service account changed".into());}relation()
        };
        check()?;let mut observed=None;
        super::super::super::installed::preflight_release_macos(&expected.binding,snapshot,|inputs|{
            check()?;
            let facts=measure_inputs(expected,&base,account,&machine,Some(facts),inputs,deadline,
                |inputs|crate::proxy::routing_scope::RoutingScope::installed(inputs).map(|scope|scope.native_tls_hosts()).map_err(|_|"release service routing unavailable".into()))?;
            check()?;observed=Some(facts);Ok(())
        })?;
        check()?;observed.ok_or_else(||"release service observation missing".into())
    })();
    let closed=base.close();let observed=result?;closed?;relation()?;Ok(observed)
}

#[cfg(all(test,target_os="linux"))]
pub(super) enum FixtureRequest{Active(Request),Release(ReleaseRequest),Parent(service_check::ParentReleaseRequest)}
#[cfg(all(test,target_os="linux"))]
impl FixtureRequest{
    pub(super) fn parse(bytes:&[u8],release:bool,parent:bool)->Result<Self>{
        if parent{Ok(Self::Parent(service_check::ParentReleaseRequest::parse(bytes)?))}else if release{Ok(Self::Release(ReleaseRequest::parse(bytes)?))}else{Ok(Self::Active(Request::parse(bytes)?))}
    }
    pub(super) fn expected(&self)->&Facts{match self{Self::Active(value)=>&value.expected,Self::Release(value)=>&value.expected,Self::Parent(value)=>value.expected()}}
    pub(super) fn jobs(&self)->service_check::JobState{match self{Self::Active(value)=>value.jobs,Self::Release(_)|Self::Parent(_)=>service_check::JobState::Prepared}}
    pub(super) fn nonce_proof(&self)->Result<Option<String>>{
        let bytes=match self{Self::Active(_)=>return Ok(None),Self::Release(value)=>value.bytes()?,Self::Parent(value)=>value.bytes()?};
        Ok(Some(service_check::public_digest(&bytes).iter().map(|b|format!("{b:02x}")).collect()))
    }
    pub(super) fn check_snapshot(&self,snapshot:Option<&Snapshot>,path:&std::path::Path)->Result<()>{
        match self{Self::Active(_)=>Ok(()),Self::Release(value)=>value.check_snapshot(snapshot.ok_or("missing fixture snapshot")?),Self::Parent(value)=>{
            let base=Directory::open(path,0,false)?;let result=value.check_current_snapshot(snapshot.ok_or("missing fixture snapshot")?,&base);let closed=base.close().map_err(Into::into);result.and(closed)
        }}
    }
    pub(super) fn reply(&self,facts:Facts,snapshot:Option<&Snapshot>,mode:&str,path:&std::path::Path)->Result<Vec<u8>>{
        match self{
            Self::Active(value)=>value.reply(facts),
            Self::Release(value)=>{
                let snapshot=snapshot.ok_or("missing fixture snapshot")?;
                if mode.ends_with("wrong-nonce"){return value.fixture_bad_reply(facts,snapshot,0);}
                if mode.ends_with("wrong-snapshot"){return value.fixture_bad_reply(facts,snapshot,1);}
                if mode.ends_with("wrong-request"){return value.fixture_bad_reply(facts,snapshot,2);}
                value.reply(facts,snapshot)
            },
            Self::Parent(value)=>{let base=Directory::open(path,0,false)?;let result=value.reply_current(facts,snapshot.ok_or("missing fixture snapshot")?,&base);let closed=base.close();let reply=result?;closed?;Ok(reply)}
        }
    }
}
