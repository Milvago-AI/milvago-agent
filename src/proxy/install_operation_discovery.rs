//! Supervision preserves the pre-payload deadline and owns only its new child.
use super::*;
use std::os::fd::IntoRawFd;
use crate::proxy::{discovery_service as wire,discovery_channel::Channel};
pub(in crate::proxy) fn exchange(request:&wire::RootRequest,deadline:&wire::Deadline,external:&impl Fn()->crate::Result<()>)->Result<wire::Delivery,Error>{
    external().map_err(|_|Error::Expired)?;deadline.check().map_err(|_|Error::Expired)?;
    identity(unsafe{libc::getuid()},unsafe{libc::geteuid()})?;signal_policy()?;
    let encoded=zeroize::Zeroizing::new(request.bytes().map_err(|_|Error::Preparation)?);
    let executable=std::env::current_exe().map_err(|_|Error::Preparation)?;
    let retained=crate::protected_unix::verify(&executable,crate::protected_unix::Leaf::Executable).map_err(|_|Error::Preparation)?;
    let before=native::file_identity(&retained)?;
    let(mut channel,endpoint)=Channel::pair().map_err(|_|Error::Preparation)?;
    let spawned=native::spawn_protocol(&executable,&[OsStr::new(wire::WORKER)],&endpoint);
    let(mut child,spawn_error)=match spawned{Ok(child)=>(Some(child),None),Err(error)=>(None,Some(error))};
    let endpoint_closed=unsafe{libc::close(endpoint.into_raw_fd())}==0;
    let guard=||->crate::Result<()>{external()?;deadline.check()?;
        if native::file_identity(&retained).map_err(|_|"metadata executable unavailable")?!=before{return Err("metadata executable changed".into());}Ok(())};
    let result=(||->Result<wire::Delivery,Error>{
        if !endpoint_closed{return Err(Error::Cleanup);}if let Some(error)=spawn_error{return Err(error);}guard().map_err(|_|Error::Expired)?;
        channel.send(&encoded,&guard).map_err(|_|Error::Operation)?;
        let bytes=channel.receive(&guard).map_err(|_|Error::Operation)?;
        let response=wire::Delivery::parse(&bytes,&request.request).map_err(|_|Error::Operation)?;response.check(deadline).map_err(|_|Error::Expired)?;
        loop{guard().map_err(|_|Error::Expired)?;if child.as_mut().ok_or(Error::Cleanup)?.observe()?{break;}std::thread::sleep(Duration::from_millis(10));}
        if !child.as_mut().ok_or(Error::Cleanup)?.stop()?.success(){return Err(Error::Operation);}
        guard().map_err(|_|Error::Expired)?;
        let named=crate::protected_unix::verify(&executable,crate::protected_unix::Leaf::Executable).map_err(|_|Error::Preparation)?;
        let same=native::file_identity(&named).is_ok_and(|value|value==before);let closed=unsafe{libc::close(named.into_raw_fd())}==0;
        if !closed{return Err(Error::Cleanup);}if !same{return Err(Error::Preparation);}response.check(deadline).map_err(|_|Error::Expired)?;Ok(response)
    })();
    let cleanup=match &mut child{Some(child)if child.pid.is_some()=>child.stop().map(|_|()),_=>Ok(())};
    let channel_closed=channel.close().is_ok();let executable_closed=unsafe{libc::close(retained.into_raw_fd())}==0;
    cleanup?;if !channel_closed||!executable_closed{return Err(Error::Cleanup);}
    external().map_err(|_|Error::Expired)?;deadline.check().map_err(|_|Error::Expired)?;result.and_then(|response|{response.check(deadline).map_err(|_|Error::Expired)?;Ok(response)})
}
pub(in crate::proxy) fn worker()->crate::Result<()>{
    identity(unsafe{libc::getuid()},unsafe{libc::geteuid()}).map_err(|_|"Root metadata child required")?;
    worker_limits_profile(128,1024*1024).map_err(|_|"metadata child limits unavailable")?;
    let mut limit=libc::rlimit{rlim_cur:0,rlim_max:0};
    if unsafe{libc::getrlimit(libc::RLIMIT_NOFILE,&mut limit)}!=0{return Err("metadata descriptors unavailable".into());}
    limit.rlim_max=limit.rlim_max.min(256);limit.rlim_cur=limit.rlim_cur.min(limit.rlim_max);
    if limit.rlim_cur<128||unsafe{libc::setrlimit(libc::RLIMIT_NOFILE,&limit)}!=0{return Err("metadata descriptor limit refused".into());}
    group_fallback().map_err(|_|"metadata child session unavailable")?;unsafe{libc::alarm(35);}
    crate::proxy::policy::installation::discovery_worker()
}
