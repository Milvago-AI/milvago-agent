//! Actual installed service ingress. Startup stays on its original thread:
//! the signed XPC Server is !Send, while only its consumer runs in a worker.
use super::{broker::flows::FlowBroker,transport::IoDeadline,worker::Verifier};
use std::{fs::File,sync::{Arc,OnceLock},thread::JoinHandle,time::{Duration,Instant,SystemTime}};

// A late verifier cleanup may outlive a failed startup or service teardown.
// Never make its scratch reusable until the process has actually exited.
static SCRATCH_LEASE:OnceLock<File>=OnceLock::new();
fn verifier()->crate::Result<Arc<Verifier>>{
    use std::{os::unix::fs::MetadataExt,path::Path};
    let uid=unsafe{libc::geteuid()};
    let base=Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION).join("service/flow-service");
    for slot in 0..16{
        let root=base.join(format!("slot-{slot}"));
        let lock=crate::protected_unix::verify(&root.join("service.lock"),crate::protected_unix::Leaf::Regular{owner:uid,limit:1})?;
        let metadata=lock.metadata()?;
        if metadata.len()!=0||metadata.mode()&0o7777!=0o600{return Err("invalid flow service lease".into());}
        match fs2::FileExt::try_lock_exclusive(&lock){
            Ok(())=>match Verifier::current_agent(&root.join("scratch")){
                Ok(verifier)=>{SCRATCH_LEASE.set(lock).map_err(|_|"flow service already owns scratch")?;return Ok(Arc::new(verifier));},
                Err(super::worker::Error::Cleanup)=>continue,
                Err(_)=>return Err("flow service verifier unavailable".into()),
            },
            Err(error)if error.kind()==std::io::ErrorKind::WouldBlock=>{},
            Err(error)=>return Err(error.into()),
        }
    }
    Err("flow service scratch unavailable".into())
}

/// Must be retained in the service's startup scope. This starts authenticated
/// bounded authenticated ingress; NE activation and native qualification remain
/// installation responsibilities. Worker count never expands the held quotas.
pub struct FlowService{broker:FlowBroker,reviews:Option<super::broker::reviews::ReviewService>,workers:Vec<JoinHandle<()>>,_retirement:super::service::RetirementMonitor}
impl FlowService{
    pub fn start()->crate::Result<Self>{
        // Seal inherited descriptors before starting the first monitor thread,
        // including when this API is called outside the main service wrapper.
        super::owner::for_flow().map_err(|_|"flow service owner unavailable")?;
        let retirement=super::service::RetirementMonitor::start()?;
        let verifier=verifier()?;
        let wall=SystemTime::now().checked_add(Duration::from_secs(30)).ok_or("flow service startup expired")?;
        let deadline=IoDeadline::new(Instant::now()+Duration::from_secs(30),wall).map_err(|_|"flow service startup expired")?;
        let broker=FlowBroker::start(verifier.clone(),deadline).map_err(|_|"flow service ingress unavailable")?;
        let owner=super::owner::for_flow().map_err(|_|"flow service owner unavailable")?;
        // Installed review resources are optional until the signed native
        // capability is qualified. Their absence must preserve ordinary flows.
        let reviews=super::broker::reviews::ReviewService::start(owner,verifier,deadline).ok();
        let consumer=broker.consumer();
        let mut service=Self{broker,reviews,workers:Vec::new(),_retirement:retirement};
        for index in 0..16{
            let consumer=consumer.clone();
            service.workers.push(std::thread::Builder::new().name(format!("milvago-flow-{index}")).stack_size(512*1024).spawn(move||consumer.run())?);
        }
        if super::service::requested(){return Err("flow service retired during startup".into());}
        Ok(service)
    }
}
impl Drop for FlowService{
    fn drop(&mut self){
        super::service::request_stop();super::owner::stop_for_service();
        self.broker.stop();
        if let Some(reviews)=self.reviews.as_mut(){reviews.stop();}
        for worker in self.workers.drain(..){let _=worker.join();}
    }
}
