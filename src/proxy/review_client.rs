//! One helper process owns one exact installed review. No caller-selected peer,
//! wire document, request identifier or renewed clock can construct this object.
use super::{mach::{self,native::handoff::{Decision,Destination,Request}},transport::IoDeadline};
use std::{fs::File,sync::{Arc,OnceLock,atomic::{AtomicBool,Ordering}},time::{Duration,Instant,SystemTime}};

static ATTEMPTED:AtomicBool=AtomicBool::new(false);
// Retain the lease until process exit: a verifier cleanup thread may outlive a
// failed connection. Releasing it on that error would share its scratch slot.
static LEASE:OnceLock<File>=OnceLock::new();
// The process owns the UI lease until actual exit, including verifier cleanup
// and the final outcome view. A restarted launcher cannot overlap that window.
static UI_LEASE:OnceLock<File>=OnceLock::new();

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum ReviewOutcome{DecisionReceived,Cancelled,Unavailable,Unconfirmed}

pub struct ReviewSession{decision:Decision}
impl ReviewSession{
    pub fn connect()->Result<Self,ReviewOutcome>{
        let wall=SystemTime::now().checked_add(Duration::from_secs(30)).ok_or(ReviewOutcome::Unavailable)?;
        let deadline=IoDeadline::new(Instant::now()+Duration::from_secs(30),wall).map_err(|_|ReviewOutcome::Unavailable)?;
        if ATTEMPTED.swap(true,Ordering::AcqRel){return Err(ReviewOutcome::Unavailable);}
        let connect=||{
            let uid=unsafe{libc::geteuid()};
            if uid==0||uid==u32::MAX||uid!=unsafe{libc::getuid()}{return Err(());}
            // NSS/OpenDirectory may initialize framework workers. Establish
            // the single-thread subprocess policy before entering either API.
            crate::child_process::initialize().map_err(|_|())?;
            let pins=super::runtime::installed_for_client().map_err(|_|())?;
            super::review_layout::installed(pins).map_err(|_|())?;
            deadline.remaining().map_err(|_|())?;
            let base=super::review_layout::path(uid);
            let ui_lock=crate::protected_unix::verify(&base.join("ui.lock"),crate::protected_unix::Leaf::Regular{owner:uid,limit:1}).map_err(|_|())?;
            use std::os::unix::fs::MetadataExt;
            let metadata=ui_lock.metadata().map_err(|_|())?;
            if metadata.len()!=0||metadata.mode()&0o7777!=0o600{return Err(());}
            fs2::FileExt::try_lock_exclusive(&ui_lock).map_err(|_|())?;
            UI_LEASE.set(ui_lock).map_err(|_|())?;
            if uid==pins.service_uid(){return Err(());}
            let destination=Destination::lookup(deadline).map_err(|_|())?;
            let mut selected=None;
            for slot in 0..16{
                let root=base.join(format!("slot-{slot}"));
                let lock=crate::protected_unix::verify(&root.join("review.lock"),crate::protected_unix::Leaf::Regular{owner:uid,limit:1}).map_err(|_|())?;
                let metadata=lock.metadata().map_err(|_|())?;
                if metadata.len()!=0||metadata.mode()&0o7777!=0o600{return Err(());}
                match fs2::FileExt::try_lock_exclusive(&lock){
                    Ok(())=>match super::worker::Verifier::current_agent(&root.join("scratch")){
                        Ok(verifier)=>{selected=Some((lock,verifier));break;},
                        // Never repair a stale job or reuse its nonempty scratch.
                        // Other protected slots remain available to this user.
                        Err(super::worker::Error::Cleanup)=>continue,
                        Err(_)=>return Err(()),
                    },
                    Err(error) if error.kind()==std::io::ErrorKind::WouldBlock=>{},
                    Err(_)=>return Err(()),
                }
            }
            let(lock,verifier)=selected.ok_or(())?;
            LEASE.set(lock).map_err(|_|())?;
            let verifier=Arc::new(verifier);
            let connection=super::private_ipc::connect(deadline,verifier).map_err(|_|())?;
            let view=super::review::View::read(connection).map_err(|_|())?;
            let decision=Request::send(destination,view).and_then(Request::receive).map_err(|_|())?;
            Ok(Self{decision})
        };
        connect().map_err(|()|ReviewOutcome::Unavailable)
    }
    pub fn host(&self)->&str{self.decision.display().host()}
    pub fn reason(&self)->&str{self.decision.display().reason()}
    pub fn transformed(&self)->bool{self.decision.display().transformed()}
    pub fn texts(&self)->&[String]{self.decision.display().texts()}
    pub fn deadline(&self)->IoDeadline{self.decision.deadline()}
    pub fn remaining(&self)->Option<Duration>{self.decision.remaining()}
    /// Consumes the exact window's decision. DecisionReceived acknowledges the
    /// service decision only; it never claims transmission to a provider.
    pub fn respond(self,approve:bool)->ReviewOutcome{
        let choice=if approve{mach::Choice::Approve}else{mach::Choice::Decline};
        match self.decision.respond(choice){
            Ok(()) if approve=>ReviewOutcome::DecisionReceived,
            Ok(())=>ReviewOutcome::Cancelled,
            Err(mach::Error::ReceiptUnconfirmed|mach::Error::QueuedAfterDeadline|mach::Error::OwnershipAmbiguous(_))=>ReviewOutcome::Unconfirmed,
            Err(_)=>ReviewOutcome::Unavailable,
        }
    }
}
