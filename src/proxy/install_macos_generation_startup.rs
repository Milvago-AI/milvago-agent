//! A replacement keeps the recovered quota and retired history through startup.
use super::*;

pub(in crate::proxy::policy::installation) struct Replacement<'a>{
    pending:Pending,
    current:files::discovery_quota::Recovery<'a>,
    history:files::coordinator_freeze::Journal,
    root:RootDirectory,
    pure:Box<dyn Fn()->Result<()>+'a>,
}

impl<'a> Replacement<'a>{
    pub(in crate::proxy::policy::installation) fn capture(source:&Source,global:&RootDirectory,evidence:&preparation::PreparedEvidence,
        old:files::service_launchd::Published,budget:ObservationBudget,manufacture:Option<ComponentBudget>,
        manager:Box<dyn Manager>,lock:files::network_job::Lock,
        generation:files::network_generation::PreparedGeneration<'a>,history:files::coordinator_freeze::Journal)->Result<Self>{
        source.check()?;evidence.check(source)?;lock.check_startup(&source.installation)?;
        history.check_frozen_data(&source.installation)?;generation.check(&source.installation,global)?;
        let root=source.installation.reopen()?;
        let(publication,current,pure)=generation.into_parts();
        let pending=Pending::capture_inner(source,global,evidence,old,budget,manufacture,manager,Some((lock,publication)))?;
        // Capture is read-only on this path. The original quota and history
        // must still agree after every observer used by Pending's admission.
        current.check(&root)?;history.check_frozen_data(&root)?;source.check()?;evidence.check(source)?;pure()?;
        let value=Self{pending,current,history,root,pure};value.check()?;Ok(value)
    }

    pub(in crate::proxy::policy::installation) fn check(&self)->Result<()>{
        (self.pure)()?;
        self.current.check(&self.root)?;self.history.check_frozen_data(&self.root)?;
        self.pending.check_files()?;self.current.check(&self.root)?;(self.pure)()?;self.pending.time()
    }

    // The caller closes Identity and its entry lock before invoking this.
    // Pending retains the startup lock; its own readiness worker can then
    // acquire the installation locks without publishing a second generation.
    pub(in crate::proxy::policy::installation) fn finish(self)->Result<()>{
        let Self{pending,current,history,root,pure}=self;
        let budget=pending.budget;let manufacture=pending.manufacture;
        let check=||->Result<()>{
            current.check(&root)?;history.check_frozen_data(&root)?;current.check(&root)?;
            pure()?;budget.check()?;manufacture.map_or(Ok(()),|b|b.check())
        };
        let(result,lock,epoch)=pending.finish_retaining_lock(&check);let checked=check();
        let closed=history.close().and(current.finish(&root));
        let locked=lock.check_startup(&root).and(pure()).and(budget.check());
        let epoch_checked=epoch.as_ref().map_or(Ok(()),|s|s.check_owned());
        let epoch_closed=epoch.map(files::boot_epoch::State::close).transpose().map(|_|());
        let unlocked=lock.close();let root_closed=root.close();
        result.and(checked).and(closed).and(locked).and(epoch_checked).and(epoch_closed).and(unlocked).and(root_closed).and(pure()).and(budget.check()).and(manufacture.map_or(Ok(()),|b|b.check()))
    }
}
