//! Current-boot administrative GUI request. Historical ACKs remain historical.
use super::*;
use crate::proxy::service_jobs::Bundle;
fn denied()->Box<dyn std::error::Error+Send+Sync>{"macOS Provider retirement request requires reconciliation".into()}
struct Context {
    preparation:Option<preparation::RetirementEvidence>,origin:files::service_launchd::Origin,
    archive:retirement::Completed,bundle:Bundle,budget:BootstrapBudget,boot:uuid::Uuid,
}
impl Context {
    fn capture(identity:&Identity,global:&RootDirectory,budget:BootstrapBudget,manager:&impl retirement::Manager)->Result<Self>{
        budget.check()?;identity.check()?;
        let pins=crate::proxy::runtime::read_client(identity.public.directory())?;let(team,_,_)=pins.agent().worker_parts();
        let bundle=Bundle::new(pins.digest(),team,identity.account.uid,identity.account.gid)?;
        let preparation=preparation::RetirementEvidence::capture(identity)?;
        let origin=files::service_launchd::reopen_origin(&identity.public,&identity.installation,global,service_launchd::stamp(identity),
            preparation.as_ref().map_or([0;32],preparation::RetirementEvidence::witness),&bundle)?;
        let archive=retirement::Completed::capture(identity,origin.witnesses())?;
        let boot=manager.boot_session()?;if boot.is_nil()||boot==uuid::Uuid::max(){return Err(denied());}
        let value=Self{preparation,origin,archive,bundle,budget,boot};value.pure(identity,global)?;Ok(value)
    }
    fn pure(&self,identity:&Identity,global:&RootDirectory)->Result<()> {
        self.budget.check()?;identity.check()?;
        identity.runtime_record.check_bytes(&identity.public)?;identity.provision_record.check_bytes(&identity.installation)?;
        identity.key_record.check_bytes(&identity.registration)?;identity.state_record.check_bytes(&identity.registration)?;
        if let Some(value)=&self.preparation{value.check(identity)?;}
        self.origin.check(&identity.public,&identity.installation,global,&self.bundle)?;
        self.archive.check(identity)?;self.budget.check()
    }
    fn check(&self,identity:&Identity,global:&RootDirectory,observe:&mut impl FnMut()->Result<(Account,String)>,manager:&impl retirement::Manager)->Result<()> {
        self.pure(identity,global)?;
        if observe()? !=(identity.account,identity.machine.clone())||manager.boot_session()?!=self.boot{return Err(denied());}
        self.pure(identity,global)
    }
    fn durable(&self,identity:&Identity,global:&RootDirectory)->Result<()> {
        let lease=||self.pure(identity,global);
        self.origin.durable(&identity.public,&identity.installation,&lease)?;
        self.archive.durable(identity,&lease)?;lease()
    }
    fn close(self)->Result<()> {
        self.origin.close().and(self.archive.close()).and(self.preparation.map(preparation::RetirementEvidence::close).transpose().map(|_|()))
    }
}
pub(super) struct CurrentRequest{context:Context,published:files::provider_retirement::Published}
impl CurrentRequest{
    pub(super) fn publication_witnesses(&self)->[[u8;32];2]{self.context.origin.witnesses()}
    pub(super) fn preparation_witness(&self)->Result<[u8;32]>{self.context.preparation.as_ref().map(preparation::RetirementEvidence::witness).ok_or_else(denied)}
    pub(super) fn check_detached(&self,public:&RootDirectory,installation:&RootDirectory,global:&RootDirectory)->Result<()>{
        self.context.budget.check()?;
        if let Some(preparation)=&self.context.preparation{preparation.check_detached(public,installation)?;}
        self.context.origin.check(public,installation,global,&self.context.bundle)?;
        self.context.archive.check_detached(public,installation)?;
        self.published.check(public,&self.context.archive,self.context.boot)?;
        self.context.budget.check()
    }
    pub(super) fn capture(identity:&Identity,global:&RootDirectory,budget:BootstrapBudget,manager:&impl retirement::Manager)->Result<Self>{
        let context=Context::capture(identity,global,budget,manager)?;
        let published=files::provider_retirement::current(&identity.public,&context.archive,context.boot)?;
        let value=Self{context,published};value.check(identity,global)?;Ok(value)
    }
    pub(super) fn check(&self,identity:&Identity,global:&RootDirectory)->Result<()>{
        self.context.pure(identity,global)?;
        self.published.check(&identity.public,&self.context.archive,self.context.boot)?;
        self.context.pure(identity,global)
    }
    pub(super) fn close(self)->Result<()>{self.published.close().and(self.context.close())}
}
pub(super) fn perform_retained(identity:&Identity,global:&RootDirectory,budget:BootstrapBudget,
    mut observe:impl FnMut()->Result<(Account,String)>,manager:&impl retirement::Manager)->Result<()> {
    let result=(||->Result<()>{
        let context=Context::capture(identity,global,budget,manager)?;
        let phase=(||->Result<()>{
            context.check(identity,global,&mut observe,manager)?;
            context.durable(&identity,&global)?;context.check(identity,global,&mut observe,manager)?;
            let published=files::provider_retirement::publish(&identity.public,&context.archive,context.boot,
                ||context.check(identity,global,&mut observe,manager),&||context.pure(&identity,&global))?;
            let phase=(||->Result<()>{
                context.check(identity,global,&mut observe,manager)?;
                published.check(&identity.public,&context.archive,context.boot)?;
                published.durable(&identity.public,&context.archive,context.boot,&||context.pure(&identity,&global))?;
                context.check(identity,global,&mut observe,manager)?;
                published.check(&identity.public,&context.archive,context.boot)?;
                let lifecycle_context=network_lifecycle::Context::capture(&identity)?;
                let fence=files::network_lifecycle::fence_for_boot(&identity.installation,&identity._enrollment_lock,
                    lifecycle_context,context.boot,&||{
                        context.pure(&identity,&global)?;
                        published.check(&identity.public,&context.archive,context.boot)?;
                        context.budget.check()
                    })?;
                let result=(||->Result<()>{
                    context.check(identity,global,&mut observe,manager)?;
                    published.check(&identity.public,&context.archive,context.boot)?;
                    fence.check(&identity.installation,&identity._enrollment_lock,lifecycle_context)?;
                    context.pure(&identity,&global)?;
                    #[cfg(test)] files::fault(files::Fault::ProviderRequestAck)?;
                    Ok(())
                })();
                result.and(fence.close())
            })();
            phase.and(published.close())
        })();
        phase.and(context.pure(&identity,&global)).and(context.close())
    })();
    result.and(identity.check()).and(identity.operation().check()).and(budget.check()).map_err(|_|denied())
}
pub(super) fn perform(identity:Identity,global:RootDirectory,budget:BootstrapBudget,
    observe:impl FnMut()->Result<(Account,String)>,manager:impl retirement::Manager)->Result<()> {
    let result=perform_retained(&identity,&global,budget,observe,&manager);
    result.and(global.close()).and(identity.finish()).and(budget.check()).map_err(|_|denied())
}
#[cfg(target_os="macos")]
pub(super) fn installed()->Result<()> {
    let budget=BootstrapBudget::capture(std::time::Duration::from_secs(30))?;
    let result=(||->Result<()>{
        if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(denied());}
        let path=std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
        let public=RootDirectory::open(&path,false)?;let uid=crate::proxy::runtime::read_client(public.directory())?.service_uid();
        #[cfg_attr(target_os = "macos", allow(unused_mut))]
        let mut observe=||->Result<(Account,String)>{budget.check()?;let account=Account::installed(uid)?;
            let machine=format!("macos|{}",crate::macos::platform_uuid().ok_or_else(denied)?);budget.check()?;Ok((account,machine))};
        let(account,machine)=observe()?;
        let identity=Identity::load_inner(public,RootDirectory::open(&path.join("installation"),true)?,RootDirectory::open(&path.join("installation/registration"),true)?,account,machine,None,Some(budget))?;
        perform(identity,RootDirectory::open(std::path::Path::new(crate::proxy::service_launchd::DIRECTORY),false)?,budget,observe,retirement::Native)
    })();result.map_err(|_|denied())
}
