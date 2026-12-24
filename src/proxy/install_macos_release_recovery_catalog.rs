//! Reconstruct current service/Review layouts and component completion under
//! the same recovery/code/prepared observations. No startup or rollback permit.
use super::*;
#[path="install_macos_release_recovery_service.rs"]
mod service;
pub(in crate::proxy::policy::installation) use service::{Ready,Publications,FinalMetadata,Decided};
type User=crate::proxy::review_user::Identity;
pub(in crate::proxy::policy::installation) struct Catalog<'p,'a>{
    prepared:&'p Prepared<'a>,data:runtime::RecoveryLayoutData,profiles:files::review_profiles::Inventory,
    rows:Vec<(files::service_layout::ParentLayout,Option<User>)>,components:Option<files::components::Recovery>,failed:Cell<bool>,service_started:Cell<bool>,
}
fn layout_source(i:&Identity,release:[u8;32],runtime:&[u8],user:&Option<User>)->[u8;32]{
    match user{
        None=>super::super::super::super::digest(b"milvago.macos.service-layout-source.v1",&[runtime,i.provision_record.bytes(),i.state_record.bytes(),i.account.user_record.as_bytes(),i.account.group_record.as_bytes(),i.machine.as_bytes()]),
        Some(user)=>super::super::super::super::digest(b"milvago.macos.review-layout-source.v2",&[&release,runtime,i.provision_record.bytes(),i.state_record.bytes(),i.account.user_record.as_bytes(),i.account.group_record.as_bytes(),i.machine.as_bytes(),&user.digest()]),
    }
}
impl<'p,'a> Catalog<'p,'a>{
    pub(in crate::proxy::policy::installation) fn open<O:code::Observation>(prepared:&'p Prepared<'a>,code:&mut code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<Self>{
        let data=prepared.begin_catalog(code,guard)?;let i=prepared.context.identity();let pulse=||prepared.lease(code,guard);
        let profiles=files::review_profiles::Inventory::capture(&i.public,&i.installation,i.account.uid,&pulse)?;
        let mut targets=vec![None];for uid in profiles.uids(){pulse()?;let user=users(uid)?;if user.uid()!=uid{return Err(refused());}targets.push(Some(user));}
        let mut rows=Vec::new();
        for target in targets{
            prepared.check(code,guard)?;pulse()?;profiles.check(&i.public,&i.installation,&pulse)?;Self::user(&target,users)?;
            let(kind,uid,gid,identity)=target.as_ref().map_or((crate::proxy::service_layout::Kind::Service,i.account.uid,i.account.gid,None),|u|(crate::proxy::service_layout::Kind::Review,u.uid(),u.gid(),Some(u.digest())));
            let sources=[layout_source(i,data.pair.0,&data.runtimes[0],&target),layout_source(i,data.pair.1,&data.runtimes[1],&target)];
            let row=files::service_layout::ParentLayout::recover(&i.public,&i.installation,kind,uid,gid,identity,sources,&data.previous_release,data.pins,i.operation(),&pulse,&pulse)?;
            Self::user(&target,users)?;rows.push((row,target));pulse()?;prepared.check(code,guard)?;
        }
        let mut value=Self{prepared,data,profiles,rows,components:None,failed:Cell::new(false),service_started:Cell::new(false)};
        let observed=(||{
            value.layouts(code,users,guard)?;value.components=Some(files::components::Recovery::open(i,value.data.operation,&||prepared.lease(code,guard))?);
            prepared.context.revalidate(code,guard)?;value.check(code,users,guard)
        })();
        match observed{Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close(code,users,guard)).and_then(|_|Err(refused()))}
    }
    fn user(target:&Option<User>,users:&impl Fn(u32)->Result<User>)->Result<()>{if let Some(user)=target{if users(user.uid())?!=*user{return Err(refused());}}Ok(())}
    fn latch<T>(&self,result:Result<T>)->Result<T>{if result.is_err(){self.failed.set(true);}result}
    fn layouts<O:code::Observation>(&self,code:&code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.get(){return Err(refused());}self.prepared.check(code,guard)?;let i=self.prepared.context.identity();let pulse=||self.prepared.lease(code,guard);
        self.profiles.check(&i.public,&i.installation,&pulse)?;
        for(row,user)in &self.rows{Self::user(user,users)?;row.check(&i.public,&i.installation,&pulse,&pulse)?;Self::user(user,users)?;}
        self.profiles.check(&i.public,&i.installation,&pulse)?;self.prepared.check(code,guard)
    }
    pub(in crate::proxy::policy::installation) fn check<O:code::Observation>(&self,code:&code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<()>{
        let result=(||{self.layouts(code,users,guard)?;self.components.as_ref().ok_or_else(refused)?.check(self.prepared.context.identity(),self.data.operation,&||self.prepared.lease(code,guard))?;self.layouts(code,users,guard)})();self.latch(result)
    }
    pub(in crate::proxy::policy::installation) fn witnesses<O:code::Observation>(&self,code:&mut code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<[[u8;32];2]>{
        let result=(||{
            self.check(code,users,guard)?;self.prepared.context.revalidate(code,guard)?;let i=self.prepared.context.identity();let pulse=||self.prepared.lease(code,guard);let mut values=Vec::new();
            for(row,user)in &self.rows{Self::user(user,users)?;values.extend_from_slice(&row.witness(&i.public,&i.installation,&pulse,&pulse)?);Self::user(user,users)?;}
            let layouts=super::super::super::super::digest(b"milvago.macos.release-parent-layouts.v1",&[self.data.operation.as_bytes(),&self.data.pair.0,&self.data.pair.1,&values]);
            let components=self.components.as_ref().ok_or_else(refused)?.witness(i,self.data.operation,self.data.pair,&pulse)?;
            self.prepared.context.revalidate(code,guard)?;self.check(code,users,guard)?;Ok([layouts,components])
        })();self.latch(result)
    }
    pub(in crate::proxy::policy::installation) fn close<O:code::Observation>(mut self,code:&mut code::Recovered<'_,O>,users:&impl Fn(u32)->Result<User>,guard:&impl Fn()->Result<()>)->Result<()>{
        let checked=self.check(code,users,guard).and_then(|_|self.prepared.context.revalidate(code,guard));
        let closed=self.components.take().map(|value|value.close(self.prepared.context.identity(),self.data.operation,&||self.prepared.lease(code,guard))).transpose().map(|_|());
        checked.and(closed).and(self.layouts(code,users,guard)).and(self.prepared.context.revalidate(code,guard))
    }
}
