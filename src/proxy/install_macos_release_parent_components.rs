//! Independent global component metadata. Expected progress bytes supplement
//! the actual code/jobs/layout proofs; they cannot replace those observations.
use super::*;
use super::super::super::components as coordinator;
const CURRENT:[&str;2]=[files::components::INTENT,files::components::COMPLETE];
struct Observed{records:[Record;2],captures:files::components::Captures}
impl Observed{
    fn close(self)->Result<()>{let[a,b]=self.records;let captures=self.captures.close();captures.and(a.close()).and(b.close())}
}
pub(in crate::proxy::policy::installation) struct Components{
    scope:LayoutScope,old:files::components::Originals,next:Option<Observed>,failed:Cell<bool>,
}
pub(in crate::proxy::policy::installation) fn capture_components(source:&Source,operation:uuid::Uuid,expected:&runtime::SuccessorRequirements,
    observation:ObservationBudget,publication:runtime::PublicationBudget,guard:&impl Fn()->Result<()>)->Result<Components>{
    guard()?;let scope=LayoutScope::capture(source,operation,expected,observation,publication)?;
    let lease=||{scope.time()?;source.check()?;guard()};
    let old=files::components::Originals::capture(source,&lease)?;
    lease()?;Ok(Components{scope,old,next:None,failed:Cell::new(false)})
}
impl Components{
    fn base(&self,i:&Identity,view:&View,guard:&impl Fn()->Result<()>)->Result<()>{
        self.scope.check(i,view,guard)?;view.check_applied(i)?;
        self.old.check_applied(&i.installation)?;
        self.scope.time()?;guard()
    }
    fn dependencies<O:code::Observation>(&self,i:&Identity,view:&View,code:&code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,
        users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<()>{
        self.base(i,view,guard)?;code.check(view,guard)?;jobs.check(view,guard)?;layouts.check(i,view,users,guard)?;self.base(i,view,guard)
    }
    pub(in crate::proxy::policy::installation) fn observe<O:code::Observation>(&mut self,i:&Identity,view:&View,code:&mut code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,
        users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.replace(true)||self.next.is_some()||view.components_started.replace(true){return Err(refused());}
        self.dependencies(i,view,code,jobs,layouts,users,guard)?;code.revalidate(view,guard)?;
        let pulse=||self.base(i,view,guard);let mut captures=files::components::Captures::new();let mut records=Vec::new();
        let result:Result<()>=(||{
            for &step in coordinator::prepared_steps(){captures.capture_parent(i,step,&pulse)?;}
            let bytes=coordinator::prospective_record_data(i,self.scope.operation,&view.expected,&captures,&pulse)?;
            for(index,name)in CURRENT.into_iter().enumerate(){
                pulse()?;let record=i.installation.record_exact(name,16384,0o600)?;records.push(record);
                if records[index].bytes()!=bytes[index]{return Err(refused());}
            }
            self.dependencies(i,view,code,jobs,layouts,users,guard)?;code.revalidate(view,guard)?;pulse()
        })();
        if let Err(error)=result{
            let mut closed=captures.close();for record in records{closed=closed.and(record.close());}
            return Err::<(),_>(error).and(closed);
        }
        let records:[Record;2]=records.try_into().map_err(|_|refused())?;
        self.next=Some(Observed{records,captures});self.failed.set(false);self.check(i,view,code,jobs,layouts,users,guard)
    }
    pub(in crate::proxy::policy::installation) fn check<O:code::Observation>(&self,i:&Identity,view:&View,code:&code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,
        users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<()>{
        if self.failed.get(){return Err(refused());}
        let result=(||{
            let next=self.next.as_ref().ok_or_else(refused)?;self.dependencies(i,view,code,jobs,layouts,users,guard)?;
            let pulse=||self.base(i,view,guard);let bytes=coordinator::prospective_record_data(i,self.scope.operation,&view.expected,&next.captures,&pulse)?;
            for(index,record)in next.records.iter().enumerate(){record.check_bytes(&i.installation)?;if record.bytes()!=bytes[index]{return Err(refused());}}
            self.dependencies(i,view,code,jobs,layouts,users,guard)
        })();if result.is_err(){self.failed.set(true);}result
    }
    pub(in crate::proxy::policy::installation) fn witness<O:code::Observation>(&self,i:&Identity,view:&View,code:&code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,
        users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<[u8;32]>{
        self.check(i,view,code,jobs,layouts,users,guard)?;
        let next=self.next.as_ref().ok_or_else(refused)?;let values=next.records.each_ref().map(Record::witness);
        let value=super::super::super::super::digest(b"milvago.macos.release-parent-components.v1",&[self.scope.operation.as_bytes(),&self.scope.previous,&self.scope.current,&values[0],&values[1]]);
        self.check(i,view,code,jobs,layouts,users,guard)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn close<O:code::Observation>(mut self,i:&Identity,view:&View,code:&code::Retained<'_,O>,jobs:&Jobs<'_>,layouts:&Layouts,
        users:&impl Fn(u32)->Result<crate::proxy::review_user::Identity>,guard:&impl Fn()->Result<()>)->Result<()>{
        let checked=self.check(i,view,code,jobs,layouts,users,guard);
        let closed=self.next.take().map(Observed::close).transpose().map(|_|());
        let after=self.dependencies(i,view,code,jobs,layouts,users,guard);
        checked.and(closed).and(after).and(self.scope.time()).and(view.check_applied(i)).and(guard())
    }
}
