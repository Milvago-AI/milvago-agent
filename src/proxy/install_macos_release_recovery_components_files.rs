//! Current completion and all thirteen actual fixed component records. Old
//! optional records are retained for identity/preservation only, NOT authenticated
//! rollback evidence. No producer, service or activation capability is exposed.
use super::*;
pub(in crate::proxy::policy::installation) struct Captured{
    current:Vec<Record>,old:Vec<Record>,captures:Captures,started:super::super::super::BootstrapBudget,
}
impl Captured{
    fn namespace(i:&Identity)->Result<()>{
        i.check()?;for name in replacement::NEXT{if i.installation.has_entry(name)?{return Err(refused());}}
        let present=replacement::ORIGINAL.map(|n|i.installation.has_entry(n)).into_iter().collect::<Result<Vec<_>>>()?;
        if present[0]!=present[1]{return Err(refused());}Ok(())
    }
    pub(in crate::proxy::policy::installation) fn open(i:&Identity,operation:uuid::Uuid,guard:&dyn Fn()->Result<()>)->Result<Self>{
        guard()?;Self::namespace(i)?;
        let mut value=Self{current:Vec::new(),old:Vec::new(),captures:Captures::new(),started:i.operation()};
        let result=(||{
            if i.installation.has_entry(replacement::ORIGINAL[0])?{for name in replacement::ORIGINAL{guard()?;value.old.push(i.installation.record_exact(name,16384,0o600)?);}}
            for &step in coordinator::prepared_steps(){value.captures.capture_data(i,step,guard)?;}
            for name in [INTENT,COMPLETE]{guard()?;value.current.push(i.installation.record_exact(name,16384,0o600)?);}
            value.check(i,operation,guard)
        })();
        match result{Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close(i,operation,guard)).and_then(|_|Err(refused()))}
    }
    pub(in crate::proxy::policy::installation) fn check(&self,i:&Identity,operation:uuid::Uuid,guard:&dyn Fn()->Result<()>)->Result<()>{
        self.started.check()?;guard()?;Self::namespace(i)?;
        if self.current.len()!=2||!matches!(self.old.len(),0|2)||i.installation.has_entry(replacement::ORIGINAL[0])?!=!self.old.is_empty(){return Err(refused());}
        for r in self.current.iter().chain(&self.old){r.check_bytes(&i.installation)?;}
        let expected=coordinator::current_prepared_record_data(i,operation,&self.captures,guard)?;
        if self.current.iter().zip(expected).any(|(r,bytes)|r.bytes()!=bytes){return Err(refused());}
        for r in self.current.iter().chain(&self.old){r.check_bytes(&i.installation)?;}
        Self::namespace(i)?;guard()?;self.started.check()
    }
    pub(in crate::proxy::policy::installation) fn witness(&self,i:&Identity,operation:uuid::Uuid,pair:([u8;32],[u8;32]),guard:&dyn Fn()->Result<()>)->Result<[u8;32]>{
        self.check(i,operation,guard)?;
        let value=super::super::super::super::digest(b"milvago.macos.release-parent-components.v1",&[operation.as_bytes(),&pair.0,&pair.1,&self.current[0].witness(),&self.current[1].witness()]);
        self.check(i,operation,guard)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn close(self,i:&Identity,operation:uuid::Uuid,guard:&dyn Fn()->Result<()>)->Result<()>{
        let checked=self.check(i,operation,guard);let mut closed=self.captures.close();
        for record in self.current.into_iter().chain(self.old){closed=closed.and(record.close());}
        checked.and(closed).and(i.check()).and(guard()).and(self.started.check())
    }
}
