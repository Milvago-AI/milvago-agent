//! Compose initial bootstrap and enrolled finalization under one retained transaction.
use super::*;
use serde::Deserialize;

const LIMIT:usize=2*1024*1024;
fn denied()->Box<dyn std::error::Error+Send+Sync>{"macOS complete installation requires reconciliation".into()}
struct Secret(Zeroizing<String>);
impl<'de> Deserialize<'de> for Secret{
    fn deserialize<D:serde::Deserializer<'de>>(input:D)->std::result::Result<Self,D::Error>{
        String::deserialize(input).map(|value|Self(Zeroizing::new(value)))
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire{schema:u32,bootstrap_request:Secret,preparation_request:String}
struct Request{bootstrap:bootstrap::Request,preparation:String}
impl Request{
    fn parse(bytes:&[u8])->Result<Self>{
        let result=(||->Result<Self>{
            if bytes.is_empty()||bytes.len()>LIMIT{return Err(denied());}
            let wire:Wire=serde_json::from_slice(bytes)?;
            if wire.schema!=1||wire.bootstrap_request.0.len()>65536{return Err(denied());}
            let bootstrap=bootstrap::Request::parse(wire.bootstrap_request.0.as_bytes())?;
            preparation::validate_request(wire.preparation_request.as_bytes())?;
            Ok(Self{bootstrap,preparation:wire.preparation_request})
        })();result.map_err(|_|denied())
    }
}
pub(super) fn perform(parent:RootDirectory,bytes:&[u8],budget:BootstrapBudget,host:impl bootstrap::Host,
    finish:impl FnOnce(&Source,&[u8],&mut dyn FnMut()->Result<(Account,String)>)->Result<flow::Completed>)->Result<()>{
    let result=(||->Result<()>{budget.check()?;let request=Request::parse(bytes)?;run(parent,&request,budget,host,finish)})();
    result.map_err(|error|crate::proxy::install_operation::initial::redact(error,denied))
}
fn run(parent:RootDirectory,request:&Request,budget:BootstrapBudget,host:impl bootstrap::Host,
    finish:impl FnOnce(&Source,&[u8],&mut dyn FnMut()->Result<(Account,String)>)->Result<flow::Completed>)->Result<()>{
    budget.check()?;
    bootstrap::install(parent,&request.bootstrap,budget,host,|source,observe|finish(source,request.preparation.as_bytes(),observe))
}
#[cfg(target_os="macos")]
pub(super) fn installed()->Result<()>{
    let budget=BootstrapBudget::first_setup()?;
    let result=(||->Result<()>{
        if unsafe{libc::getuid()}!=0||unsafe{libc::geteuid()}!=0{return Err(denied());}
        let bytes=provision::read_input_bounded(libc::STDIN_FILENO,budget.deadline,LIMIT)?;
        // Parse before native directory preparation; malformed input must not
        // create directories, account records or enrollment secrets.
        let request=Request::parse(&bytes)?;budget.check()?;
        let package=package::Package::installed()?;budget.check()?;
        let mut package_budget=None;
        let result=run(RootDirectory::open(std::path::Path::new("/Library/Application Support"),false)?,&request,budget,
            bootstrap::native(budget.deadline)?,|source,input,observe|{
                let (completed,retained)=package::installed(source,&package,observe,|guard|flow::installed_retained(source,input,guard))?;
                package_budget=Some(retained);Ok(completed)
            });
        // A cleanup error or an elapsed budget takes precedence over a diagnostic.
        let closed=package.close();
        closed.and(package_budget.map_or(Ok(()),|retained|retained.check())).and(budget.check()).and(result)
    })();result.map_err(|error|crate::proxy::install_operation::initial::redact(error,denied))
}
