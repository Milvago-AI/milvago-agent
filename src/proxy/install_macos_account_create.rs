//! Create only the fixed disabled local account, before runtime publication.
//! Root journals retain both GUIDs across uncertain native create results.
use super::{Account, Record, RootDirectory, Result, files};
use serde::{Deserialize, Serialize};
use std::{fs::File, time::{Duration, Instant}};

const INTENT: &str = "service-account.intent.json";
const COMPLETE: &str = "service-account.complete.json";
const LIMIT: usize = 4096;
const BUDGET: Duration = Duration::from_secs(30);
fn refused() -> Box<dyn std::error::Error + Send + Sync> { "macOS service account requires reconciliation".into() }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request { schema: u32, uid: u32, gid: u32 }
impl Request {
    pub(super) fn uid(&self)->u32{self.uid}
    pub(super) fn matches(&self,account:Account)->bool{self.uid==account.uid&&self.gid==account.gid}
    pub(super) fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > 256 { return Err(refused()); }
        let value: Self = serde_json::from_slice(bytes).map_err(|_| refused())?;
        if value.schema != 1 || value.uid == 0 || value.gid == 0
            || value.uid > i32::MAX as u32 || value.gid > i32::MAX as u32
        { return Err(refused()); }
        Ok(value)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Presence { Empty, Group, Complete }
pub(super) trait Backend {
    // Every observation must reject foreign names, IDs, GUIDs and membership.
    fn inspect(&mut self, account: Account) -> Result<Presence>;
    fn create_group(&mut self, account: Account) -> Result<()>;
    fn create_user(&mut self, account: Account) -> Result<()>;
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    schema: u32, edition: String, machine: String, transaction: uuid::Uuid,
    uid: u32, gid: u32, user: uuid::Uuid, group: uuid::Uuid,
}
impl Intent {
    fn account(&self, request: &Request, machine: &str) -> Result<Account> {
        if self.schema != 1 || self.edition != crate::extension_update::EDITION || self.machine != machine
            || self.uid != request.uid || self.gid != request.gid || self.transaction.is_nil()
            || self.transaction == uuid::Uuid::max()
        { return Err(refused()); }
        let account = Account { uid: self.uid, gid: self.gid, user_record: self.user, group_record: self.group };
        account.validate()?;
        Ok(account)
    }
}
#[derive(Serialize)]
struct Complete { schema: u32, intent: [u8; 32] }
fn completion(intent: &Record) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&Complete { schema: 1, intent: intent.witness() })?)
}
fn machine(value: &str) -> bool {
    value.strip_prefix("macos|").and_then(crate::bootstrap::canonical_hardware_uuid)
        .is_some_and(|id| value == format!("macos|{id}"))
}
fn record(root: &RootDirectory, name: &'static str) -> Result<Option<Record>> {
    if !root.has_entry(name)? { return Ok(None); }
    let value = root.record_exact(name, LIMIT, 0o600)?;
    Ok(Some(value))
}

/// Private producer lineage, separate from the observed native account profile.
/// A legacy installation requires both new journal names to remain absent.
pub(super) struct Evidence { records: Option<[Record; 2]> }
impl Evidence {
    pub(super) fn capture(root: &RootDirectory, account: Account, machine: &str) -> Result<Self> {
        account.validate()?;
        if !root.is_private() || !self::machine(machine) { return Err(refused()); }
        let intent = record(root, INTENT)?;
        let complete = record(root, COMPLETE)?;
        let records = match (intent, complete) {
            (None, None) => None,
            (Some(intent), Some(complete)) => {
                let value: Intent = serde_json::from_slice(intent.bytes())?;
                let request = Request { schema: 1, uid: account.uid, gid: account.gid };
                if value.account(&request, machine)? != account || serde_json::to_vec(&value)? != intent.bytes()
                    || complete.bytes() != completion(&intent)?
                { return Err(refused()); }
                Some([intent, complete])
            }
            _ => return Err(refused()),
        };
        let value = Self { records }; value.check(root)?; Ok(value)
    }
    pub(super) fn witnesses(&self) -> Option<[[u8; 32]; 2]> {
        self.records.as_ref().map(|records| [records[0].witness(), records[1].witness()])
    }
    pub(super) fn check(&self, root: &RootDirectory) -> Result<()> {
        if !root.is_private() { return Err(refused()); }
        root.check()?;
        match &self.records {
            Some(records) => { for record in records { record.check_bytes(root)?; } }
            None => { if root.has_entry(INTENT)? || root.has_entry(COMPLETE)? { return Err(refused()); } }
        }
        root.check()
    }
    pub(super) fn durable(&self, root: &RootDirectory, guard: &mut impl FnMut() -> Result<()>) -> Result<()> {
        self.check(root)?;
        if let Some(records) = &self.records {
            for record in records { guard()?; record.durable(root)?; guard()?; }
        }
        self.check(root)
    }
    pub(super) fn close(self) -> Result<()> {
        let mut result = Ok(());
        if let Some(records) = self.records { for record in records { result = result.and(record.close()); } }
        result
    }
}

pub(super) struct Context {
    public: RootDirectory, private: RootDirectory, lock: File,
    intent: Option<Record>, complete: Option<Record>, machine: String, budget:super::BootstrapBudget,
}
impl Context {
    pub(super) fn load(public: RootDirectory, private: RootDirectory, machine: String, started: Instant) -> Result<Self> {
        Self::load_held(public,private,machine,super::BootstrapBudget::from_started(started,BUDGET)?,None)
    }
    pub(super) fn load_held(public: RootDirectory, private: RootDirectory, machine: String, budget:super::BootstrapBudget,held:Option<&super::files::EnrollmentLock>)->Result<Self>{
        budget.check()?;
        if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0
            || public.is_private() || !private.is_private() || !self::machine(&machine)
        { return Err(refused()); }
        public.check()?; private.check()?;
        let lock=match held{Some(lock)=>lock.duplicate(&private)?,None=>private.enrollment_lock_leased(&||{budget.check()})?};
        let intent = record(&private, INTENT)?;
        let complete = record(&private, COMPLETE)?;
        let value = Self { public, private, lock, intent, complete, machine, budget };
        value.check()?;
        Ok(value)
    }
    fn lease(&self)->Result<()>{self.budget.check()}
    fn check(&self) -> Result<()> {
        self.lease()?;
        self.public.check()?; self.private.check()?;
        self.private.check_lock("enrollment.lock", &self.lock)?;
        for name in ["runtime.json", "anchor.json", "state", "service", "service-jobs", "proxy-tls"] {
            if self.public.has_entry(name)? { return Err(refused()); }
        }
        for name in ["runtime-bootstrap.json", "root-enrollment.intent.json", "installation-preparation.intent.json"] {
            if self.private.has_entry(name)? { return Err(refused()); }
        }
        for record in [&self.intent, &self.complete].into_iter().flatten() { record.check_bytes(&self.private)?; }
        self.budget.check()?;
        Ok(())
    }
    fn guard(&self, observe: &mut impl FnMut() -> Result<String>) -> Result<()> {
        self.check()?;
        if observe()? != self.machine { return Err(refused()); }
        self.check()
    }
    fn finish(self) -> Result<()> {
        let mut result = Ok(());
        for record in [self.complete, self.intent].into_iter().flatten() { result = result.and(record.close()); }
        result = result.and(files::close(self.lock));
        result = result.and(self.private.close());
        result.and(self.public.close())
    }
}

pub(super) fn perform_retained(mut context: Context, request: &Request, mut backend: impl Backend,
    mut observe: impl FnMut() -> Result<String>) -> Result<Prepared>
{
    let budget = context.budget;
    let expected_machine = context.machine.clone();
    let result = (|| -> Result<()> {
        context.guard(&mut observe)?;
        if context.intent.is_none() {
            if context.complete.is_some() { return Err(refused()); }
            let intent = Intent { schema: 1, edition: crate::extension_update::EDITION.into(), machine: context.machine.clone(),
                transaction: uuid::Uuid::new_v4(), uid: request.uid, gid: request.gid,
                user: uuid::Uuid::new_v4(), group: uuid::Uuid::new_v4() };
            let account = intent.account(request, &context.machine)?;
            if backend.inspect(account)? != Presence::Empty { return Err(refused()); }
            context.guard(&mut observe)?;
            context.intent = Some(context.private.create_leased(INTENT, &serde_json::to_vec(&intent)?, 0o600,
                &|| context.check())?);
        }
        let intent = context.intent.as_ref().ok_or_else(refused)?;
        let value: Intent = serde_json::from_slice(intent.bytes())?;
        let account = value.account(request, &context.machine)?;
        if serde_json::to_vec(&value)? != intent.bytes() { return Err(refused()); }
        context.guard(&mut observe)?;
        intent.durable(&context.private)?;
        context.guard(&mut observe)?;
        if let Some(complete) = &context.complete {
            if complete.bytes() != completion(intent)? || backend.inspect(account)? != Presence::Complete { return Err(refused()); }
            context.guard(&mut observe)?;
            complete.durable(&context.private)?;
            return context.guard(&mut observe);
        }
        let mut present = backend.inspect(account)?;
        context.guard(&mut observe)?;
        if present == Presence::Empty {
            context.lease()?;backend.create_group(account)?;
            context.guard(&mut observe)?;
            present = backend.inspect(account)?;
            if present != Presence::Group { return Err(refused()); }
            context.guard(&mut observe)?;
        }
        if present == Presence::Group {
            context.lease()?;backend.create_user(account)?;
            context.guard(&mut observe)?;
        }
        if backend.inspect(account)? != Presence::Complete { return Err(refused()); }
        context.guard(&mut observe)?;
        let bytes = completion(context.intent.as_ref().ok_or_else(refused)?)?;
        context.complete = Some(context.private.create_leased(COMPLETE, &bytes, 0o600, &|| context.check())?);
        context.guard(&mut observe)?;
        if backend.inspect(account)? != Presence::Complete { return Err(refused()); }
        context.guard(&mut observe)
    })();
    let result=result.and_then(|_|{
        let intent=context.intent.as_ref().ok_or_else(refused)?;
        let complete=context.complete.as_ref().ok_or_else(refused)?;
        let value:Intent=serde_json::from_slice(intent.bytes())?;
        let prepared=Prepared::capture(&context.private,request,&expected_machine)?;
        if prepared.account!=value.account(request,&expected_machine)?
            ||prepared.evidence.witnesses()!=Some([intent.witness(),complete.witness()]){return Err(refused());}
        prepared.evidence.check(&context.private)?;context.guard(&mut observe)?;Ok(prepared)
    });
    let finished = context.finish();
    let observed = observe();
    let prepared=result?;finished?;budget.check()?;
    if observed? != expected_machine { return Err(refused()); }budget.check()?;
    Ok(prepared)
}
pub(super) struct Prepared{pub(super) account:Account,pub(super) evidence:Evidence}
impl Prepared{
    pub(super) fn capture(root:&RootDirectory,request:&Request,machine:&str)->Result<Self>{
        let original=record(root,INTENT)?.ok_or_else(refused)?;
        let value:Intent=serde_json::from_slice(original.bytes())?;
        let account=value.account(request,machine)?;
        let evidence=Evidence::capture(root,account,machine)?;
        if evidence.witnesses().is_none_or(|v|v[0]!=original.witness()){return Err(refused());}
        original.check_bytes(root)?;original.close()?;Ok(Self{account,evidence})
    }
}
pub(super) fn perform(context:Context,request:&Request,backend:impl Backend,observe:impl FnMut()->Result<String>)->Result<()>{
    let budget=context.budget;let prepared=perform_retained(context,request,backend,observe)?;
    prepared.evidence.close()?;
    budget.check()
}

#[cfg(target_os = "macos")]
pub(super) fn installed() -> Result<()> {
    let started = Instant::now();
    if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 { return Err(refused()); }
    let bytes = super::provision::read_input_bounded(libc::STDIN_FILENO, started + BUDGET, 256)?;
    let request = Request::parse(&bytes)?;
    let path = std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION);
    let observe = || -> Result<String> { Ok(format!("macos|{}", crate::macos::platform_uuid().ok_or_else(refused)?)) };
    let context = Context::load(RootDirectory::open(&path, false)?, RootDirectory::open(&path.join("installation"), true)?, observe()?, started)?;
    perform(context, &request, super::local_account::creation_backend(started + BUDGET)?, observe)
}

#[cfg(all(test, target_os = "linux"))]
#[path = "install_macos_account_create_tests.rs"]
mod tests;
