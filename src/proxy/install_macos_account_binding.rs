//! Retain the existing installation authority while a Root installer uses its
//! service account. Numeric IDs alone cannot detect a recreated directory record.
use super::{Account, Anchor, Binding, Result, Source, refused};
use std::cell::Cell;

/// Read-only account binding for a fresh, bounded Root installation worker.
///
/// The caller owns process supervision and must check this binding around each
/// installation effect, then finish it. Returned numeric IDs are metadata, not
/// a transferable authorization. This object exposes no enrollment credentials.
#[must_use = "retain and check the account binding until the installation operation finishes"]
pub struct InstalledServiceAccount {
    source: Source,
    anchor: Anchor,
    failed: Cell<bool>,
}

/// Public enrollment metadata copied from the retained, validated installation.
/// It contains no bootstrap token, credential or store key, and grants no authority
/// after its originating account binding has been released.
pub struct InstalledEnrollment {
    profile: uuid::Uuid,
    installation: uuid::Uuid,
    device: uuid::Uuid,
    origin: String,
    organization_anchor: String,
    signing_team: String,
}
impl InstalledEnrollment {
    pub fn profile_id(&self)->uuid::Uuid{self.profile}
    pub fn installation_id(&self)->uuid::Uuid{self.installation}
    pub fn device_id(&self)->uuid::Uuid{self.device}
    pub fn origin(&self)->&str{&self.origin}
    pub fn organization_anchor(&self)->&str{&self.organization_anchor}
    pub fn signing_team(&self)->&str{&self.signing_team}
}

impl InstalledServiceAccount {
    #[cfg(all(target_os = "macos", feature = "hybrid-channel"))]
    pub(crate) fn check_browser_registration(&self, state: &crate::State) -> Result<()> {
        self.check()?;
        crate::browser_broker::macos::matches_registration(state, &self.source.state.0)
    }

    /// Bootstrap one already published Root job while retaining this installation.
    /// The caller must authorize its exact job bytes and keep its artifact/config
    /// guard live. This only transports a bounded launchctl request; readiness,
    /// consent, release approval and lifecycle reconciliation remain with the caller.
    #[cfg(target_os="macos")]
    pub fn bootstrap_job(&self,label:&str,expected:&[u8],guard:&dyn Fn()->Result<()>)->Result<()>{
        self.job_with(std::path::Path::new("/Library/LaunchDaemons"),label,expected,
            ||Self::observe(self.source.account.uid),guard,
            |path,lease|super::super::super::install_operation::bootstrap_component_job(path,lease))
    }

    /// Observe system authorization for the same protected, published job.
    /// Enabled is registration metadata, never a process/readiness attestation.
    #[cfg(target_os="macos")]
    pub fn job_status(&self,label:&str,expected:&[u8],guard:&dyn Fn()->Result<()>)->Result<i32>{
        self.job_with(std::path::Path::new("/Library/LaunchDaemons"),label,expected,
            ||Self::observe(self.source.account.uid),guard,
            |path,_|milvago_macos_artifact_identity::legacy_service_status(path).map_err(|_|refused()))
    }

    pub(super) fn job_with<T>(&self,directory:&std::path::Path,label:&str,expected:&[u8],
        observe:impl Fn()->Result<(Account,String)>,guard:&dyn Fn()->Result<()>,
        action:impl FnOnce(&std::path::Path,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
        let result=(||{
            self.check_with(&observe)?;
            let path=component_job_path(directory,label)?;
            if expected.is_empty()||expected.len()>16384{return Err(refused());}
            let document=crate::installed_input::RootDocument::read(&path,16384)?;
            if document.bytes()!=expected{return Err(refused());}
            let lease=||{self.check_with(&observe)?;document.check()?;guard()?;self.check_with(&observe)};
            lease()?;let value=action(&path,&lease)?;lease()?;Ok(value)
        })();
        if result.is_err(){self.failed.set(true);}result
    }

    #[cfg(target_os="macos")]
    pub fn installed() -> Result<Self> {
        use super::{BootstrapBudget, Identity, RootDirectory, retirement};
        let budget = BootstrapBudget::capture(std::time::Duration::from_secs(30))?;
        Self::root()?;
        let path = std::path::Path::new("/Library/Application Support/Milvago")
            .join(crate::extension_update::EDITION);
        let public = RootDirectory::open(&path, false)?;
        let expected = super::super::super::runtime::read_client(public.directory())?.service_uid();
        let (account, machine) = Self::observe(expected)?;
        budget.check()?;
        retirement::require_active_path()?;
        let identity = Identity::load_inner(public,
            RootDirectory::open(&path.join("installation"), true)?,
            RootDirectory::open(&path.join("installation/registration"), true)?,
            account, machine, None, Some(budget))?;
        Self::capture(Source::from_identity(identity)?, || Self::observe(expected))
    }

    #[cfg(target_os="macos")]
    fn root() -> Result<()> {
        if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0
            || unsafe { libc::getgid() } != 0 || unsafe { libc::getegid() } != 0 {
            return Err(refused());
        }
        Ok(())
    }

    #[cfg(target_os="macos")]
    fn observe(expected: u32) -> Result<(Account, String)> {
        Self::root()?;
        let account = Account::installed(expected)?;
        let machine = format!("macos|{}", crate::macos::platform_uuid().ok_or_else(refused)?);
        Ok((account, machine))
    }

    #[cfg(target_os="macos")]
    pub fn uid_gid(&self) -> Result<(u32, u32)> {
        self.uid_gid_with(|| Self::observe(self.source.account.uid))
    }

    /// Stable installation/account metadata for a component's private journal.
    /// It grants no authority after this retained binding has been released.
    #[cfg(target_os="macos")]
    pub fn binding_id(&self) -> Result<[u8; 32]> {
        self.binding_id_with(|| Self::observe(self.source.account.uid))
    }

    /// Match the measured app against the runtime authorized by this installation.
    /// Always keep the native signature and account checks around placement.
    #[cfg(target_os = "macos")]
    pub fn check_collector(&self, source: &str, digest: &str) -> Result<()> {
        self.check()?;
        if let Err(error) = self.source.runtime_binding.check_collector(source, digest) {
            self.failed.set(true);
            return Err(error);
        }
        self.check()
    }

    #[cfg(target_os="macos")]
    pub fn enrollment(&self)->Result<InstalledEnrollment>{
        self.enrollment_with(|| Self::observe(self.source.account.uid))
    }

    #[cfg(target_os="macos")]
    pub fn check(&self) -> Result<()> {
        self.check_with(|| Self::observe(self.source.account.uid))
    }

    #[cfg(target_os="macos")]
    pub fn finish(self) -> Result<()> {
        let expected = self.source.account.uid;
        self.finish_with(|| Self::observe(expected))
    }

    pub(super) fn capture(source: Source, observe: impl FnMut() -> Result<(Account, String)>) -> Result<Self> {
        let anchor = match Anchor::capture(&source) {
            Ok(anchor) => anchor,
            Err(error) => { source.finish()?; return Err(error); }
        };
        let value = Self { source, anchor, failed: Cell::new(false) };
        if let Err(error) = value.check_with(observe) {
            value.close()?;
            return Err(error);
        }
        Ok(value)
    }

    pub(super) fn check_with(&self, mut observe: impl FnMut() -> Result<(Account, String)>) -> Result<()> {
        if self.failed.get() { return Err(refused()); }
        let result = (|| {
            self.source.check()?;
            self.anchor.check(&self.source)?;
            let (account, machine) = observe()?;
            if account != self.source.account || machine != self.source.machine { return Err(refused()); }
            self.anchor.check(&self.source)?;
            self.source.check()
        })();
        // A failed observation cannot be rearmed by putting the old account or
        // files back. A new operation must reacquire the installation records.
        if result.is_err() { self.failed.set(true); }
        result
    }

    pub(super) fn uid_gid_with(&self, observe: impl FnMut() -> Result<(Account, String)>) -> Result<(u32, u32)> {
        self.check_with(observe)?;
        Ok((self.source.account.uid, self.source.account.gid))
    }

    pub(super) fn binding_id_with(&self, observe: impl FnMut() -> Result<(Account, String)>) -> Result<[u8; 32]> {
        self.check_with(observe)?;
        Ok(super::super::digest(b"milvago.macos.component-account-binding.v1", &[
            self.anchor.private.bytes(), self.source.runtime_record.bytes(),
            self.source.account.user_record.as_bytes(), self.source.account.group_record.as_bytes(),
            self.source.machine.as_bytes(),
        ]))
    }

    pub(super) fn enrollment_with(&self,observe:impl FnMut()->Result<(Account,String)>)->Result<InstalledEnrollment>{
        self.check_with(observe)?;
        let binding=Binding::parse(self.anchor.public.bytes(),crate::extension_update::EDITION)?;
        Ok(InstalledEnrollment{profile:self.source.provision.0.profile_id,
            installation:uuid::Uuid::parse_str(&binding.enrollment.installation_id)?,
            device:uuid::Uuid::parse_str(&binding.enrollment.device_id)?,
            origin:binding.enrollment.origin,organization_anchor:binding.enrollment.organization_anchor,
            signing_team:self.source.runtime_binding.signing_team().to_owned()})
    }

    pub(super) fn finish_with(self, observe: impl FnMut() -> Result<(Account, String)>) -> Result<()> {
        let result = self.check_with(observe);
        let closed = self.close();
        result.and(closed)
    }

    fn close(self) -> Result<()> {
        let operation = self.source.operation();
        let anchor = self.anchor.close();
        let source = self.source.finish();
        let timed = operation.check();
        anchor.and(source).and(timed)
    }
}

fn component_job_path(directory:&std::path::Path,label:&str)->Result<std::path::PathBuf>{
    let prefix=format!("ai.milvago.{}.",crate::extension_update::EDITION);
    let suffix=label.strip_prefix(&prefix).ok_or_else(refused)?;
    if suffix.is_empty()||suffix.len()>48||!suffix.as_bytes()[0].is_ascii_lowercase()
        ||!suffix.bytes().all(|byte|byte.is_ascii_lowercase()||byte.is_ascii_digit()||byte==b'-'){return Err(refused());}
    Ok(directory.join(format!("{label}.plist")))
}
