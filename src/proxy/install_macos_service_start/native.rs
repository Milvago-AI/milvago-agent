use super::{Authorization, Instant, Job, Result, ServiceManager, refused};

pub(super) struct Manager { repair: bool }
pub(super) const NORMAL: Manager = Manager { repair: false };
pub(super) const REPAIR: Manager = Manager { repair: true };

impl ServiceManager for Manager {
    fn root_manager(&self, predecessor: Option<super::EnrolledProbe>) -> Result<Box<dyn super::network_job::Manager>> {
        if predecessor.is_some() && !self.repair { return Err(refused()); }
        Ok(Box::new(NetworkManager { predecessor }))
    }
    fn enrolled_repair(&self) -> bool { self.repair }
    fn maintenance_loaded(&self, deadline: Instant) -> Result<bool> {
        crate::proxy::macos::processes::maintenance_loaded(deadline)
    }
    fn stop_maintenance(&self, lease: &dyn Fn() -> Result<()>) -> Result<()> {
        if !self.repair { return Err(refused()); }
        crate::proxy::install_operation::unregister_service_job(Job::Maintenance, lease)
    }
    fn boot_session(&self) -> Result<uuid::Uuid> {
        let mut bytes = [0u8; 37];
        let mut length = bytes.len();
        let status = unsafe {
            libc::sysctlbyname(c"kern.bootsessionuuid".as_ptr(), bytes.as_mut_ptr().cast(),
                &mut length, std::ptr::null_mut(), 0)
        };
        if status != 0 || length != bytes.len() || bytes[36] != 0 { return Err(refused()); }
        let value = std::str::from_utf8(&bytes[..36])?;
        let boot = uuid::Uuid::parse_str(value)?;
        if !boot.hyphenated().to_string().eq_ignore_ascii_case(value) { return Err(refused()); }
        Ok(boot)
    }

    fn authorization(&self, job: Job) -> Result<Authorization> {
        let status = milvago_macos_artifact_identity::legacy_service_status(&job.path()).map_err(|_| refused())?;
        Ok(match status {
            0 => Authorization::Unregistered,
            1 => Authorization::Enabled,
            2 => Authorization::RequiresApproval,
            _ => Authorization::Unknown,
        })
    }

    fn bootstrap(&self, job: Job, lease: &dyn Fn() -> Result<()>) -> Result<()> {
        crate::proxy::install_operation::bootstrap_service_job(job, lease)
    }

    fn agent_health(&self, identity: &super::Identity, facts: [u8; 32], deadline: Instant) -> Result<[u8; 32]> {
        identity.check()?;
        let pins = identity.runtime_binding.client(identity.public.directory())?;
        let process = crate::proxy::service_health::probe(&pins, identity.account.uid, facts, deadline)?;
        identity.check()?;
        Ok(process)
    }
}

struct NetworkManager { predecessor: Option<super::EnrolledProbe> }

impl super::network_job::Manager for NetworkManager {
    fn boot_session(&self)->Result<uuid::Uuid>{ServiceManager::boot_session(&NORMAL)}
    fn observe(&self,uid:u32)->Result<(super::Account,String)>{
        Ok((super::Account::installed(uid)?,format!("macos|{}",crate::macos::platform_uuid().ok_or_else(refused)?)))
    }
    fn inspect(&self,expected:&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>{super::service_artifacts::native(expected)}
    fn authorization(&self)->Result<Authorization>{
        let status=milvago_macos_artifact_identity::legacy_service_status(&crate::proxy::service_jobs::CoordinatorJob::path()).map_err(|_|refused())?;
        Ok(match status{0=>Authorization::Unregistered,1=>Authorization::Enabled,2=>Authorization::RequiresApproval,_=>Authorization::Unknown})
    }
    fn bootstrap(&self,lease:&dyn Fn()->Result<()>)->Result<()>{crate::proxy::install_operation::bootstrap_network_coordinator(lease)}
    fn readiness(&self,pins:&crate::proxy::lifecycle_service::Pins,boot:uuid::Uuid,deadline:Instant)->Result<[u8;32]>{
        if let Some(enrolled) = &self.predecessor {
            let agent = enrolled.agent_for(pins)?;
            let check_boot = || {
                if NORMAL.boot_session()? != boot || Instant::now() >= deadline { return Err(refused()); }
                Ok(())
            };
            check_boot()?;
            let process = crate::proxy::macos::processes::probe_enrolled_coordinator(pins, deadline, || {
                check_boot()?;
                crate::proxy::install_operation::probe_with_enrolled_agent(agent, &pins.agent_policy()?, deadline)
            })?;
            check_boot()?;
            return Ok(process);
        }
        crate::proxy::mach::native::lifecycle::probe(pins,boot,deadline)
    }
}
