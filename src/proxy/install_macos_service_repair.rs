//! The deposited successor operates on the existing enrollment. Startup repair
//! reads a signed runtime request. Executable preparation instead requires the
//! predecessor's durable admission and takes no external input.
use super::*;
use crate::proxy::macos::processes::RootPeer;

pub(super) enum Task {
    RepairStart,
    PrepareExecutable,
}

pub(super) fn installed(task: Task) -> Result<()> {
    let budget = BootstrapBudget::complete()?;
    if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 {
        return Err(refused());
    }
    let public_request = match task {
        Task::RepairStart => Some(provision::read_input_bounded(
            libc::STDIN_FILENO,
            budget.deadline,
            16384,
        )?),
        Task::PrepareExecutable => None,
    };
    let base = std::path::Path::new("/Library/Application Support/Milvago")
        .join(crate::extension_update::EDITION);
    let public = RootDirectory::open(&base, false)?;
    let installation = RootDirectory::open(&base.join("installation"), true)?;
    let registration = RootDirectory::open(&base.join("installation/registration"), true)?;
    retirement::require_active(&public, &installation)?;
    let locks =
        files::InheritedLocks::claim_existing(&installation, &registration, &|| budget.check())?;
    if !installation.has_entry(service_start::names(crate::proxy::service_launchd::Job::Agent).1)? {
        return Err(refused());
    }
    let (request, admitted) = match public_request {
        Some(request) => {
            if installation.has_entry("release-transition.intent.json")?
                || installation.has_entry("release-transition.admitted.json")?
            {
                return Err(refused());
            }
            (request, None)
        }
        None => {
            let held = release_transition::RetainedRequest::open(&installation)?;
            (zeroize::Zeroizing::new(held.candidate().to_vec()), Some(held))
        }
    };
    let predecessor = runtime::Predecessor::open(&installation, &request)?;
    let (_, successor_peers) = predecessor.peers()?;
    let expected = predecessor.current_binary()?;
    let package = package::Package::installed()?;
    files::campaign_deposit::require_installed_version(
        env!("CARGO_PKG_VERSION"),
        matches!(task, Task::RepairStart),
        &|| budget.check(),
    )?;
    package.check_helper_hash(&expected, budget)?;
    let worker = RootPeer::observe(std::process::id(), successor_peers.agent(), budget.deadline)?;
    let boot = service_start::native_boot_session()?;
    let guard = || -> Result<()> {
        budget.check()?;
        if service_start::native_boot_session()? != boot {
            return Err(refused());
        }
        package.check_running_helper()?;
        worker.revalidate()?;
        budget.check()
    };
    let observe = || -> Result<(Account, String)> {
        guard()?;
        let machine = format!(
            "macos|{}",
            crate::macos::platform_uuid().ok_or_else(refused)?
        );
        Ok((Account::fixed()?, machine))
    };
    let result = (|| {
        let (account, machine) = observe()?;
        let identity = Identity::load_successor(
            public,
            installation,
            registration,
            account,
            machine,
            locks,
            predecessor,
            budget,
        )?;
        retirement::require_active(&identity.public, &identity.installation)?;
        let global = RootDirectory::open(
            std::path::Path::new(crate::proxy::service_launchd::DIRECTORY),
            false,
        )?;
        if let Some(held) = admitted {
            service_start::verify_repair_for_exchange(&identity, &global, boot, &guard)?;
            let source = Source::from_identity(identity)?;
            let admission = held.bind(&source)?;
            let observation = ObservationBudget::capture(&source)?;
            return release_staging::prepare_enrolled_package(
                source,
                admission,
                &package,
                global,
                observe,
                service_artifacts::native,
                release_staging::Native::open,
                observation,
            );
        }
        let refreshed = service_start::refresh_partial(
            &identity,
            &global,
            service_start::repair_manager(),
            observe,
        );
        refreshed.and(global.close())?;
        guard()?;
        service_start::installed_with(Source::from_identity(identity)?, observe, service_start::repair_manager())?;
        guard()
    })();
    let verified = guard().and_then(|()| package.check_helper_hash(&expected, budget));
    result
        .and(verified)
        .and(worker.close())
        .and(package.close())
        .and(budget.check())
}
