//! Shared backend types for the qualified platform adapters.
//!
//! The opt-in build feature keeps the complete agent graph checked while OS
//! attribution, private review UI and provider codecs are being qualified.
//! Building this module alone must never advertise an enforcement capability or
//! register a listener. Activation belongs to the verified adapter lifecycle.

// Shipped on macOS only; the other builds compile it for its tests. Unused code
// is therefore judged on the macOS build, where the warning stays on.
#![cfg_attr(any(test, not(target_os = "macos")), allow(dead_code))]

pub use milvago_proxy_core as custody;
pub use milvago_proxy_inspection as inspection;
pub use milvago_proxy_transport as transport;

#[cfg(target_os="macos")]
pub(crate) fn update_installer_team()->crate::Result<&'static str>{
    let pins=runtime::installed_for_client()?;
    if pins.service_uid()!=unsafe{libc::geteuid()} {return Err("macOS update requires the installed service account".into());}
    Ok(pins.agent().worker_parts().0)
}

pub(crate) mod policy;
#[cfg(target_os="macos")]
pub(crate) use policy::installation::check_staged_runtime;
#[cfg(target_os="macos")]
pub use policy::installation::{InstalledServiceAccount,InstalledEnrollment};
#[cfg(target_os="macos")]
pub use install_operation::COMPONENT_WORKER as MACOS_COMPONENT_INSTALLATION_WORKER;
#[cfg(target_os="macos")]
pub use install_operation::COMPONENT_START_WORKER as MACOS_COMPONENT_START_WORKER;
#[cfg(target_os="macos")]
pub fn supervise_macos_component_installation()->crate::Result<()>{install_operation::run_component()}
#[cfg(target_os="macos")]
pub fn prepare_macos_component_installation_worker()->crate::Result<()>{install_operation::prepare_component_worker()}
#[cfg(target_os="macos")]
pub fn supervise_macos_component_start()->crate::Result<()>{install_operation::run_component_start()}
pub(crate) mod lifecycle;
pub(crate) mod owner;
mod application;
mod routing_scope;
#[cfg(any(target_os="macos",all(test,unix)))]
mod service_check;
#[cfg(any(target_os="macos",all(test,unix)))]
mod service_release_read;
#[cfg(any(target_os="macos",all(test,unix)))]
mod discovery_service;
#[cfg(any(target_os="macos",all(test,unix)))]
mod discovery_channel;
#[cfg(any(target_os="macos",all(test,unix)))]
mod install_operation;
#[cfg(target_os="macos")]
mod child_status;
#[cfg(any(target_os="macos",all(test,unix)))]
mod lifecycle_service;
#[cfg(any(target_os="macos",all(test,unix)))]
mod process_inventory;
#[cfg(target_os="macos")]
pub fn run_network_lifecycle_worker()->crate::Result<()>{install_operation::lifecycle_worker()}
#[cfg(target_os="macos")]
pub fn run_host_discovery_worker()->crate::Result<()>{install_operation::discovery::worker()}
#[cfg(target_os="macos")]
pub fn run_network_lifecycle_coordinator()->crate::Result<()>{mach::native::lifecycle::run()}
#[cfg(target_os="macos")]
pub fn check_network_lifecycle_coordinator()->crate::Result<()>{install_operation::probe_network_coordinator()}
#[cfg(target_os="macos")]
pub fn check_retired_processes()->crate::Result<()>{install_operation::check_retired_processes()}
#[cfg(target_os="macos")]
pub fn seal_network_lifecycle()->crate::Result<()>{install_operation::run(install_operation::Operation::SealLifecycle)}
#[cfg(target_os="macos")]
pub fn freeze_network_coordinator()->crate::Result<()>{install_operation::run(install_operation::Operation::FreezeCoordinator)}
#[cfg(target_os="macos")]
pub fn reconcile_frozen_quota()->crate::Result<()>{install_operation::run(install_operation::Operation::ReconcileFrozenQuota)}
#[cfg(target_os="macos")]
pub fn migrate_network_coordinator()->crate::Result<()>{install_operation::run(install_operation::Operation::MigrateCoordinator)}
#[cfg(target_os="macos")]
pub fn prepare_release_transition()->crate::Result<()>{install_operation::run(install_operation::Operation::PrepareRelease)}
#[cfg(target_os="macos")]
pub fn repair_macos_service_start()->crate::Result<()>{install_operation::run(install_operation::Operation::RepairServiceStart)}
#[cfg(target_os="macos")]
pub fn prepare_macos_campaign()->crate::Result<()>{install_operation::run(install_operation::Operation::PrepareCampaign)}
#[cfg(target_os="macos")]
pub fn stage_release_transition()->crate::Result<()>{install_operation::run(install_operation::Operation::StageRelease)}
#[cfg(target_os="macos")]
pub fn exchange_release_successor()->crate::Result<()>{install_operation::run(install_operation::Operation::ExchangeSuccessor)}
#[cfg(target_os="macos")]
pub fn update_release()->crate::Result<()>{install_operation::run(install_operation::Operation::UpdateRelease)}
#[cfg(target_os="macos")]
pub fn run_release_successor_worker()->crate::Result<()>{install_operation::successor_worker()}
#[cfg(target_os="macos")]
pub fn run_release_mutation_worker()->crate::Result<()>{install_operation::mutation_worker()}
#[cfg(target_os="macos")]
pub fn run_retirement_recovery_worker()->crate::Result<()>{install_operation::retirement_recovery_worker()}
#[cfg(target_os="macos")]
pub fn prepare_release_executable()->crate::Result<()>{install_operation::run(install_operation::Operation::PrepareReleaseExecutable)}
#[cfg(target_os="macos")]
pub fn prepare_release_handoff()->crate::Result<()>{install_operation::run(install_operation::Operation::PrepareReleaseHandoff)}
#[cfg(target_os="macos")]
pub fn import_release_artifacts()->crate::Result<()>{install_operation::run(install_operation::Operation::ImportRelease)}
#[cfg(target_os="macos")]
pub fn repair_network_selection()->crate::Result<()>{install_operation::run(install_operation::Operation::RepairSelector)}
#[cfg(target_os="macos")]
pub fn run_service_preflight_worker()->crate::Result<()>{install_operation::service_worker()}
#[cfg(target_os="macos")]
pub fn run_release_service_preflight_worker()->crate::Result<()>{install_operation::release_service_worker(install_operation::ReleaseReader::Mutator)}
#[cfg(target_os="macos")]
pub fn run_parent_release_service_preflight_worker()->crate::Result<()>{install_operation::parent_release_service_worker()}
#[cfg(target_os="macos")]
pub fn run_installation_worker(name:&std::ffi::OsStr)->crate::Result<()>{install_operation::worker(name)}
mod codec;
mod clock;
#[cfg(any(target_os="macos",all(test,unix)))]
mod service;
#[cfg(any(target_os="macos",all(test,unix)))]
mod runtime;
#[cfg(any(target_os="macos",all(test,unix)))]
mod service_layout;
#[cfg(any(target_os="macos",all(test,unix)))]
mod service_jobs;
#[cfg(any(target_os="macos",all(test,unix)))]
mod service_release_job;
#[cfg(any(target_os="macos",all(test,unix)))]
mod service_startup;
#[cfg(target_os="macos")]
pub fn begin_service_startup(uid:&std::ffi::OsStr,gid:&std::ffi::OsStr)->crate::Result<()>{service_startup::begin(uid,gid)}
#[cfg(target_os="macos")]
pub fn verify_service_startup()->crate::Result<()>{service_startup::verify()}
#[cfg(target_os="macos")]
pub fn before_first_refresh(home:&std::path::Path,stop:&std::sync::atomic::AtomicBool){
    if service_startup::before_watch(home,stop).is_err(){
        crate::log::info("startup coordination unavailable, proceeding with policy refresh");
    }
}
#[cfg(any(target_os="macos",all(test,unix)))]
pub(crate) mod service_health;
#[cfg(any(target_os="macos",all(test,unix)))]
mod service_launchd;
#[cfg(any(target_os="macos",all(test,unix)))]
mod review_user;
#[cfg(any(target_os="macos",all(test,unix)))]
mod review_layout;
#[cfg(any(target_os="macos",all(test,unix)))]
mod root_pins;
#[cfg(any(target_os="macos",all(test,unix)))]
mod tls_material;
#[cfg(any(target_os="macos",all(test,unix)))]
mod tls_policy_mailbox;
#[cfg(any(target_os="macos",all(test,unix)))]
mod private_ipc;
#[cfg(any(target_os="macos",all(test,unix)))]
mod review;
#[cfg(any(target_os="macos",all(test,unix)))]
mod broker;
#[cfg(any(target_os="macos",all(test,unix)))]
mod flow_protocol;
#[cfg(any(target_os="macos",all(test,unix)))]
mod upstream_wire;
#[cfg(target_os="macos")]
mod flow_service;
#[cfg(target_os="macos")]
mod agent_stream;
#[cfg(target_os="macos")]
pub use flow_service::FlowService;
#[cfg(all(target_os="macos",feature="network-extension"))]
mod network_extension;
#[cfg(all(target_os="macos",feature="network-extension"))]
pub use network_extension::run as run_network_extension;
#[cfg(target_os="macos")]
mod review_client;
#[cfg(any(target_os="macos",all(test,unix)))]
mod review_launcher;
#[cfg(target_os="macos")]
pub use review_client::{ReviewSession,ReviewOutcome};
#[cfg(target_os="macos")]
pub use review_launcher::ReviewLauncher;
#[cfg(target_os="macos")]
pub use service::{ServiceSignals,stopping as service_stopping};
#[cfg(any(windows,target_os="macos",target_os="linux"))]
pub use owner::{initialize_for_service,refresh_for_service,stop_for_service};
#[cfg(target_os="macos")]
pub fn publish_installation_anchor()->crate::Result<()>{
    install_operation::run(install_operation::Operation::Anchor)
}
#[cfg(target_os="macos")]
pub fn handoff_service_state()->crate::Result<()>{
    install_operation::run(install_operation::Operation::Handoff)
}
#[cfg(target_os="macos")]
pub fn enroll_installation_root()->crate::Result<()>{
    install_operation::run(install_operation::Operation::Enroll)
}
#[cfg(target_os="macos")]
pub fn import_installation_provision()->crate::Result<()>{
    install_operation::run(install_operation::Operation::Provision)
}
#[cfg(target_os="macos")]
pub fn prepare_installation_runtime()->crate::Result<()>{
    install_operation::run(install_operation::Operation::Runtime)
}
#[cfg(target_os="macos")]
pub fn prepare_installation_service_account()->crate::Result<()>{install_operation::run(install_operation::Operation::Account)}
#[cfg(target_os="macos")]
pub fn retire_service_jobs()->crate::Result<()>{install_operation::run(install_operation::Operation::RetireServiceJobs)}
#[cfg(target_os="macos")]
pub fn unpublish_service_jobs()->crate::Result<()>{install_operation::run(install_operation::Operation::UnpublishServiceJobs)}
#[cfg(target_os="macos")]
pub fn authorize_provider_retirement()->crate::Result<()>{install_operation::run(install_operation::Operation::AuthorizeProviderRetirement)}
#[cfg(target_os="macos")]
pub fn complete_installation()->crate::Result<()>{install_operation::run(install_operation::Operation::Complete)}
#[cfg(target_os="macos")]
pub fn bootstrap_installation()->crate::Result<()>{install_operation::run(install_operation::Operation::Bootstrap)}
#[cfg(target_os="macos")]
pub fn prepare_installation_directories()->crate::Result<()>{
    install_operation::run(install_operation::Operation::Directories)
}
#[cfg(target_os="macos")]
pub fn prepare_installation_service_layout()->crate::Result<()>{install_operation::run(install_operation::Operation::ServiceLayout)}
#[cfg(target_os="macos")]
pub fn prepare_installation_service_jobs()->crate::Result<()>{install_operation::run(install_operation::Operation::ServiceJobs)}
#[cfg(target_os="macos")]
pub fn publish_installation_service_jobs()->crate::Result<()>{install_operation::run(install_operation::Operation::PublishServiceJobs)}
#[cfg(target_os="macos")]
pub fn start_installation_services()->crate::Result<()>{install_operation::run(install_operation::Operation::StartServiceJobs)}
#[cfg(target_os="macos")]
pub fn install_service_binaries()->crate::Result<()>{install_operation::run(install_operation::Operation::Binaries)}
#[cfg(target_os="macos")]
pub fn install_review_bundle()->crate::Result<()>{install_operation::run(install_operation::Operation::ReviewBundle)}
#[cfg(target_os="macos")]
pub fn install_application_bundle()->crate::Result<()>{install_operation::run(install_operation::Operation::ApplicationBundle)}
#[cfg(target_os="macos")]
pub fn prepare_installation() -> crate::Result<()> { install_operation::run(install_operation::Operation::Preparation) }
#[cfg(target_os="macos")]
pub fn finish_installation() -> crate::Result<()> { install_operation::run(install_operation::Operation::Finish) }
#[cfg(target_os="macos")]
pub fn verify_service_installation()->crate::Result<()>{install_operation::run(install_operation::Operation::ServicePreflight)}
#[cfg(target_os="macos")]
pub fn install_components()->crate::Result<()>{install_operation::run(install_operation::Operation::Components)}
#[cfg(target_os="macos")]
pub fn prepare_installation_review_layout()->crate::Result<()>{install_operation::run(install_operation::Operation::ReviewLayout)}
#[cfg(target_os="macos")]
pub fn import_installation_tls()->crate::Result<()>{
    install_operation::run(install_operation::Operation::Tls)
}
#[cfg(target_os="macos")]
pub fn issue_installation_tls()->crate::Result<()>{
    install_operation::run(install_operation::Operation::Issue)
}
#[cfg(target_os="macos")]
pub fn import_installation_upstreams()->crate::Result<()>{
    install_operation::run(install_operation::Operation::Upstreams)
}
#[cfg(target_os="macos")]
pub fn export_installation_tls_profile()->crate::Result<()>{
    install_operation::run(install_operation::Operation::Profile)
}

#[cfg(target_os="macos")]
pub fn refresh_installation_tls_policy()->crate::Result<()>{install_operation::run(install_operation::Operation::Policy)}
#[cfg(target_os="macos")]
pub fn prepare_installation_tls_maintenance()->crate::Result<()>{install_operation::run(install_operation::Operation::PrepareMaintenance)}
#[cfg(target_os="macos")]
pub fn maintain_installation_tls()->crate::Result<()>{
    use crate::maintenance_diagnostic::check;
    check(c"maintenance_worker", install_operation::run(install_operation::Operation::Maintain))?;
    check(c"campaign_due", policy::installation::campaign_step())?.run(
        || check(c"descriptor_limits", install_operation::prepare_maintenance_descriptors()),
        || check(c"campaign_admission", prepare_macos_campaign()),
        || check(c"release_preparation", prepare_release_executable()),
    )
}
#[cfg(target_os="macos")]
pub fn renew_installation_tls()->crate::Result<()>{install_operation::run(install_operation::Operation::Renew)}
#[cfg(target_os="macos")]
pub fn export_installation_tls_policy()->crate::Result<Vec<u8>>{policy::installed::export_tls_policy()}

fn edition_application_class(_app:&crate::detection::ProxyApplication)->Option<(crate::detection::ApplicationKind,&'static str)>{None}

fn edition_application_host(_app:&crate::detection::ProxyApplication,_provider:&str,_host:&str)->bool{false}

fn edition_native_capture_tools(_inputs:&policy::VerifiedInputs)->Result<std::collections::BTreeSet<String>,()>{Ok(Default::default())}

fn edition_native_service_blocks(_inputs:&policy::VerifiedInputs)->Result<std::collections::BTreeSet<String>,()>{Ok(Default::default())}

fn edition_native_model_tools(_inputs:&policy::VerifiedInputs)->Result<std::collections::BTreeSet<String>,()>{Ok(Default::default())}

pub mod peer;
pub mod mach;
#[cfg(unix)]
pub mod worker;
#[cfg(target_os = "macos")]
pub mod macos;

fn edition_inspection_codec(_app:&crate::detection::ProxyApplication,_route:&crate::detection::ApplicationRoute)->Option<codec::CompiledCodec>{None}
fn edition_inspection_model_allows(_inputs:&policy::VerifiedInputs,_tool:&str,_model:&str)->bool{false}

#[cfg(target_os="macos")]
pub(crate) fn host_metadata(authorization:crate::Envelope,collect:bool,sequence:u64,host_cursor:usize)->crate::Result<crate::discovery::RootHostReply>{
    let mut reply=mach::native::discovery::client(authorization,collect,sequence,host_cursor)?;
    Ok(match reply.status{
        discovery_service::Status::Collected=>crate::discovery::RootHostReply::Collected(crate::discovery::RootHost{
            snapshot:crate::discovery::Collected(reply.snapshot.take().ok_or("missing Root host snapshot")?),
            listeners:reply.listeners.drain(..).map(|v|milvago_discovery_collector::host::Listener{address:v.address,owner:v.owner}).collect(),
            host_cursor:reply.host_cursor}),
        discovery_service::Status::Disabled=>crate::discovery::RootHostReply::Disabled,
        discovery_service::Status::Waiting|discovery_service::Status::Recovered=>crate::discovery::RootHostReply::Waiting,
    })
}

#[cfg(all(debug_assertions,feature="hybrid-channel",target_os="macos"))]
#[doc(hidden)]
pub fn qualify_retained_channel(home:&std::path::Path)->crate::Result<()>{
    policy::installation::tls_policy::probe::exercise(home)
}
