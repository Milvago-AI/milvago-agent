//! Read-only native build check. No state, enrollment, or privilege is required.
//! The packager compares each executable with the expected public build inputs.
use crate::{Result, extension_update, hybrid, native, publisher};

pub fn check_if_requested(component: &str, version: &str) {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--verify-linux-build")) {
        return;
    }
    let inputs: Vec<_> = args
        .map(|arg| arg.into_string().unwrap_or_default())
        .collect();
    if check(component, version, &inputs).is_err() {
        eprintln!("Linux build identity or hybrid trust mismatch");
        std::process::exit(1);
    }
    println!("milvago-hybrid-v1 {component} {version}");
    std::process::exit(0);
}

/// The artifact's signature and digest have already been checked. Run the
/// read-only identity check before changing the installed executable. Never
/// pass the service environment or a path to its decrypted credential.
pub(crate) fn accepts_replacement(target: &std::path::Path, edition: &str, version: &str) -> bool {
    let Some(bootstrap) = hybrid::PIN else {
        // Explicit legacy and migration builds lack a fixed bootstrap profile.
        return true;
    };
    let Some(publisher) = option_env!("MILVAGO_PUBLISHER_V2") else {
        return false;
    };
    if edition != extension_update::EDITION {
        return false;
    }
    let component = match edition {
        "community" => "milvago-browser-agent",
        "commercial" => "milvago-commercial-bridge",
        _ => return false,
    };
    let (chromium, firefox) = native::update_browser_ids();
    let mut command = std::process::Command::new(target);
    command
        .env_clear()
        .env("MILVAGO_HYBRID_BOOTSTRAP", bootstrap)
        .env("MILVAGO_PUBLISHER_V2", publisher)
        .args([
            "--verify-linux-build",
            component,
            edition,
            chromium,
            firefox,
        ]);
    crate::update::read_binary_report(command)
        .is_some_and(|text| text == format!("milvago-hybrid-v1 {component} {version}\n"))
}

fn check(component: &str, version: &str, inputs: &[String]) -> Result<()> {
    let [role, edition, chromium, firefox] = inputs else {
        return Err("invalid build parameters".into());
    };
    if component != role
        || version != env!("CARGO_PKG_VERSION")
        || edition != extension_update::EDITION
        || !native::matches_embedded_browser_ids(chromium, firefox)
    {
        return Err("unexpected component".into());
    }
    let bootstrap = hybrid::PIN.ok_or("bootstrap missing")?;
    let pin = option_env!("MILVAGO_PUBLISHER_V2").ok_or("publisher missing")?;
    if std::env::var("MILVAGO_HYBRID_BOOTSTRAP")? != bootstrap
        || std::env::var("MILVAGO_PUBLISHER_V2")? != pin
    {
        return Err("unexpected trust profile".into());
    }
    hybrid::FirstContact::parse(bootstrap)?;
    publisher::parse_pin(pin)?;
    Ok(())
}
