//! Test-only client. stdin/stdout carry ephemeral fixtures and TLS records, never logs.
use milvago_browser_agent::{Result, agent_channel};
use rustls::{ClientConnection, StreamOwned, pki_types::PrivatePkcs8KeyDer};
use std::io::{self, Read, Write};
use std::process::ExitCode;

struct Pipes;
impl Read for Pipes {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        io::stdin().read(buf)
    }
}
impl Write for Pipes {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        io::stdout().write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        io::stdout().flush()
    }
}
fn fixture() -> Result<Vec<u8>> {
    let mut size = [0; 4];
    io::stdin().read_exact(&mut size)?;
    let len = u32::from_be_bytes(size) as usize;
    if !(1..=32768).contains(&len) {
        return Err("invalid fixture length".into());
    }
    let mut bytes = vec![0; len];
    io::stdin().read_exact(&mut bytes)?;
    Ok(bytes)
}
// Keep the classification independent of the requested scenario. The Go
// harness compares it with the rejection it expects from this handshake.
fn main() -> Result<ExitCode> {
    use rustls::{AlertDescription, CertificateError, Error};
    let Err(err) = exchange() else {
        return Ok(ExitCode::SUCCESS);
    };
    let tls = err
        .downcast_ref::<io::Error>()
        .and_then(io::Error::get_ref)
        .and_then(|inner| inner.downcast_ref::<Error>());
    let code = match tls {
        Some(Error::AlertReceived(AlertDescription::CertificateRequired)) => 20,
        Some(Error::AlertReceived(AlertDescription::BadCertificate)) => 25,
        Some(Error::InvalidCertificate(CertificateError::BadSignature)) => 22,
        Some(Error::InvalidCertificate(
            CertificateError::NotValidForNameContext { .. } | CertificateError::NotValidForName,
        )) => 23,
        Some(Error::AlertReceived(AlertDescription::HandshakeFailure)) => 24,
        Some(Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)) => 26,
        Some(Error::InvalidCertificate(
            CertificateError::Expired | CertificateError::ExpiredContext { .. },
        )) => 27,
        _ => return Err(err),
    };
    Ok(ExitCode::from(code))
}

#[cfg(debug_assertions)]
mod fleet;

#[cfg(debug_assertions)]
mod keepalive;

fn exchange() -> Result<()> {
    #[cfg(debug_assertions)]
    if std::env::args().nth(1).as_deref() == Some("keepalive") {
        return keepalive::run();
    }
    #[cfg(debug_assertions)]
    if std::env::args().nth(1).as_deref() == Some("fleet") {
        return fleet::run();
    }
    if let Some(mode @ ("network" | "network-pinned")) = std::env::args().nth(1).as_deref() {
        return network(mode == "network-pinned");
    }

    let anchor = fixture()?.into();
    let identity = agent_channel::DeviceIdentity {
        certificate: fixture()?.into(),
        key: PrivatePkcs8KeyDer::from(fixture()?).into(),
    };
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let mode = std::env::args().nth(1).ok_or("missing scenario")?;
    let mut cfg = match mode.as_str() {
        "enrollment" | "missing-device" | "expired-anchor" => {
            agent_channel::enrollment(provider, anchor)?
        }
        "operational" | "wrong-organization" | "wrong-origin" | "wrong-name" | "classical-only" => {
            agent_channel::operational(provider, anchor, identity)?
        }
        _ => return Err("invalid scenario".into()),
    };
    if mode == "expired-anchor" {
        // Only the handshake clock advances. Provisioning used the real clock.
        #[derive(Debug)]
        struct Later;
        impl rustls::time_provider::TimeProvider for Later {
            fn current_time(&self) -> Option<rustls::pki_types::UnixTime> {
                use rustls::pki_types::UnixTime;
                Some(UnixTime::since_unix_epoch(std::time::Duration::from_secs(
                    UnixTime::now().as_secs() + 7200,
                )))
            }
        }
        cfg.time_provider = std::sync::Arc::new(Later);
    }
    let name = if mode == "wrong-name" {
        "other.example.test"
    } else {
        "agent.example.test"
    };
    let client = ClientConnection::new(cfg.into(), name.try_into()?)?;
    let mut stream = StreamOwned::new(client, Pipes);
    stream.write_all(b"ping")?;
    stream.flush()?;
    let mut reply = [0; 4];
    stream.read_exact(&mut reply)?;
    if &reply != b"pong" {
        return Err("unexpected probe reply".into());
    }
    Ok(())
}

// The ephemeral key provider exists only in debug builds. Never fall
// through to the host service's credential store when it is unavailable.
#[cfg(not(debug_assertions))]
fn network(_: bool) -> Result<()> {
    Err("network qualification requires a debug probe".into())
}

#[cfg(debug_assertions)]
fn network(strict: bool) -> Result<()> {
    milvago_browser_agent::hybrid::use_ephemeral_probe_key();
    use milvago_browser_agent::{State, Store, hybrid, shadow};
    let (pins, public_key, device, bearer, proxy, deployment, profile_id, edition, prior): (
        serde_json::Value,
        String,
        String,
        String,
        Option<String>,
        String,
        String,
        String,
        milvago_browser_agent::Envelope,
    ) = serde_json::from_slice(&fixture()?)?;
    for address in [
        pins["enrollment"].as_str().ok_or("missing enrollment")?,
        pins["operational"].as_str().ok_or("missing service")?,
    ]
    .into_iter()
    .chain(proxy.as_deref())
    {
        if milvago_browser_agent::trusted_url(address)?.host_str() != Some("127.0.0.1") {
            return Err("loopback fixture required".into());
        }
    }
    if strict {
        let pin = option_env!("MILVAGO_HYBRID_BOOTSTRAP").ok_or("missing compiled pin")?;
        if serde_json::from_str::<serde_json::Value>(pin)? != pins {
            return Err("wrong compiled bootstrap profile".into());
        }
    } else if option_env!("MILVAGO_HYBRID_BOOTSTRAP").is_some() {
        return Err("unexpected strict binary for legacy upgrade test".into());
    }
    let temp = tempfile::tempdir()?;
    let root = temp.path().canonicalize()?;
    let home = root.as_path();
    let mac_admission = strict && std::env::args().nth(2).as_deref() == Some("macos-admission");
    let mut state = State {
        public_key,
        server_url: "https://legacy.invalid".into(),
        device_id: device,
        credential: bearer,
        ..Default::default()
    };
    Store::open(home)?.save(&state)?;
    let proxy = proxy.map(|p| p.parse()).transpose()?;
    let origin = milvago_browser_agent::trusted_url(&state.server_url)?;
    let first = hybrid::FirstContact::parse(&pins.to_string())?;
    if first
        .request(
            &milvago_browser_agent::trusted_url("https://unrelated.invalid")?,
            "/v2/install",
            None,
        )
        .is_ok()
        || first.request(&origin, "/v5/policy", None).is_ok()
    {
        return Err("unbound enrollment allowed".into());
    }
    let platform = if mac_admission { "macos" } else { "linux" };
    let body = serde_json::json!({"installation_id":state.device_id,"installation_secret":"A".repeat(43),
            "hostname":"synthetic-install","platform":platform,"version":"0.1.0","capabilities":["browser.conversation","browser.navigation","local.inspection"]});
    for status in [201, 200] {
        let reply = first
            .request(&origin, "/v2/install", proxy.clone())?
            .bearer_auth(&deployment)
            .json(&body)
            .send()?;
        if reply.status().as_u16() != status {
            return Err(format!("hybrid first installation returned {}", reply.status()).into());
        }
        let mut bytes = Vec::new();
        reply.take(16385).read_to_end(&mut bytes)?;
        if bytes.len() > 16384 {
            return Err("oversized enrollment response".into());
        }
        let result: serde_json::Value = serde_json::from_slice(&bytes)?;
        let device = result["device_id"].as_str().ok_or("device missing")?;
        let token = result["credential"]
            .as_str()
            .ok_or("bootstrap credential missing")?;
        if device.len() != 36 || token.len() != 43 {
            return Err("unexpected enrollment identity".into());
        }
        if mac_admission {
            if status == 201 {
                state.device_id = device.into();
                state.credential = token.into();
                Store::open(home)?.save(&state)?;
            } else if device != state.device_id || token != state.credential {
                return Err("installation retry changed credentials".into());
            }
        }
    }
    if mac_admission {
        let pending = first
            .request(&origin, "/v5/profile", None)?
            .bearer_auth(&state.credential)
            .send()?;
        if pending.status().as_u16() != 401 {
            return Err("pending Mac was not denied".into());
        }
        io::stdout().write_all(state.device_id.as_bytes())?;
        io::stdout().flush()?;
        let mut approval = [0u8; 1];
        io::stdin().read_exact(&mut approval)?;
        if approval != [1] {
            return Err("missing approval".into());
        }
    }
    let _profile = first.fetch(&state, proxy.clone())?;
    let mut conflict = pins;
    conflict["operational"] = serde_json::json!("https://unrelated.invalid");
    if hybrid::FirstContact::parse(&conflict.to_string())?
        .fetch(&state, proxy.clone())
        .is_ok()
    {
        return Err("conflicting operational origin accepted".into());
    }
    if option_env!("MILVAGO_HYBRID_BOOTSTRAP").is_some() && proxy.is_none() {
        if milvago_browser_agent::device_request(&state, "GET".parse()?, "/v1/policy").is_ok() {
            return Err("unactivated device offered bearer fallback".into());
        }
        #[cfg(target_os = "macos")]
        if mac_admission {
            milvago_browser_agent::proxy::qualify_retained_channel(home)?;
            let previous = first
                .request(&origin, "/v5/profile", None)?
                .bearer_auth(&state.credential)
                .send()?;
            if previous.status().as_u16() != 401 {
                return Err("old Mac credential still active".into());
            }
        } else {
            hybrid::upgrade(home)?;
        }
        #[cfg(not(target_os = "macos"))]
        hybrid::upgrade(home)?;
    } else {
        hybrid::stage_signed(home, &state, prior, proxy)?;
        let path = home.join("state.bin");
        let staged = std::fs::read(&path)?;
        hybrid::resume_activation(home)?;
        // Simulate process loss after server commit, before the state rename.
        std::fs::write(&path, staged)?;
        hybrid::resume_activation(home)?;
        if hybrid::rotate_policy_keys(home, "unrelated", "test1").is_ok() {
            return Err("stale policy transition".into());
        }
        hybrid::rotate_policy_keys(home, "test0", "test1")?;
        if hybrid::rotate_policy_keys(home, "test1", "test0").is_ok() {
            return Err("retired key reactivated".into());
        }
    }
    let installation_policy = if mac_admission {
        Some(shadow::cached(&Store::open(home)?.load()?)?)
    } else {
        None
    };
    let repair = |snapshot: &State, token: &str, success: bool| -> Result<()> {
        let mut current = Store::open(home)?.load()?;
        let original = current.credential.clone();
        current.pending_reinstallation = Some(serde_json::from_value(serde_json::json!({
            "provision": {"server_url": snapshot.server_url, "policy_public_key": snapshot.public_key,
                "update_public_key":snapshot.public_key, "bootstrap_token":token, "profile_id":profile_id,
                "edition":edition,"platform":std::env::consts::OS,"version":"0.1.0",
                "expires_at": milvago_browser_agent::Timestamp::now()+time::Duration::days(1)},
            "installation_id":profile_id,"installation_secret":"synthetic","hostname":"test"
        }))?);
        Store::open(home)?.save(&current)?;
        milvago_browser_agent::bootstrap::resume(home, &edition, &[])?;
        let checked = Store::open(home)?.load()?;
        if checked.pending_reinstallation.is_none() != success
            || checked.credential != original
            || checked.device_id != snapshot.device_id
            || checked.pending_installation.is_some()
        {
            return Err("unexpected reinstallation outcome".into());
        }
        Ok(())
    };
    repair(&state, &"A".repeat(43), false)?;
    if std::env::var("MILVAGO_TEST_REPAIR_PROOFS").as_deref() == Ok("1") {
        for _ in 0..5 {
            repair(&state, &deployment, false)?;
        }
    }
    repair(&state, &deployment, true)?;
    #[cfg(target_os = "macos")]
    if let Ok(previous) = std::env::var("MILVAGO_TEST_OLD_RELEASE") {
        let active = std::env::var("MILVAGO_TEST_NEW_RELEASE")?;
        let mut local = Store::open(home)?.load()?;
        milvago_browser_agent::update::qualify_publisher(
            &mut local,
            previous,
            active,
            !mac_admission,
        )?;
    }
    let refresh = || shadow::refresh_home(home, time::Duration::ZERO);
    let mut legacy = Store::open(home)?.load()?;
    milvago_browser_agent::refresh(&mut legacy)?;
    milvago_browser_agent::cached_policy(&legacy)?;
    let mut wrong = serde_json::to_value(&legacy)?;
    wrong["hybrid"]["legacy_proof"][2] = serde_json::json!("");
    if milvago_browser_agent::cached_policy(&serde_json::from_value(wrong)?).is_ok() {
        return Err("missing legacy proof accepted".into());
    }
    let snapshot = milvago_browser_agent::discovery::policy_snapshot(legacy);
    let check = |path: &str, scope: &str| -> Result<()> {
        let response = milvago_browser_agent::device_request(&snapshot, "GET".parse()?, path)?
            .send()?
            .error_for_status()?;
        let (envelope, _) =
            milvago_browser_agent::read_short_policy(&snapshot, scope, response, 256 * 1024)?;
        if scope == "discovery" {
            milvago_browser_agent::discovery::verify(&envelope, &snapshot, milvago_browser_agent::Timestamp::now())?;
        }
        Ok(())
    };
    check("/v1/discovery/policy", "discovery")?;
    if check("/v1/discovery/policy", "legacy-browser").is_ok() {
        return Err("cross-policy proof accepted".into());
    }
    let policy = refresh()?;
    if let Some(first) = installation_policy {
        if first.revision != policy.revision
            || first.config != policy.config
            || first.capabilities != policy.capabilities
        {
            return Err("unmodified installation policy changed".into());
        }
    }
    let mut old = Store::open(home)?.load()?;
    if shadow::cached(&old)?.revision != policy.revision || policy.version != 5 {
        return Err("cached policy unavailable".into());
    }
    if refresh()?.revision != policy.revision {
        return Err("policy cache mismatch".into());
    }
    use milvago_browser_agent::detection;
    detection::refresh_home(home)?;
    let checked = Store::open(home)?.load()?;
    detection::cached(&checked)?;
    use milvago_browser_agent::browser_cache as cache;
    let keys = cache::Keys::generate();
    let source = cache::source(&checked)?;
    let wire = source.to_string();
    if wire.contains("wrapped_key") || wire.contains("credential") || wire.contains("pending") {
        return Err("private data in broker input".into());
    }
    let pin = cache::Pin {
        installation: checked.device_id.clone(),
        origin: checked.server_url.clone(),
        organization_anchor: checked.public_key.clone(),
        signing_key: keys.public(),
        edition: "community".into(),
    };
    let mut journal = cache::Journal::new(pin)?;
    let catalog = checked
        .detection
        .envelope
        .as_ref()
        .ok_or("missing catalog")?;
    cache::prepare_source(&mut journal, &keys, &source, catalog)?;
    let mut restored: cache::Journal = serde_json::from_slice(&serde_json::to_vec(&journal)?)?;
    restored.invalidate()?;
    if cache::prepare(&mut restored, &keys, catalog, catalog)
        .unwrap_err()
        .to_string()
        != "browser cache requires hybrid evidence"
    {
        return Err("cache downgrade floor lost".into());
    }
    let mut invalid = source.clone();
    invalid["hybrid"]["proof"][2] = serde_json::json!("");
    if cache::prepare_source(&mut journal, &keys, &invalid, catalog).is_ok() {
        return Err("invalid policy proof accepted by broker".into());
    }
    let mut changed = serde_json::to_value(&checked)?;
    changed["hybrid"]["catalog_proof"][2] = serde_json::json!("");
    if detection::cached(&serde_json::from_value(changed)?).is_ok() {
        return Err("missing catalog signature accepted".into());
    }
    let mut profile_change = serde_json::to_value(&checked)?;
    profile_change["hybrid"]["profile"]["keyset"] = serde_json::json!("untrusted");
    if shadow::cached(&serde_json::from_value(profile_change)?).is_ok() {
        return Err("unbound profile accepted".into());
    }
    let timing = if std::env::var("MILVAGO_TLS_LOAD").as_deref() == Ok("1") {
        let start = std::time::Instant::now();
        let mut samples = Vec::new();
        let mut workers = Vec::new();
        for _ in 0..4 {
            let path = home.to_owned();
            let revision = policy.revision;
            workers.push(std::thread::spawn(move || -> Result<Vec<u128>> {
                let mut copy = Store::open(&path)?.load()?;
                let mut timings = Vec::new();
                for _ in 0..8 {
                    let before = std::time::Instant::now();
                    if shadow::refresh(&mut copy)?.revision != revision {
                        return Err("concurrent revision mismatch".into());
                    }
                    timings.push(before.elapsed().as_millis());
                }
                Ok(timings)
            }));
        }
        for thread in workers {
            samples.extend(thread.join().map_err(|_| "worker panic")??);
        }
        samples.sort_unstable();
        format!(
            " {} {} {} {}",
            samples[15],
            samples[30],
            samples[31],
            start.elapsed().as_millis()
        )
    } else {
        String::new()
    };
    hybrid::stage_renewal(home)?;
    hybrid::resume_activation(home)?;
    let expired = milvago_browser_agent::device_request(&old,"POST".parse()?,"/v5/install/reinstallation")?
        .json(&serde_json::json!({"device_id":old.device_id,"nonce":profile_id,"deployment_key":deployment})).send()?;
    if expired.status().as_u16() != 401 {
        return Err("retired certificate allowed repair".into());
    }
    if shadow::refresh(&mut old).is_ok() || shadow::cached(&old).is_ok() {
        return Err("retired credential accepted".into());
    }
    let mut retired = Store::open(home)?.load()?;
    let request = hybrid::request_recovery(home)?;
    let saved = std::fs::read(home.join("state.bin"))?;
    if hybrid::request_recovery(home)? != request
        || hybrid::stage_renewal(home).is_ok()
        || hybrid::resume_activation(home).is_ok()
        || std::fs::read(home.join("state.bin"))? != saved
    {
        return Err("recovery replaced or superseded".into());
    }
    if String::from_utf8_lossy(&request).contains("wrapped") {
        return Err("recovery exposed protected information".into());
    }
    io::stdout().write_all(&(request.len() as u32).to_be_bytes())?;
    io::stdout().write_all(&request)?;
    io::stdout().flush()?;
    let issued = fixture()?;
    if shadow::refresh(&mut retired).is_ok() {
        return Err("old certificate valid after recovery approval".into());
    }
    if hybrid::finish_recovery(home, b"{}").is_ok() {
        return Err("invalid recovery response accepted".into());
    }
    // Change a Base64 character inside the signature, away from padding.
    // The certificate still matches the local key but must fail at mTLS.
    let mut damaged: serde_json::Value = serde_json::from_slice(&issued)?;
    let mut leaf = damaged["certificate"]
        .as_str()
        .ok_or("missing recovery certificate")?
        .as_bytes()
        .to_vec();
    let index = leaf.len().checked_sub(8).ok_or("short certificate")?;
    leaf[index] = if leaf[index] == b'A' { b'B' } else { b'A' };
    damaged["certificate"] = String::from_utf8(leaf)?.into();
    if hybrid::finish_recovery(home, &serde_json::to_vec(&damaged)?).is_ok()
        || hybrid::request_recovery(home)? != request
    {
        return Err("damaged certificate accepted or recovery lost".into());
    }
    hybrid::finish_recovery(home, &issued)?;
    if hybrid::finish_recovery(home, &issued).is_ok() {
        return Err("recovery replay accepted".into());
    }
    let last = refresh()?;
    println!("{}{timing}", last.revision);
    Ok(())
}
