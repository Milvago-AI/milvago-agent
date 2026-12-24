//! One process per enrolled test device. The parent releases each wave only
//! after every child has finished the preceding one.
use milvago_browser_agent::{Result, State, Store, hybrid, shadow};
use std::io::{self, Read, Write};
use std::time::Instant;

pub(super) fn run() -> Result<()> {
    hybrid::use_ephemeral_probe_key();
    let (pins, org, public_key, installation, secret, deployment, proxy): (
        serde_json::Value,
        String,
        String,
        String,
        String,
        String,
        Option<String>,
    ) = serde_json::from_slice(&super::fixture()?)?;
    for address in [pins["enrollment"].as_str(), pins["operational"].as_str()]
        .into_iter()
        .chain(proxy.as_deref().map(Some))
    {
        let url = milvago_browser_agent::trusted_url(address.ok_or("missing fleet address")?)?;
        if url.host_str() != Some("127.0.0.1") {
            return Err("loopback fixture required".into());
        }
    }
    let first = hybrid::FirstContact::parse(&pins.to_string())?;
    let home = tempfile::tempdir()?;
    let path = home.path().canonicalize()?;
    let proxy = proxy.map(|url| url.parse()).transpose()?;
    let origin = milvago_browser_agent::trusted_url("https://legacy.invalid")?;
    let response = first.request(&origin, "/v2/install", proxy.clone())?
        .bearer_auth(deployment)
        .json(&serde_json::json!({"installation_id":installation,"installation_secret":secret,
          "hostname":"synthetic-fleet","platform":"linux","version":"0.8.22","capabilities":["browser.navigation"]}))
        .send()?;
    if response.status().as_u16() != 201 {
        return Err(format!("fleet enrollment {}", response.status()).into());
    }
    let mut raw = Vec::new();
    response.take(16385).read_to_end(&mut raw)?;
    if raw.len() > 16384 {
        return Err("fleet enrollment oversized".into());
    }
    let result: serde_json::Value = serde_json::from_slice(&raw)?;
    let id = result["device_id"].as_str().ok_or("missing device")?;
    let token = result["credential"].as_str().ok_or("missing credential")?;
    if id.len() != 36 || token.len() != 43 {
        return Err("invalid fleet identity".into());
    }
    io::stdout().write_all(id.as_bytes())?;
    io::stdout().flush()?;
    let mut decision = [0];
    io::stdin().read_exact(&mut decision)?;
    if decision != [1] {
        return Err("missing approval".into());
    }
    let initial = State {
        server_url: "https://legacy.invalid".into(),
        public_key,
        device_id: id.to_owned(),
        credential: token.to_owned(),
        ..Default::default()
    };
    Store::open(&path)?.save(&initial)?;
    let signed = first.fetch(&initial, proxy.clone())?;
    hybrid::stage_signed(&path, &initial, signed, proxy)?;
    hybrid::resume_activation(&path)?;
    drop(initial);
    let mut device = Store::open(&path)?.load()?;
    if device.hybrid.is_none() || !device.credential.starts_with("mtls-v1:") {
        return Err("fleet device not activated".into());
    }
    let mut retired = None;
    let mut out = io::stdout().lock();
    out.write_all(b"R")?;
    out.flush()?;
    for _ in 0..32 {
        let mut command = [0];
        io::stdin().read_exact(&mut command)?;
        let started = Instant::now();
        let policy = match command[0] {
            b'Q' => return Ok(()),
            b'F' => shadow::refresh(&mut device)?,
            b'T' => {
                let (old, next, accept): (String, String, bool) =
                    serde_json::from_slice(&super::fixture()?)?;
                let der = super::fixture()?;
                let state_file = path.join("state.bin");
                let previous = std::fs::read(&state_file)?;
                let result = hybrid::rotate_server_root(&path, &old, &next, &der);
                if accept {
                    result?;
                    let new = Store::open(&path)?.load()?;
                    if new.credential == device.credential
                        || new.device_id != id
                        || new.hybrid.is_none()
                    {
                        return Err(
                            "server root change lost the device or reused its generation".into(),
                        );
                    }
                    device = new;
                } else if result.is_ok() || previous != std::fs::read(&state_file)? {
                    return Err("invalid transition accepted or modified agent state".into());
                }
                out.write_all(b"T")?;
                out.flush()?;
                continue;
            }
            b'S' => {
                hybrid::stage_renewal(&path)?;
                out.write_all(b"S")?;
                out.flush()?;
                continue;
            }
            b'V' => {
                // A revocation while pending must block activation and recovery.
                let state_file = path.join("state.bin");
                let previous = std::fs::read(&state_file)?;
                if hybrid::resume_activation(&path).is_ok()
                    || previous != std::fs::read(state_file)?
                {
                    return Err("revoked activation changed the installation".into());
                }
                out.write_all(b"V")?;
                out.flush()?;
                continue;
            }
            b'K' => {
                require_retired(retired.take().as_ref().ok_or("no previous identity")?)?;
                out.write_all(b"K")?;
                out.flush()?;
                continue;
            }
            b'N' | b'A' => {
                // A separate staging command lets a second API finish the renewal.
                if command[0] == b'N' {
                    hybrid::stage_renewal(&path)?;
                }
                hybrid::resume_activation(&path)?;
                require_retired(&device)?;
                retired = (command[0] == b'A').then_some(device);
                device = Store::open(&path)?.load()?;
                if device.device_id != id || device.hybrid.is_none() {
                    return Err("renewal changed the installation".into());
                }
                shadow::refresh(&mut device)?
            }
            b'R' => {
                if shadow::cached(&device).is_err()
                    || shadow::refresh(&mut device).is_ok()
                    || device.shadow_online
                    || shadow::cached(&device).is_ok()
                {
                    return Err("revocation did not invalidate the policy".into());
                }
                out.write_all(b"D")?;
                out.flush()?;
                continue;
            }
            b'X' => {
                let previous = serde_json::to_vec(&device.hybrid)?;
                if shadow::refresh(&mut device).is_ok()
                    || device.shadow_online
                    || serde_json::to_vec(&device.hybrid)? != previous
                {
                    return Err("foreign proof accepted or changed policy cache".into());
                }
                shadow::cached(&device)?
            }
            _ => return Err("invalid fleet command".into()),
        };
        let elapsed = u64::try_from(started.elapsed().as_micros())?;
        if policy.version != 5
            || policy.revision == 0
            || policy.config["dlp_context"]["device_id"] != device.device_id
            || policy.config["dlp_context"]["organization_id"] != org
        {
            return Err("policy belongs to a different device".into());
        }
        out.write_all(&policy.revision.to_be_bytes())?;
        out.write_all(&elapsed.to_be_bytes())?;
        out.flush()?;
    }
    Err("too many qualification waves".into())
}

fn require_retired(previous: &State) -> Result<()> {
    let response =
        milvago_browser_agent::device_request(previous, "GET".parse()?, "/v5/profile")?.send()?;
    if response.status().as_u16() != 401 {
        return Err("retired credential still accepted".into());
    }
    Ok(())
}
