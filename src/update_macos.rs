//! Download signed macOS releases into private service-account staging.
//! Privileged installation requires separate authorization and validation.
#[path = "update_macos_assessment.rs"]
mod assessment;
#[cfg(all(target_os="macos",feature="portable-proxy"))]
pub(crate) use assessment::verify_apple_assessment;
#[path = "update_macos_runtime.rs"]
mod runtime;
use super::{Envelope, Path, Result};
use std::{
    fs,
    io::{ErrorKind, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
};

#[cfg(target_os = "macos")]
pub(super) fn schedule(home: &Path, edition: &str, current: &str) -> Result<bool> {
    use std::sync::{Mutex, TryLockError};
    // The watch loop also delivers browser events. Never hold it during network or disk I/O.
    static WORKER: Mutex<Option<std::thread::JoinHandle<()>>> = Mutex::new(None);
    let mut worker = match WORKER.try_lock() {
        Ok(worker) => worker,
        Err(TryLockError::WouldBlock) => return Ok(false),
        Err(_) => return Err("macOS update worker unavailable".into()),
    };
    if worker.as_ref().is_some_and(|worker| !worker.is_finished()) {
        return Ok(false);
    }
    if let Some(previous) = worker.take() {
        previous.join().map_err(|_| "macOS update worker stopped")?;
    }
    let (home, edition, current) = (home.to_owned(), edition.to_owned(), current.to_owned());
    *worker = Some(
        std::thread::Builder::new()
            .name("macos-update-fetch".into())
            .spawn(move || {
                if let Err(error) = poll(&home, &edition, &current) {
                    crate::log::info(&format!("macOS update deferred: {error}"));
                }
            })?,
    );
    Ok(false)
}

#[cfg(target_os = "macos")]
fn poll(home: &Path, edition: &str, current: &str) -> Result<()> {
    if unsafe { libc::geteuid() } == 0 {
        return Err("macOS package download requires the service account".into());
    }
    poll_enrolled(home, edition, current, assessment::assess, runtime::check_installed)
}

const NOTICE_LIMIT: usize = 32 * 1024;
const METADATA_PARTIAL: &str = "update-metadata.partial";

fn poll_enrolled(
    home: &Path,
    edition: &str,
    current: &str,
    assess: impl FnOnce(&Path) -> Result<()>,
    check_runtime: impl Fn(&[u8], &str, &str) -> Result<()>,
) -> Result<()> {
    let lease = lock_download(home)?;
    // The writer can die while syncing either the package or its metadata.
    // Reclaim only these private files, even when the next poll is offline.
    for name in ["update-package.partial", METADATA_PARTIAL] {
        if let Err(error) = remove_owned(home, name) {
            publish_offer(home, &lease, None)?;
            return Err(error);
        }
    }
    let Some(state) = super::enrolled_update_state(home)? else {
        return withdraw(home, &lease);
    };
    let trust = super::Trust::from_state(&state)?;
    let live_offer = || match super::fetch_offer(&trust, edition, "macos", current, crate::client) {
        Err(error)
            if error
                .downcast_ref::<reqwest::Error>()
                .and_then(reqwest::Error::status)
                .is_some_and(|status| matches!(status.as_u16(), 401 | 403)) =>
        {
            Ok(None)
        }
        result => result,
    };
    let Some((envelope, release, _)) = live_offer()? else {
        return withdraw(home, &lease);
    };
    let check = || -> Result<()> {
        let live = super::identity(home)?;
        if !super::same_identity(&state, &live)
            || state.authorization_generation != live.authorization_generation
            || state.update_public_key != live.update_public_key
            || state.update_public_key_next != live.update_public_key_next
            || release.expires_at <= milvago_browser_agent::Timestamp::now()
        {
            return Err("macOS campaign expired or enrollment changed".into());
        }
        Ok(())
    };
    check()?;
    let cached = cached_package(home, &release)?;
    let target = runtime::target()?;
    let fetch_runtime = || runtime::fetch(&crate::client()?, &trust, &release, target);
    let verify_runtime = |runtime: &runtime::Admission| -> Result<()> {
        if let Err(error) = check_runtime(&runtime.request, &release.version, target) {
            withdraw(home, &lease)?;
            return Err(error);
        }
        check()?;
        if runtime.expires <= milvago_browser_agent::Timestamp::now() {
            return Err("macOS runtime expired".into());
        }
        Ok(())
    };
    let mut before_transfer = None;
    if !cached {
        publish_offer(home, &lease, None)?;
        // A universal PKG can be available before the signed manifest for
        // this CPU. Validate the native requirements before transferring it.
        let Some(initial) = fetch_runtime()? else {
            return withdraw(home, &lease);
        };
        verify_runtime(&initial)?;
        before_transfer = Some(initial.request);
        let response = trust.get(crate::client, &release.artifact)?
            .timeout(std::time::Duration::from_secs(600))
            .send()?;
        if matches!(response.status().as_u16(), 401 | 403 | 404) {
            return withdraw(home, &lease);
        }
        if response.status() != reqwest::StatusCode::OK {
            return Err("macOS package download deferred".into());
        }
        stage_package(home, &release, response, &check)?;
    }
    if let Err(error) = assess(&home.join("update-package.pkg")) {
        withdraw(home, &lease)?;
        return Err(error);
    }
    // Keep the post-assessment check on cache hits and on fresh downloads.
    let Some(runtime) = fetch_runtime()? else {
        return withdraw(home, &lease);
    };
    if before_transfer.is_some_and(|earlier| earlier != runtime.request) {
        withdraw(home, &lease)?;
        return Err("macOS runtime changed during package download".into());
    }
    verify_runtime(&runtime)?;
    // Apple assessment and runtime retrieval can take time even for a cached package.
    let Some((latest, _, _)) = live_offer()? else {
        return withdraw(home, &lease);
    };
    if latest.signature != envelope.signature || latest.payload != envelope.payload {
        withdraw(home, &lease)?;
        return Err("macOS campaign changed before publication".into());
    }
    check()?;
    let name = "update-runtime.json";
    let mut previous = Vec::new();
    if let Some(file) = open_owned(home, name)? {
        file.take(16385).read_to_end(&mut previous)?;
    }
    if previous != runtime.request {
        publish_offer(home, &lease, None)?;
        lease.write_metadata(home, name, &runtime.request)?;
    }
    if runtime.expires <= milvago_browser_agent::Timestamp::now() || check().is_err() {
        withdraw(home, &lease)?;
        return Err("macOS campaign expired or enrollment changed before publication".into());
    }
    publish_offer(home, &lease, Some(&envelope))
}

// Called by the bounded privileged admission worker, using its protected
// provision and registration records. Service-owned files are hints only.
#[cfg(any(all(target_os="macos",feature="portable-proxy"),all(test,unix)))]
pub(crate) fn confirm_native_campaign(
    settings: crate::config::Config,
    provision: &crate::bootstrap::InstallerProvision,
    registration: &crate::State,
    installed: &str,
    notice: &[u8],
    staged_runtime: &[u8],
    stage_package: impl FnOnce(&super::Release) -> Result<()>,
    guard: impl Fn() -> Result<()>,
) -> Result<(super::Release, Vec<u8>)> {
    use crate::maintenance_diagnostic::check;
    let guard = || check(c"campaign_guard", guard());
    guard()?;
    let edition = crate::extension_update::EDITION;
    if provision.edition != edition || provision.platform != "macos" || registration.credential.is_empty()
        || notice.len() > NOTICE_LIMIT || staged_runtime.len() > 16384 {
        return check(c"campaign_registration", Err("macOS campaign registration mismatch".into()));
    }
    let anchor = super::ReleaseAnchor {
        update_public_key: provision.update_public_key.clone(),
        server_url: provision.server_url.clone(),
    };
    check(c"release_trust_anchor", anchor.validate())?;
    let trust = super::anchored(anchor, registration);
    #[cfg(feature="hybrid-channel")]
    let trust={let mut bound=trust;bound.bind(registration,&provision.policy_public_key)?;bound};
    if let Some(problem) = settings.problem { return check(c"transport_configuration", Err(problem.into())); }
    let client = check(c"transport_configuration", crate::client_with_config(settings))?;
    let eligible = || -> Result<super::Release> {
        guard()?;
        let (envelope, release, _) = super::fetch_offer(&trust, edition, "macos", installed, || Ok(client.clone()))?
            .ok_or("no eligible macOS release")?;
        if serde_json::to_vec(&envelope)? != notice { return Err("macOS campaign changed".into()); }
        guard()?;
        Ok(release)
    };
    let release = check(c"first_live_offer", eligible())?;
    let target = check(c"runtime_target", runtime::target())?;
    let live_runtime = || -> Result<runtime::Admission> {
        runtime::fetch(&client, &trust, &release, target)?
            .ok_or_else(|| "macOS runtime was withdrawn".into())
    };
    let runtime = check(c"live_runtime_manifest", live_runtime())?;
    if runtime.request != staged_runtime { return check(c"cached_manifest_match", Err("staged macOS runtime differs from live release".into())); }
    guard()?;
    check(c"staged_package", stage_package(&release))?;
    check(c"second_live_offer", eligible())?;
    // The universal offer binds the PKG, not the per-CPU runtime. Its signed
    // envelope can be replaced independently while Apple assesses the copy.
    let latest = check(c"second_live_runtime", live_runtime())?;
    guard()?;
    if latest.request != runtime.request {
        return check(c"final_manifest_match", Err("macOS runtime changed during package assessment".into()));
    }
    let now = milvago_browser_agent::Timestamp::now();
    if release.expires_at <= now || runtime.expires <= now {
        return check(c"runtime_expiry", Err("macOS campaign or runtime expired".into()));
    }
    Ok((release, runtime.request))
}

fn withdraw(home: &Path, lease: &DownloadLease) -> Result<()> {
    publish_offer(home, lease, None)?;
    remove_owned(home, "update-runtime.json")?;
    remove_owned(home, "update-package.partial")?;
    remove_owned(home, "update-package.pkg")
}

fn check_private(file: &fs::File) -> Result<()> {
    let info = file.metadata()?;
    if !info.is_file()
        || info.nlink() != 1
        || info.uid() != unsafe { libc::geteuid() }
        || info.mode() & 0o7777 != 0o600
    {
        return Err("unexpected macOS update file".into());
    }
    Ok(())
}

fn open_owned(home: &Path, name: &str) -> Result<Option<fs::File>> {
    match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(home.join(name))
    {
        Ok(file) => {
            check_private(&file)?;
            Ok(Some(file))
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn remove_owned(home: &Path, name: &str) -> Result<()> {
    if open_owned(home, name)?.is_some() {
        fs::remove_file(home.join(name))?;
        fs::File::open(home)?.sync_all()?;
    }
    Ok(())
}

// A concurrently forked child can retain the open file description until
// exec, even with CLOEXEC. End ownership when this download actually ends.
struct DownloadLease(fs::File);
impl DownloadLease {
    // The manifest and the notice are published sequentially under this lock.
    // One fixed temporary name makes both writes recoverable without globbing
    // for other workers' private temporary files after a crash.
    fn write_metadata(&self, home: &Path, name: &str, bytes: &[u8]) -> Result<()> {
        let partial = home.join(METADATA_PARTIAL);
        if let Err(error) = crate::replace_with(&partial, &home.join(name), bytes) {
            // An exclusive create may have failed before we wrote anything.
            if !error.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == ErrorKind::AlreadyExists) {
                remove_owned(home, METADATA_PARTIAL)?;
            }
            return Err(error);
        }
        Ok(())
    }
}

impl Drop for DownloadLease {
    fn drop(&mut self) {
        let _ = fs2::FileExt::unlock(&self.0);
    }
}

fn lock_download(home: &Path) -> Result<DownloadLease> {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(home.join("update-download.lock"))?;
    check_private(&file)?;
    fs2::FileExt::try_lock_exclusive(&file)?;
    Ok(DownloadLease(file))
}

pub(crate) fn copy_verified(
    release: &super::Release,
    input: impl Read,
    mut output: impl std::io::Write,
) -> Result<()> {
    use sha2::{Digest, Sha256};
    let mut input = input.take(release.size + 1);
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 32768];
    let mut total = 0u64;
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total += count as u64;
        if total > release.size {
            return Err("oversized macOS package".into());
        }
        output.write_all(&buffer[..count])?;
        hash.update(&buffer[..count]);
    }
    let digest: String = hash
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if total != release.size || digest != release.sha256 {
        return Err("macOS package checksum mismatch".into());
    }
    Ok(())
}

fn cached_package(home: &Path, release: &super::Release) -> Result<bool> {
    let Some(file) = open_owned(home, "update-package.pkg")? else {
        return Ok(false);
    };
    Ok(file.metadata()?.len() == release.size
        && copy_verified(release, file, std::io::sink()).is_ok())
}

// Under the download lock, the single partial is recoverable after process death.
fn stage_package(
    home: &Path,
    release: &super::Release,
    input: impl Read,
    check: &dyn Fn() -> Result<()>,
) -> Result<()> {
    let partial = "update-package.partial";
    remove_owned(home, partial)?;
    let path = home.join(partial);
    let mut file = crate::private_file(&path, true)?;
    let result = (|| {
        copy_verified(release, input, &mut file)?;
        file.sync_all()?;
        check()?;
        fs::rename(&path, home.join("update-package.pkg"))?;
        fs::File::open(home)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        remove_owned(home, partial)?;
    }
    result
}

fn publish_offer(home: &Path, lease: &DownloadLease, envelope: Option<&Envelope>) -> Result<()> {
    let name = "update-campaign.json";
    let Some(envelope) = envelope else {
        return remove_owned(home, name);
    };
    let bytes = serde_json::to_vec(envelope)?;
    if bytes.len() > NOTICE_LIMIT {
        return Err("oversized macOS campaign notification".into());
    }
    // A damaged private hint must not prevent a new verified offer. Compare
    // at most one byte past the new notice so a matching prefix never wins.
    if let Some(file) = open_owned(home, name)? {
        let mut previous = Vec::new();
        file.take(bytes.len() as u64 + 1).read_to_end(&mut previous)?;
        if previous == bytes {
            return Ok(());
        }
    }
    lease.write_metadata(home, name, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn macos_download_lease_ends_even_if_a_child_still_holds_the_descriptor() {
        let dir = tempfile::tempdir().unwrap();
        let lease = lock_download(dir.path()).unwrap();
        // dup and fork retain the same open file description on Unix.
        let inherited = lease.0.try_clone().unwrap();
        assert!(lock_download(dir.path()).is_err());
        drop(lease);
        let next = lock_download(dir.path()).unwrap();
        drop(inherited);
        assert!(lock_download(dir.path()).is_err());
        drop(next);
        lock_download(dir.path()).unwrap();
    }

    #[test]
    fn macos_poll_leaves_active_or_untrusted_partial_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let poll = || poll_enrolled(home, crate::extension_update::EDITION, "0.8.21",
            |_| panic!("unexpected package"), |_, _, _| panic!("unexpected runtime"));
        let lease = lock_download(home).unwrap();
        let partial = home.join("update-package.partial");
        let other = home.join("unrelated");
        crate::atomic_private(&partial, b"still downloading").unwrap();
        assert!(poll().is_err());
        assert_eq!(fs::read(&partial).unwrap(), b"still downloading");
        drop(lease);
        fs::rename(&partial, &other).unwrap();
        let marker = home.join("update-campaign.json");
        for link in [false, true] {
            if link {
                symlink(&other, &partial).unwrap();
            } else {
                fs::hard_link(&other, &partial).unwrap();
            }
            crate::atomic_private(&marker, b"previous").unwrap();
            assert!(poll().is_err());
            assert!(!marker.exists());
            assert_eq!(fs::symlink_metadata(&partial).unwrap().is_symlink(), link);
            assert_eq!(fs::read(&other).unwrap(), b"still downloading");
            fs::remove_file(&partial).unwrap();
            assert!(lock_download(home).is_ok());
        }
    }

    #[test]
    fn macos_metadata_cleanup_requires_exclusive_ownership() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let partial = home.join(METADATA_PARTIAL);
        let unrelated = home.join("update-runtime.00000000-0000-4000-8000-000000000000.tmp");
        let marker = home.join("update-campaign.json");
        let poll = || poll_enrolled(home, crate::extension_update::EDITION, "0.8.21",
            |_| panic!("unexpected package"), |_,_,_| panic!("unexpected runtime"));
        let lease = lock_download(home).unwrap();
        crate::atomic_private(&partial, b"still writing").unwrap();
        crate::atomic_private(&marker, b"previous").unwrap();
        assert!(poll().is_err());
        assert_eq!(fs::read(&partial).unwrap(), b"still writing");
        assert_eq!(fs::read(&marker).unwrap(), b"previous");
        drop(lease);
        fs::rename(&partial, &unrelated).unwrap();
        for link in [false, true] {
            if link {
                symlink(&unrelated, &partial).unwrap();
            } else {
                fs::hard_link(&unrelated, &partial).unwrap();
            }
            crate::atomic_private(&marker, b"previous").unwrap();
            assert!(poll().is_err());
            assert!(!marker.try_exists().unwrap());
            assert_eq!(fs::symlink_metadata(&partial).unwrap().is_symlink(), link);
            assert_eq!(fs::read(&unrelated).unwrap(), b"still writing");
            fs::remove_file(&partial).unwrap();
        }
        crate::atomic_private(&partial, b"interrupted").unwrap();
        // Cleanup precedes loading enrollment, so no network is needed.
        poll().unwrap();
        assert!(!partial.try_exists().unwrap());
        assert_eq!(fs::read(&unrelated).unwrap(), b"still writing");
        assert!(lock_download(home).is_ok());
    }

    #[test]
    fn macos_metadata_write_failure_preserves_previous_notice() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let lease = lock_download(home).unwrap();
        let marker = home.join("update-campaign.json");
        let partial = home.join(METADATA_PARTIAL);
        crate::atomic_private(&marker, b"previous").unwrap();
        let before = fs::metadata(&marker).unwrap().ino();
        symlink(&marker, &partial).unwrap();
        let offer = Envelope { payload: "next".into(), signature: "test".into() };
        assert!(publish_offer(home, &lease, Some(&offer)).is_err());
        assert!(partial.is_symlink());
        assert_eq!(fs::metadata(&marker).unwrap().ino(), before);
        assert_eq!(fs::read(&marker).unwrap(), b"previous");
        fs::remove_file(&partial).unwrap();
        crate::atomic_private(&partial, b"unexpected").unwrap();
        assert!(publish_offer(home, &lease, Some(&offer)).is_err());
        assert_eq!(fs::read(&partial).unwrap(), b"unexpected");
        assert_eq!(fs::metadata(&marker).unwrap().ino(), before);
        fs::remove_file(&partial).unwrap();
        // A failed rename after writing must not leave the temporary file.
        fs::create_dir(home.join("update-runtime.json")).unwrap();
        assert!(lease.write_metadata(home, "update-runtime.json", b"fixture").is_err());
        assert!(!partial.try_exists().unwrap());
        assert!(home.join("update-runtime.json").is_dir());
        publish_offer(home, &lease, Some(&offer)).unwrap();
        assert_eq!(fs::read(&marker).unwrap(), serde_json::to_vec(&offer).unwrap());
        assert!(!partial.try_exists().unwrap());
    }

    #[test]
    fn macos_poll_confirms_live_offer_before_publishing_and_honors_pause() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        use ed25519_dalek::{Signer, SigningKey};
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        let edition = crate::extension_update::EDITION;
        let data = b"xar!synthetic-only";
        let digest = crate::sha256_hex(data);
        let path = format!("/v2/update/artifact/{digest}");
        let key = SigningKey::from_bytes(&[91; 32]);
        let release = super::super::Release {
            format: "pkg".into(),
            edition: edition.into(),
            platform: "macos".into(),
            version: "0.8.23".into(),
            protocol: 2,
            sha256: digest,
            size: data.len() as u64,
            expires_at: milvago_browser_agent::Timestamp::now() + time::Duration::hours(1),
            artifact: path.clone(),
            rollback_from: vec![],
        };
        let raw = serde_json::to_vec(&release).unwrap();
        let envelope = serde_json::to_vec(&Envelope {
            payload: STANDARD.encode(&raw),
            signature: STANDARD.encode(key.sign(&raw).to_bytes()),
        })
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap();
        let state = crate::State {
            server_url: origin,
            credential: "synthetic-credential".into(),
            device_id: uuid::Uuid::new_v4().to_string(),
            update_public_key: Some(STANDARD.encode(key.verifying_key().as_bytes())),
            ..Default::default()
        };
        crate::Store::open(&home).unwrap().save(&state).unwrap();
        // This fixture has a legacy credential and no authenticated channel.
        // A pinned build must stop before fetching the anchor or publishing anything.
        if option_env!("MILVAGO_HYBRID_BOOTSTRAP").is_some() {
            let partial = home.join("update-package.partial");
            crate::atomic_private(&partial, b"interrupted").unwrap();
            listener.set_nonblocking(true).unwrap();
            let error = poll_enrolled(&home, edition, "0.8.21",
                |_| panic!("unexpected package"), |_, _, _| panic!("unexpected runtime")).unwrap_err();
            assert_eq!(error.to_string(), "missing trusted updater channel");
            assert!(!partial.exists(), "orphan survived a disconnected poll");
            assert_eq!(listener.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
            for name in ["update-campaign.json", "update-package.pkg", "update-package.partial", METADATA_PARTIAL, "update-runtime.json"] {
                assert!(!home.join(name).try_exists().unwrap());
            }
            assert!(lock_download(&home).is_ok());
            return;
        }
        let runtime_payload = serde_json::to_vec(&serde_json::json!({
            "schema":2,"kind":"macos-runtime-release","edition":edition,"release":release.version,
            "platform":"macos","architectures":[if cfg!(target_arch="aarch64") {"aarch64-apple-darwin"} else {"x86_64-apple-darwin"}],
            "expires_at":release.expires_at
        })).unwrap();
        let mut message = b"milvago.macos-runtime-release.v2\0".to_vec();
        message.extend_from_slice(&runtime_payload);
        let runtime = serde_json::to_vec(&Envelope {
            payload: STANDARD.encode(runtime_payload),
            signature: STANDARD.encode(key.sign(&message).to_bytes()),
        }).unwrap();
        let mut changed: serde_json::Value = serde_json::from_slice(&message[b"milvago.macos-runtime-release.v2\0".len()..]).unwrap();
        changed["expires_at"] = serde_json::json!(release.expires_at + time::Duration::minutes(1));
        let changed = serde_json::to_vec(&changed).unwrap();
        let changed_message = [b"milvago.macos-runtime-release.v2\0".as_slice(), &changed].concat();
        let changed_runtime = serde_json::to_vec(&Envelope {
            payload: STANDARD.encode(changed),
            signature: STANDARD.encode(key.sign(&changed_message).to_bytes()),
        }).unwrap();
        let response = envelope.clone();
        let worker = std::thread::spawn(move || {
            let anchor = ("/v2/update/anchor", "204 No Content", &[][..]);
            let offer = ("/v2/update", "200 OK", response.as_slice());
            let package = (path.as_str(), "200 OK", data.as_slice());
            let manifest = (path.as_str(), "200 OK", runtime.as_slice());
            let replaced = (path.as_str(), "200 OK", changed_runtime.as_slice());
            let missing = (path.as_str(), "404 Not Found", &[][..]);
            let deferred = (path.as_str(), "503 Service Unavailable", &[][..]);
            let pause = ("/v2/update", "204 No Content", &[][..]);
            let busy = ("/v2/update", "503 Service Unavailable", &[][..]);
            let revoked = ("/v2/update", "403 Forbidden", &[][..]);
            for (expected, status, body) in [
                anchor, offer, missing, // no runtime for this CPU
                anchor, offer, manifest, // native checks fail before transfer
                anchor, offer, manifest, package, replaced, // signed runtime changed
                anchor, offer, manifest, package, manifest, pause, // paused during transfer
                anchor, offer, manifest, package, manifest, offer, // successful publication
                offer, manifest, offer, replaced, // same PKG, newly signed runtime during assessment
                offer, manifest, offer, missing, // runtime withdrawn while copying
                offer, manifest, offer, deferred, // final runtime check unavailable
                offer, manifest, offer, manifest, // privileged reauthorization from installation records
                offer, // stale service notification
                offer, manifest, pause, // pause during privileged admission
                anchor, offer, manifest, offer, // repair a damaged notice on cache hit
                anchor, busy, // preserve the cache during a transient outage
                anchor, offer, deferred, // runtime temporarily unavailable on cache hit
                anchor, offer, manifest, revoked, // revoked during a cached package assessment
                anchor, offer, manifest, package, // an invalid Apple signature withdraws the copy
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                    .unwrap();
                let mut reader = BufReader::new(&stream);
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                assert_eq!(first, format!("GET {expected} HTTP/1.1\r\n"));
                let headers: Vec<_> = reader
                    .lines()
                    .map(|line| line.unwrap())
                    .take_while(|line| !line.is_empty())
                    .collect();
                assert!(headers.iter().any(|line| {
                    line.eq_ignore_ascii_case("authorization: Bearer synthetic-credential")
                }));
                if expected == path {
                    let header = format!("x-milvago-runtime-target: {}", runtime::target().unwrap());
                    let targets: Vec<_> = headers.iter().filter(|h| h.to_ascii_lowercase()
                        .starts_with("x-milvago-runtime-target:")).collect();
                    if body == data {
                        assert!(targets.is_empty());
                    } else {
                        assert_eq!(targets.len(), 1, "runtime must precede package download");
                        assert!(targets[0].eq_ignore_ascii_case(&header));
                    }
                }
                write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .unwrap();
                stream.write_all(body).unwrap();
            }
        });
        let run = || {
            poll_enrolled(&home, edition, "0.8.21", |path| {
                assert_eq!(fs::read(path)?, data);
                Ok(())
            }, |request, version, target| {
                let value: serde_json::Value = serde_json::from_slice(request)?;
                assert_eq!(value["schema"], 1);
                assert_eq!(version, "0.8.23");
                assert_eq!(target, runtime::target()?);
                Ok(())
            })
        };
        let marker = home.join("update-campaign.json");
        let package = home.join("update-package.pkg");
        let empty = || {
            for name in ["update-campaign.json", "update-package.pkg", "update-package.partial", METADATA_PARTIAL, "update-runtime.json"] {
                assert!(!home.join(name).try_exists().unwrap());
            }
        };
        run().unwrap();
        empty();
        let refused = poll_enrolled(&home, edition, "0.8.21", |_| panic!("unexpected package"),
            |_, _, _| Err("wrong native identity".into()));
        assert_eq!(refused.unwrap_err().to_string(), "wrong native identity");
        empty();
        assert_eq!(run().unwrap_err().to_string(), "macOS runtime changed during package download");
        empty();
        run().unwrap();
        empty();
        run().unwrap();
        assert_eq!(fs::read(&marker).unwrap(), envelope);
        assert_eq!(fs::read(&package).unwrap(), data);
        let runtime: serde_json::Value = serde_json::from_slice(&fs::read(home.join("update-runtime.json")).unwrap()).unwrap();
        assert_eq!(runtime["release_public_key"], state.update_public_key.as_deref().unwrap());
        let provision = crate::bootstrap::InstallerProvision {
            server_url: state.server_url.clone(), policy_public_key: String::new(),
            update_public_key: state.update_public_key.clone().unwrap(), bootstrap_token: String::new(),
            profile_id: uuid::Uuid::new_v4(), edition: edition.into(), platform: "macos".into(),
            version: "0.8.21".into(), expires_at: milvago_browser_agent::Timestamp::now()
        };
        // A bogus key/origin in service state must never authorize a privileged fetch.
        let registration = crate::State { credential: state.credential.clone(), server_url: "http://127.0.0.1:1".into(),
            update_public_key: Some(STANDARD.encode([0;32])), ..Default::default() };
        let staged = fs::read(home.join("update-runtime.json")).unwrap();
        let confirm = |notice: &[u8]| confirm_native_campaign(crate::config::Config::default(), &provision, &registration, "0.8.21", notice, &staged, |release| {assert_eq!(release.size, data.len() as u64); Ok(())}, || Ok(()));
        for reason in ["macOS runtime changed during package assessment", "macOS runtime was withdrawn",
                       "macOS runtime manifest unavailable"] {
            let error = confirm(&envelope).err().expect("unconfirmed runtime was admitted");
            assert_eq!(error.to_string(), reason);
            assert_eq!(fs::read(&marker).unwrap(), envelope);
            assert_eq!(fs::read(&package).unwrap(), data);
            assert_eq!(fs::read(home.join("update-runtime.json")).unwrap(), staged);
        }
        assert_eq!(confirm(&envelope).unwrap().1, staged);
        assert!(confirm(b"{}").is_err());
        assert!(confirm(&envelope).is_err());
        let partial = home.join("update-package.partial");
        let inode = fs::metadata(&package).unwrap().ino();
        crate::atomic_private(&marker, &[0; 32769]).unwrap();
        run().unwrap();
        assert_eq!(fs::metadata(&package).unwrap().ino(), inode);
        assert_eq!(fs::read(&marker).unwrap(), envelope);
        assert_eq!(fs::read(home.join("update-runtime.json")).unwrap(), staged);
        for _ in 0..2 {
            // A previous worker died while staging another package. The
            // complete cached release must survive both transient failures.
            crate::atomic_private(&partial, b"interrupted").unwrap();
            assert!(run().is_err());
            assert!(!partial.exists(), "orphan survived a deferred poll");
            assert_eq!(fs::metadata(&package).unwrap().ino(), inode);
            assert_eq!(fs::read(&marker).unwrap(), envelope);
            assert_eq!(fs::read(&package).unwrap(), data);
            assert_eq!(fs::read(home.join("update-runtime.json")).unwrap(), staged);
        }
        crate::atomic_private(&marker, &[0; 32769]).unwrap();
        run().unwrap();
        assert!(!marker.exists() && !package.exists());
        assert!(poll_enrolled(&home, edition, "0.8.21", |_| Err("wrong team".into()), |_,_,_| Ok(())).is_err());
        assert!(!marker.exists() && !package.exists());
        assert_eq!(
            crate::Store::open(&home).unwrap().load().unwrap().device_id,
            state.device_id
        );
        worker.join().unwrap();
    }

    #[test]
    fn macos_update_download_recovers_partial_and_preserves_previous_package() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let owner = lock_download(home).unwrap();
        assert!(lock_download(home).is_err());
        let data = b"xar!synthetic";
        let release = super::super::Release {
            format: "pkg".into(),
            edition: "community".into(),
            platform: "macos".into(),
            version: "0.8.23".into(),
            protocol: 2,
            sha256: crate::sha256_hex(data),
            size: data.len() as u64,
            expires_at: milvago_browser_agent::Timestamp::now() + time::Duration::hours(1),
            artifact: String::new(),
            rollback_from: vec![],
        };
        let check = || Ok(());
        let partial = crate::private_file(&home.join("update-package.partial"), true).unwrap();
        drop(partial);
        stage_package(home, &release, &data[..], &check).unwrap();
        assert!(cached_package(home, &release).unwrap());
        for wrong in [&b""[..], &b"xar!truncated"[..], &b"xar!synthetic+"[..]] {
            assert!(stage_package(home, &release, wrong, &check).is_err());
            assert_eq!(fs::read(home.join("update-package.pkg")).unwrap(), data);
            assert!(!home.join("update-package.partial").exists());
        }
        assert!(
            stage_package(
                home,
                &release,
                &data[..],
                &|| Err("campaign expired".into())
            )
            .is_err()
        );
        assert!(cached_package(home, &release).unwrap());
        withdraw(home, &owner).unwrap();
        assert!(!cached_package(home, &release).unwrap());
    }

    #[test]
    fn macos_oversized_notice_cannot_prevent_withdrawal() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let marker = home.join("update-campaign.json");
        let runtime = home.join("update-runtime.json");
        let package = home.join("update-package.pkg");
        crate::atomic_private(&marker, &[0; 32769]).unwrap();
        crate::atomic_private(&runtime, b"stale").unwrap();
        crate::atomic_private(&package, b"stale").unwrap();
        poll_enrolled(home, crate::extension_update::EDITION, "0.8.21",
            |_| panic!("unexpected package"), |_, _, _| panic!("unexpected runtime")).unwrap();
        for path in [marker, runtime, package] {
            assert!(!path.try_exists().unwrap());
        }
    }

    #[test]
    fn macos_campaign_size_limit_applies_to_the_new_notice() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let lease = lock_download(home).unwrap();
        let path = home.join("update-campaign.json");
        let mut offer = Envelope { payload: String::new(), signature: "fixture".into() };
        offer.payload = "a".repeat(32768 - serde_json::to_vec(&offer).unwrap().len());
        publish_offer(home, &lease, Some(&offer)).unwrap();
        let before = fs::metadata(&path).unwrap();
        assert_eq!(before.len(), 32768);
        let bytes = fs::read(&path).unwrap();
        let mut damaged = bytes.clone();
        damaged.push(0);
        crate::atomic_private(&path, &damaged).unwrap();
        publish_offer(home, &lease, Some(&offer)).unwrap();
        assert_eq!(fs::read(&path).unwrap(), bytes);
        let repaired = fs::metadata(&path).unwrap().ino();
        offer.payload.push('a');
        assert!(publish_offer(home, &lease, Some(&offer)).is_err());
        assert_eq!(fs::metadata(&path).unwrap().ino(), repaired);
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert!(!home.join(METADATA_PARTIAL).try_exists().unwrap());
    }

    #[test]
    fn macos_oversized_notice_still_requires_a_private_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let lease = lock_download(home).unwrap();
        let path = home.join("update-campaign.json");
        let other = home.join("other");
        let offer = Envelope { payload: "fixture".into(), signature: "signature".into() };
        crate::atomic_private(&other, &[0; 32769]).unwrap();
        let refused = || {
            assert!(publish_offer(home, &lease, None).is_err());
            assert!(publish_offer(home, &lease, Some(&offer)).is_err());
            assert_eq!(fs::read(&path).unwrap(), vec![0; 32769]);
        };
        fs::hard_link(&other, &path).unwrap();
        refused();
        fs::remove_file(&path).unwrap();
        fs::rename(&other, &path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        refused();
    }

    #[test]
    fn macos_update_service_offer_is_idempotent_and_withdrawn_on_pause() {
        let dir = tempfile::tempdir().unwrap();
        let lease = lock_download(dir.path()).unwrap();
        let path = dir.path().join("update-campaign.json");
        let envelope = Envelope {
            payload: "fixture".into(),
            signature: "fixture-signature".into(),
        };
        publish_offer(dir.path(), &lease, None).unwrap();
        publish_offer(dir.path(), &lease, Some(&envelope)).unwrap();
        let meta = fs::metadata(&path).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        publish_offer(dir.path(), &lease, Some(&envelope)).unwrap();
        assert_eq!(meta.ino(), fs::metadata(&path).unwrap().ino());
        assert_eq!(
            fs::read(&path).unwrap(),
            serde_json::to_vec(&envelope).unwrap()
        );
        publish_offer(dir.path(), &lease, None).unwrap();
        assert!(!path.exists());
        let other = dir.path().join("unrelated");
        fs::write(&other, b"original").unwrap();
        symlink(&other, &path).unwrap();
        assert!(publish_offer(dir.path(), &lease, Some(&envelope)).is_err());
        assert!(publish_offer(dir.path(), &lease, None).is_err());
        assert_eq!(fs::read(other).unwrap(), b"original");
    }
}
