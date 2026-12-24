//! Deposit an authorized payload with Apple Installer. An Apple receipt
//! establishes the deposited version only. Native import verifies its contents.
use super::{Path, Result, RootDirectory, campaign_package, refused};
use crate::update::Release;
use std::{
    ffi::CStr,
    io::{Read, Write},
    os::fd::AsRawFd,
};

pub(super) fn version(text: &str) -> Result<[u16; 3]> {
    let mut parts = text.split('.');
    let mut value = [0; 3];
    for slot in &mut value {
        let part = parts.next().ok_or_else(refused)?;
        if part.is_empty()
            || part.len() > 5
            || part.len() > 1 && part.starts_with('0')
            || !part.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(refused());
        }
        *slot = part.parse()?;
    }
    if parts.next().is_some() {
        return Err(refused());
    }
    Ok(value)
}

fn receipt(raw: &str, edition: &str) -> Result<[u16; 3]> {
    if !matches!(edition, "commercial" | "community") {
        return Err(refused());
    }
    package_receipt(raw, &format!("ai.milvago.{edition}.initial-payload"), BASE_LOCATION)
}

const BASE_LOCATION: &str = "Library/Application Support/Milvago Installer";

fn package_receipt(raw: &str, id: &str, location: &str) -> Result<[u16; 3]> {
    if raw.len() > 4096 {
        return Err(refused());
    }
    let mut lines = std::collections::BTreeMap::new();
    for line in raw.lines() {
        let (key, value) = line.split_once(": ").ok_or_else(refused)?;
        if lines.insert(key, value).is_some() {
            return Err(refused());
        }
    }
    if lines.len() != 5
        || lines.get("package-id") != Some(&id)
        || lines.get("volume") != Some(&"/")
        || lines.get("location") != Some(&location)
        || !lines
            .get("install-time")
            .is_some_and(|time| time.parse::<u64>().is_ok_and(|n| n > 0))
    {
        return Err(refused());
    }
    version(lines.get("version").ok_or_else(refused)?)
}

// Apple Installer may still open its package by name after the client exits.
// The enrollment lock serializes checking this journal and replacing the cache.
const PENDING: &CStr = c"campaign-deposit.pending";
const WRITING: &CStr = c".campaign-deposit.writing";
const LIMIT: u64 = 128;

fn valid_boot(boot: uuid::Uuid) -> bool {
    !boot.is_nil() && boot != uuid::Uuid::max()
}

fn valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn check_attempt(
    root: &RootDirectory,
    release: &Release,
    boot: uuid::Uuid,
    deposited: [u16; 3],
) -> Result<()> {
    root.check()?;
    let target = version(&release.version)?;
    if !root.is_private() || !valid_boot(boot) || !valid_hash(&release.sha256) || deposited > target
    {
        return Err(refused());
    }
    let Some(mut file) = campaign_package::open(root, PENDING, false)? else {
        return Ok(());
    };
    let mut text = String::new();
    (&mut file).take(LIMIT + 1).read_to_string(&mut text)?;
    if text.len() as u64 > LIMIT {
        return Err(refused());
    }
    let mut fields = text.split(' ');
    let previous_boot: uuid::Uuid = fields.next().ok_or_else(refused)?.parse()?;
    let previous = version(fields.next().ok_or_else(refused)?)?;
    let hash = fields.next().ok_or_else(refused)?;
    if fields.next().is_some()
        || !valid_boot(previous_boot)
        || !valid_hash(hash)
        || (previous == target && hash != release.sha256)
        || (previous_boot == boot && deposited < previous)
    {
        return Err(refused());
    }
    campaign_package::same(root, PENDING, &file)?;
    super::close(file)
}

// Publish the attempt before submission. A crash during the temporary write
// leaves the previous attempt authoritative and the next call can retry.
fn reserve(root: &RootDirectory, release: &Release, boot: uuid::Uuid) -> Result<()> {
    campaign_package::remove_partial(root, WRITING)?;
    let mut file = campaign_package::open(root, WRITING, true)?.ok_or_else(refused)?;
    write!(file, "{boot} {} {}", release.version, release.sha256)?;
    file.sync_all()?;
    campaign_package::same(root, WRITING, &file)?;
    let fd = root.file.as_raw_fd();
    if unsafe { libc::renameat(fd, WRITING.as_ptr(), fd, PENDING.as_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    root.file.sync_all()?;
    campaign_package::same(root, PENDING, &file)?;
    super::close(file)
}

#[cfg(all(target_os = "macos", feature = "enterprise-extension"))]
use crate::proxy::install_operation::apple_package::PackageQuery;

#[cfg(target_os = "macos")]
#[derive(Debug, PartialEq, Eq)]
pub(in crate::proxy::policy::installation) struct Receipts {
    version: [u16; 3],
    pub(in crate::proxy::policy::installation) combined: bool,
    reports: Vec<String>,
}

#[cfg(target_os = "macos")]
impl Receipts {
    fn require_version(&self, expected: [u16; 3], repair: bool) -> Result<()> {
        if self.version != expected || (self.combined && !repair) {
            return Err(refused());
        }
        Ok(())
    }

    fn standalone(&self) -> Result<&str> {
        // A combined update must retain the collector and the bridge together.
        // Never feed an old, still registered standalone receipt to deposit().
        if self.combined || self.reports.len() != 1 {
            return Err("combined package requires a coordinated collector handoff".into());
        }
        Ok(&self.reports[0])
    }

    fn unchanged(&self, current: Self) -> Result<()> {
        if current != *self { return Err(refused()); }
        Ok(())
    }
}

#[cfg(all(target_os = "macos", feature = "enterprise-extension"))]
fn enterprise_receipts(mut read: impl FnMut(PackageQuery) -> Result<String>) -> Result<Receipts> {
    use PackageQuery as Q;
    const PRIVATE_LOCATION: &str = "Library/Application Support/Milvago Collector Installer";
    let inventory = |raw: &str| -> Result<(bool, bool)> {
        let mut ids = std::collections::BTreeSet::new();
        if raw.len() > 512 || raw.is_empty() {
            return Err(refused());
        }
        for id in raw.lines() {
            if !matches!(id, Q::STANDALONE | Q::SUITE | Q::COLLECTOR) || !ids.insert(id) {
                return Err(refused());
            }
        }
        if ids.contains(Q::SUITE) != ids.contains(Q::COLLECTOR) {
            return Err(refused());
        }
        Ok((ids.contains(Q::STANDALONE), ids.contains(Q::SUITE)))
    };
    let selection = inventory(&read(Q::Inventory)?)?;
    let (standalone, suite) = selection;
    let mut observed = Vec::new();
    let mut inspect = |query, id: &str, location: &str| -> Result<[u16; 3]> {
        let raw = read(query)?;
        let version = package_receipt(&raw, id, location)?;
        observed.push((query, raw));
        Ok(version)
    };
    let legacy = standalone.then(|| inspect(Q::Standalone, Q::STANDALONE, BASE_LOCATION)).transpose()?;
    let version = if suite {
        let base = inspect(Q::Suite, Q::SUITE, BASE_LOCATION)?;
        let collector = inspect(Q::Collector, Q::COLLECTOR, PRIVATE_LOCATION)?;
        if base != collector || legacy.is_some_and(|v| v >= base) {
            return Err(refused());
        }
        base
    } else {
        legacy.ok_or_else(refused)?
    };
    // A package can change without changing the registered identifiers.
    // Recheck the component reports, including install time, in reverse order.
    for (query, raw) in observed.iter().rev() {
        if read(*query)? != *raw {
            return Err(refused());
        }
    }
    if (!standalone && !suite) || inventory(&read(Q::Inventory)?)? != selection {
        return Err(refused());
    }
    Ok(Receipts {
        version,
        combined: suite,
        reports: observed.into_iter().map(|(_, raw)| raw).collect(),
    })
}

#[cfg(target_os = "macos")]
fn installed_receipts(guard: &dyn Fn() -> Result<()>) -> Result<Receipts> {
    guard()?;
    #[cfg(feature = "enterprise-extension")]
    let result = enterprise_receipts(|query| query.read(guard))?;
    #[cfg(not(feature = "enterprise-extension"))]
    let result = {
        let raw = crate::proxy::install_operation::apple_package::receipt(guard)?;
        Receipts {
            version: receipt(&raw, crate::extension_update::EDITION)?,
            combined: false,
            reports: vec![raw],
        }
    };
    guard()?;
    Ok(result)
}

#[cfg(target_os = "macos")]
pub(in crate::proxy::policy::installation) fn require_installed_version(
    expected: &str,
    repair_start: bool,
    guard: &dyn Fn() -> Result<()>,
) -> Result<()> {
    let expected = version(expected)?;
    installed_receipts(guard)?.require_version(expected, repair_start)
}

#[cfg(target_os = "macos")]
pub(in crate::proxy::policy::installation) fn before_package_stage(
    root: &RootDirectory,
    release: &Release,
    installed: &str,
    guard: &dyn Fn() -> Result<()>,
) -> Result<Receipts> {
    let boot = super::super::service_start::native_boot_session()?;
    let prior = installed_receipts(guard)?;
    if prior.version < version(installed)? { return Err(refused()); }
    check_attempt(root, release, boot, prior.version)?;
    Ok(prior)
}

fn deposit(
    root: &RootDirectory,
    release: &Release,
    installed: &str,
    boot: uuid::Uuid,
    guard: &impl Fn() -> Result<()>,
    mut read: impl FnMut() -> Result<String>,
    install: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    guard()?;
    root.check()?;
    let target = version(&release.version)?;
    let running = version(installed)?;
    if !root.is_private()
        || release.format != "pkg"
        || release.platform != "macos"
        || release.edition != crate::extension_update::EDITION
        || target <= running
    {
        return Err(refused());
    }
    let deposited = receipt(&read()?, &release.edition)?;
    guard()?;
    check_attempt(root, release, boot, deposited)?;
    if deposited == target {
        return Ok(());
    }
    if deposited < running || deposited > target {
        return Err(refused());
    }
    super::campaign_package::with_verified(root, release, guard, |path| {
        guard()?;
        reserve(root, release, boot)?;
        guard()?;
        install(path)
    })?;
    guard()?;
    if receipt(&read()?, &release.edition)? != target {
        return Err(refused());
    }
    guard()
}

#[cfg(target_os = "macos")]
pub(in crate::proxy::policy::installation) fn native(
    root: &RootDirectory,
    release: &Release,
    installed: &str,
    prior: Receipts,
    guard: &impl Fn() -> Result<()>,
) -> Result<()> {
    let boot = super::super::service_start::native_boot_session()?;
    prior.unchanged(installed_receipts(guard)?)?;
    // The verified private cache can contain a combined delivery. Do not
    // change either Apple receipt until both services can move together.
    let mut first = true;
    deposit(
        root,
        release,
        installed,
        boot,
        guard,
        || {
            if std::mem::take(&mut first) {
                Ok(prior.standalone()?.to_owned())
            } else {
                Ok(installed_receipts(guard)?.standalone()?.to_owned())
            }
        },
        |pkg| {
            prior.unchanged(installed_receipts(guard)?)?;
            crate::proxy::install_operation::apple_package::deposit(pkg, guard)
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::{Cell, RefCell},
        fs,
        os::unix::fs::PermissionsExt,
    };
    fn report(version: &str) -> String {
        format!(
            "package-id: ai.milvago.{}.initial-payload\nversion: {version}\nvolume: /\nlocation: Library/Application Support/Milvago Installer\ninstall-time: 1795887547\n",
            crate::extension_update::EDITION
        )
    }
    #[test]
    fn receipt_requires_exact_identity_version_volume_and_location() {
        let edition = crate::extension_update::EDITION;
        let valid = report("0.8.22");
        assert_eq!(receipt(&valid, edition).unwrap(), [0, 8, 22]);
        for text in [
            valid.replace(edition, "another"),
            valid.replace("volume: /", "volume: /Volumes/Test"),
            valid.replace("Milvago Installer", "Other Installer"),
            valid.replace("0.8.22", "0.8.022"),
            valid.replace("0.8.22", "0.8.65536"),
            valid.replace("1795887547", "0"),
            format!("{valid}version: 0.8.22\n"),
            "image/png".into(),
        ] {
            assert!(receipt(&text, edition).is_err());
        }
    }
    #[cfg(all(target_os = "macos", feature = "enterprise-extension"))]
    mod startup_repair {
        use super::*;
        use PackageQuery as Q;

        fn enterprise_start_receipts(
            expected: [u16; 3],
            read: impl FnMut(Q) -> Result<String>,
        ) -> Result<()> {
            enterprise_receipts(read)?.require_version(expected, true)
        }

        fn data(query: Q) -> String {
            match query {
                Q::Inventory => format!("{}\n{}\n", Q::COLLECTOR, Q::SUITE),
                Q::Standalone => report("0.8.21"),
                Q::Suite => report("0.8.22").replace(Q::STANDALONE, Q::SUITE),
                Q::Collector => report("0.8.22")
                    .replace(Q::STANDALONE, Q::COLLECTOR)
                    .replace("Milvago Installer", "Milvago Collector Installer"),
            }
        }

        fn check(query: Q, alternate: String) -> Result<()> {
            enterprise_start_receipts([0, 8, 22], |q| {
                Ok(if q == query { alternate.clone() } else { data(q) })
            })
        }

        #[test]
        fn paired_campaign_uses_the_suite_version_and_never_the_legacy_receipt() {
            for legacy in [true, false] {
                let current = enterprise_receipts(|q| Ok(match q {
                    Q::Inventory if legacy => format!("{}{}\n", data(q), Q::STANDALONE),
                    _ => data(q),
                })).unwrap();
                assert!(current.combined);
                assert_eq!(current.version, [0, 8, 22]);
                assert!(current.standalone().is_err());
                assert!(current.require_version([0, 8, 21], false).is_err());
                assert!(current.require_version([0, 8, 22], false).is_err());
                current.require_version([0, 8, 22], true).unwrap();
            }
        }

        #[test]
        fn campaign_rechecks_reports_between_download_and_installation() {
            let base = || enterprise_receipts(|q| Ok(match q {
                Q::Inventory => Q::STANDALONE.into(),
                Q::Standalone => data(q),
                _ => panic!("unexpected paired component"),
            })).unwrap();
            let solo = base();
            solo.unchanged(base()).unwrap();
            assert_eq!(solo.standalone().unwrap(), report("0.8.21"));
            solo.require_version([0, 8, 21], false).unwrap();
            let pair = || enterprise_receipts(|q| Ok(data(q))).unwrap();
            assert!(solo.unchanged(pair()).is_err());
            assert!(pair().unchanged(base()).is_err());
            pair().unchanged(pair()).unwrap();
            for component in [Q::Suite, Q::Collector] {
                let changed = enterprise_receipts(|q| Ok(if q == component {
                    data(q).replace("1795887547", "1795887548")
                } else { data(q) })).unwrap();
                assert!(pair().unchanged(changed).is_err());
            }
        }

        #[test]
        fn paired_receipts_allow_repair_without_authorizing_base_only_deposit() {
            let mut calls = Vec::new();
            enterprise_start_receipts([0, 8, 22], |q| {
                calls.push(q);
                Ok(data(q))
            }).unwrap();
            assert_eq!(calls, [Q::Inventory, Q::Suite, Q::Collector, Q::Collector, Q::Suite, Q::Inventory]);
            for q in [Q::Suite, Q::Collector] {
                assert!(receipt(&data(q), "commercial").is_err());
                assert!(receipt(&data(q), "community").is_err());
            }
        }

        #[test]
        fn standalone_and_migrated_installs_have_distinct_receipts() {
            enterprise_start_receipts([0, 8, 21], |q| match q {
                Q::Inventory => Ok(Q::STANDALONE.into()),
                Q::Standalone => Ok(data(q)),
                _ => panic!("unexpected suite query"),
            }).unwrap();
            assert!(check(Q::Inventory, Q::STANDALONE.into()).is_err());
            for old in ["0.8.21", "0.8.22", "0.8.23"] {
                let result = enterprise_start_receipts([0, 8, 22], |q| Ok(match q {
                    Q::Inventory => format!("{}{}\n", data(q), Q::STANDALONE),
                    Q::Standalone => report(old),
                    _ => data(q),
                }));
                assert_eq!(result.is_ok(), old == "0.8.21");
            }
        }

        #[test]
        fn missing_duplicate_and_unrelated_components_are_refused() {
            for ids in [
                "".into(), Q::SUITE.into(), Q::COLLECTOR.into(),
                format!("{}\n{}", Q::STANDALONE, Q::SUITE),
                format!("{}\n{}", Q::STANDALONE, Q::COLLECTOR),
                format!("{}{}", data(Q::Inventory), Q::SUITE),
                format!("{}\n", data(Q::Inventory)),
                data(Q::Inventory).replace("commercial", "community"),
                "image/png".into(), "x".repeat(513),
            ] {
                assert!(check(Q::Inventory, ids).is_err());
            }
        }

        #[test]
        fn version_location_identity_and_tool_errors_are_checked() {
            for q in [Q::Suite, Q::Collector] {
                for raw in [
                    report("0.8.22"), data(q).replace("0.8.22", "0.8.21"),
                    data(q).replace("0.8.22", "0.8.23"), data(q).replace("0.8.22", "0.08.22"),
                    data(q).replace("Milvago Collector Installer", "Milvago Installer")
                        .replace("Milvago Installer", "Other Installer"),
                    data(q).replace("volume: /", "volume: /Volumes/Test"),
                    data(q).replace("commercial", "community"),
                    format!("{}version: 0.8.22\n", data(q)),
                ] {
                    assert!(check(q, raw).is_err());
                }
            }
            assert!(check(Q::Collector, data(Q::Collector).replace("Collector ", "")).is_err());
            assert!(check(Q::Suite, data(Q::Suite).replace("Milvago ", "Milvago Collector ")).is_err());
            for fail in 1..=6 {
                let mut count = 0;
                let result = enterprise_start_receipts([0, 8, 22], |q| {
                    count += 1;
                    if count == fail { Err(refused()) } else { Ok(data(q)) }
                });
                assert!(result.is_err());
                assert_eq!(count, fail);
            }
        }

        #[test]
        fn changing_receipts_or_inventory_interrupt_repair() {
            for changed in [Q::Inventory, Q::Suite, Q::Collector] {
                let mut seen = false;
                let result = enterprise_start_receipts([0, 8, 22], |q| {
                    if q == changed && std::mem::replace(&mut seen, true) {
                        return Ok(match q {
                            Q::Inventory => Q::STANDALONE.into(),
                            Q::Suite => data(q).replace("0.8.22", "0.8.23"),
                            _ => data(q).replace("1795887547", "1795887548"),
                        });
                    }
                    Ok(data(q))
                });
                assert!(result.is_err());
            }
        }
    }

    #[test]
    fn root_deposit_resumes_from_apple_receipt_without_resubmitting() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let root = RootDirectory::fixture(dir.path(), true).unwrap();
        let payload = b"xar!fixture";
        let path = dir.path().join("campaign-package.pkg");
        fs::write(&path, payload).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let release = Release {
            format: "pkg".into(),
            platform: "macos".into(),
            version: "0.8.23".into(),
            edition: crate::extension_update::EDITION.into(),
            protocol: 2,
            size: payload.len() as u64,
            sha256: crate::sha256_hex(payload),
            artifact: String::new(),
            rollback_from: vec![],
            expires_at: milvago_browser_agent::Timestamp::now() + time::Duration::hours(1),
        };
        let current = RefCell::new(report("0.8.22"));
        let count = Cell::new(0);
        let run = |release: &Release, boot, ack: bool| {
            deposit(
                &root,
                release,
                "0.8.21",
                boot,
                &|| Ok(()),
                || Ok(current.borrow().clone()),
                |file| {
                    assert_eq!(file, path);
                    assert_eq!(fs::read(file)?, payload);
                    count.set(count.get() + 1);
                    if ack {
                        *current.borrow_mut() = report(&release.version);
                    }
                    Ok(())
                },
            )
        };
        let first = uuid::Uuid::new_v4();
        let mut next = release.clone();
        next.version = "0.8.24".into();
        assert!(run(&release, first, false).is_err());
        assert!(run(&release, first, true).is_err());
        assert!(check_attempt(&root, &next, first, [0, 8, 22]).is_err());
        assert!(run(&next, first, true).is_err());
        assert_eq!(count.get(), 1);
        let second = uuid::Uuid::new_v4();
        run(&release, second, true).unwrap();
        run(&release, second, true).unwrap();
        assert_eq!(count.get(), 2);
        let mut substituted = release.clone();
        substituted.sha256 = crate::sha256_hex(b"other");
        assert!(run(&substituted, second, true).is_err());
        check_attempt(&root, &next, second, [0, 8, 23]).unwrap();
        run(&next, second, true).unwrap();
        run(&next, second, true).unwrap();
        assert_eq!(count.get(), 3);
        assert!(run(&release, second, true).is_err());
        *current.borrow_mut() = report("0.7.1");
        assert!(run(&release, uuid::Uuid::new_v4(), true).is_err());
        *current.borrow_mut() = report("0.8.22");
        fs::write(&path, b"BAD!fixture").unwrap();
        assert!(run(&release, uuid::Uuid::new_v4(), true).is_err());
        assert_eq!(count.get(), 3);
        root.close().unwrap();
    }
}
