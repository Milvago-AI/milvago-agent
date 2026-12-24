//! Apple package operations issued by the supervised installation worker.
use super::{identity, native, signal_policy};
use crate::{Result, protected_unix};
use std::{
    ffi::OsStr,
    io::Read,
    os::unix::net::UnixStream,
    path::Path,
    time::{Duration, Instant},
};

// Closed set of pkgutil selectors. Neither the caller nor a receipt can
// provide a command-line argument.
#[cfg(feature = "enterprise-extension")]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in crate::proxy) enum PackageQuery {
    Inventory,
    Standalone,
    Suite,
    Collector,
}

#[cfg(feature = "enterprise-extension")]
impl PackageQuery {
    pub(in crate::proxy) const STANDALONE: &'static str = "ai.milvago.commercial.initial-payload";
    pub(in crate::proxy) const SUITE: &'static str = "ai.milvago.commercial.initial-suite";
    pub(in crate::proxy) const COLLECTOR: &'static str = "ai.milvago.commercial.initial-suite.collector";

    pub(in crate::proxy) fn read(self, guard: &dyn Fn() -> Result<()>) -> Result<String> {
        Action::PackageReceipt(self).run(guard)
    }
}

enum Action<'a> {
    #[cfg(feature = "enterprise-extension")]
    PackageReceipt(PackageQuery),
    #[cfg(not(feature = "enterprise-extension"))]
    Receipt,
    Signature(&'a Path),
    Assessment(&'a Path),
    #[cfg(feature = "enterprise-extension")]
    Contents(&'a Path),
    Deposit(&'a Path),
}

impl Action<'_> {
    fn command(&self) -> Result<(&'static Path, Vec<&OsStr>, Option<i32>)> {
        let edition = crate::extension_update::EDITION;
        if !matches!(edition, "commercial" | "community") {
            return Err("unknown Apple package edition".into());
        }
        let pkgutil = Path::new("/usr/sbin/pkgutil");
        #[cfg(feature = "enterprise-extension")]
        if let Self::PackageReceipt(query) = self {
            if edition != "commercial" {
                return Err("unexpected package edition".into());
            }
            let args = match query {
                PackageQuery::Inventory => vec![
                    "--pkgs=^ai[.]milvago[.]commercial[.]initial-(payload|suite([.]collector)?)$".as_ref()
                ],
                PackageQuery::Standalone => vec!["--pkg-info".as_ref(), PackageQuery::STANDALONE.as_ref()],
                PackageQuery::Suite => vec!["--pkg-info".as_ref(), PackageQuery::SUITE.as_ref()],
                PackageQuery::Collector => vec!["--pkg-info".as_ref(), PackageQuery::COLLECTOR.as_ref()],
            };
            return Ok((pkgutil, args, Some(1)));
        }
        #[cfg(not(feature = "enterprise-extension"))]
        if matches!(self, Self::Receipt) {
            if edition != "community" { return Err("unexpected standalone edition".into()); }
            let receipt = "ai.milvago.community.initial-payload";
            return Ok((
                pkgutil,
                vec!["--pkg-info".as_ref(), receipt.as_ref()],
                Some(1),
            ));
        }
        let root = Path::new("/Library/Application Support/Milvago")
            .join(edition)
            .join("installation");
        let path = match self {
            #[cfg(feature = "enterprise-extension")]
            Self::Contents(p) => p.as_os_str(),
            Self::Signature(p) | Self::Assessment(p) | Self::Deposit(p) => p.as_os_str(),
            #[cfg(feature = "enterprise-extension")]
            Self::PackageReceipt(_) => unreachable!(),
            #[cfg(not(feature = "enterprise-extension"))]
            Self::Receipt => unreachable!(),
        };
        // Both names are fixed under the private cache. Installer only
        // receives the durable name after successful assessment and rename.
        if path != root.join("campaign-package.pkg").as_os_str()
            && (matches!(self, Self::Deposit(_))
                || path != root.join(".campaign-partial.pkg").as_os_str())
        {
            return Err("unexpected staged Apple package path".into());
        }
        Ok(match self {
            #[cfg(feature = "enterprise-extension")]
            Self::Contents(_) => (Path::new("/usr/bin/xar"), vec!["-tf".as_ref(), path], Some(1)),
            Self::Signature(_) => (pkgutil, vec!["--check-signature".as_ref(), path], Some(1)),
            Self::Assessment(_) => (
                Path::new("/usr/sbin/spctl"),
                vec![
                    "--assess".as_ref(),
                    "--type".as_ref(),
                    "install".as_ref(),
                    "--verbose=4".as_ref(),
                    path,
                ],
                Some(2),
            ),
            Self::Deposit(_) => (
                Path::new("/usr/sbin/installer"),
                vec!["-pkg".as_ref(), path, "-target".as_ref(), "/".as_ref()],
                None,
            ),
            #[cfg(feature = "enterprise-extension")]
            Self::PackageReceipt(_) => unreachable!(),
            #[cfg(not(feature = "enterprise-extension"))]
            Self::Receipt => unreachable!(),
        })
    }

    fn run(&self, guard: &dyn Fn() -> Result<()>) -> Result<String> {
        identity(unsafe { libc::getuid() }, unsafe { libc::geteuid() })
            .and_then(|_| signal_policy())
            .map_err(|_| "Apple package worker identity unavailable")?;
        let (program, args, stream) = self.command()?;
        let file = protected_unix::verify(program, protected_unix::Leaf::Executable)?;
        let before = native::file_identity(&file).map_err(|_| "Apple tool identity unavailable")?;
        let duration = if matches!(self, Self::Deposit(_)) {
            90
        } else {
            30
        };
        let deadline = Instant::now() + Duration::from_secs(duration);
        let (reader, writer) = UnixStream::pair()?;
        reader.set_nonblocking(true)?;
        guard()?;
        let mut child = native::spawn_package_tool(program, &args, stream.map(|fd| (fd, &writer)))
            .map_err(|_| "could not launch the supervised Apple tool")?;
        drop(writer);
        loop {
            guard()?;
            if Instant::now() >= deadline {
                return Err("Apple tool timed out".into());
            }
            if child.observe().map_err(|_| "Apple tool ownership lost")? {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let status = child.stop().map_err(|_| "Apple tool cleanup failed")?;
        if !status.success() {
            use crate::maintenance_diagnostic::{record, Reason};
            use std::os::unix::process::ExitStatusExt;
            let stage = match self {
                #[cfg(feature = "enterprise-extension")]
                Self::PackageReceipt(_) => c"apple_enterprise_receipt",
                #[cfg(not(feature = "enterprise-extension"))]
                Self::Receipt => c"apple_receipt",
                #[cfg(feature = "enterprise-extension")]
                Self::Contents(_) => c"apple_package_contents",
                Self::Signature(_) => c"apple_package_signature",
                Self::Assessment(_) => c"apple_gatekeeper",
                Self::Deposit(_) => c"apple_installer",
            };
            if let Some(code) = status.code() {
                record(stage, Reason(c"exit", code));
            } else if let Some(signal) = status.signal() {
                record(stage, Reason(c"signal", signal));
            }
            return Err("Apple tool refused the package operation".into());
        }
        let mut bytes = Vec::new();
        reader.take(16385).read_to_end(&mut bytes)?;
        if bytes.len() > 16384 {
            return Err("oversized Apple tool output".into());
        }
        let named = protected_unix::verify(program, protected_unix::Leaf::Executable)?;
        if ![&file, &named]
            .into_iter()
            .all(|f| native::file_identity(f) == Ok(before))
        {
            return Err("Apple tool identity changed".into());
        }
        guard()?;
        Ok(String::from_utf8(bytes)?)
    }
}

// This is a compatibility check on an already authenticated archive.
// Only the enrolled release digest and the Apple checks establish its trust.
#[cfg(feature = "enterprise-extension")]
fn matching_layout(raw: &str, combined: bool) -> Result<()> {
    let mut expected = std::collections::BTreeSet::from([
        "Distribution", "payload.pkg", "payload.pkg/Bom", "payload.pkg/Payload",
        "payload.pkg/Scripts", "payload.pkg/PackageInfo",
    ]);
    if combined {
        expected.extend([
            "collector.pkg", "collector.pkg/Bom", "collector.pkg/Payload",
            "collector.pkg/Scripts", "collector.pkg/PackageInfo",
        ]);
    }
    for line in raw.split_terminator('\n') {
        if !expected.remove(line) {
            return Err("unexpected Enterprise package member".into());
        }
    }
    if !expected.is_empty() {
        return Err("incomplete Enterprise package".into());
    }
    Ok(())
}

#[cfg(not(feature = "enterprise-extension"))]
pub(in crate::proxy) fn receipt(guard: &dyn Fn() -> Result<()>) -> Result<String> {
    Action::Receipt.run(guard)
}

pub(in crate::proxy) fn assess(
    path: &Path,
    team: &str,
    combined: bool,
    guard: &dyn Fn() -> Result<()>,
) -> Result<()> {
    crate::update::verify_apple_assessment(team, &Action::Signature(path).run(guard)?, || {
        Action::Assessment(path).run(guard)
    })?;
    #[cfg(feature = "enterprise-extension")]
    matching_layout(&Action::Contents(path).run(guard)?, combined)?;
    #[cfg(not(feature = "enterprise-extension"))]
    if combined {
        return Err("unexpected combined Community package".into());
    }
    guard()
}

pub(in crate::proxy) fn deposit(path: &Path, guard: &dyn Fn() -> Result<()>) -> Result<()> {
    Action::Deposit(path).run(guard).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "enterprise-extension")]
    #[test]
    fn package_queries_are_fixed_and_exact() {
        use PackageQuery as Q;
        assert_eq!(crate::extension_update::EDITION, "commercial");
        for (query, expected) in [
            (Q::Inventory, vec!["--pkgs=^ai[.]milvago[.]commercial[.]initial-(payload|suite([.]collector)?)$"]),
            (Q::Standalone, vec!["--pkg-info", "ai.milvago.commercial.initial-payload"]),
            (Q::Suite, vec!["--pkg-info", "ai.milvago.commercial.initial-suite"]),
            (Q::Collector, vec!["--pkg-info", "ai.milvago.commercial.initial-suite.collector"]),
        ] {
            let action = Action::PackageReceipt(query);
            let (program, args, stream) = action.command().unwrap();
            assert_eq!(program, Path::new("/usr/sbin/pkgutil"));
            assert_eq!(stream, Some(1));
            assert_eq!(args, expected.into_iter().map(OsStr::new).collect::<Vec<_>>());
        }
    }

    #[cfg(feature = "enterprise-extension")]
    #[test]
    fn enterprise_layout_matches_the_installed_components() {
        let base = "payload.pkg\npayload.pkg/Bom\npayload.pkg/Payload\npayload.pkg/Scripts\npayload.pkg/PackageInfo\nDistribution\n";
        let suite = format!("{base}collector.pkg\ncollector.pkg/Bom\ncollector.pkg/Payload\ncollector.pkg/Scripts\ncollector.pkg/PackageInfo\n");
        for (raw, paired) in [(base, false), (suite.as_str(), true)] {
            matching_layout(raw, paired).unwrap();
            assert!(matching_layout(raw, !paired).is_err());
            for member in raw.lines() {
                let key = format!("{member}\n");
                assert!(matching_layout(&raw.replace(&key, ""), paired).is_err());
                assert!(matching_layout(&format!("{raw}{key}"), paired).is_err());
            }
            for extra in ["\n", "image/png", "payload.pkg/Other", "collector.pkg/Bom\r\n"] {
                assert!(matching_layout(&format!("{raw}{extra}"), paired).is_err());
            }
        }
        let root = Path::new("/Library/Application Support/Milvago/commercial/installation");
        for name in [".campaign-partial.pkg", "campaign-package.pkg"] {
            let path = root.join(name);
            let action = Action::Contents(&path);
            let (program, args, output) = action.command().unwrap();
            assert_eq!(program, Path::new("/usr/bin/xar"));
            assert_eq!(args, [OsStr::new("-tf"), path.as_os_str()]);
            assert_eq!(output, Some(1));
        }
        assert!(Action::Contents(&root.join("../installation/campaign-package.pkg")).command().is_err());
    }

    #[test]
    fn first_download_is_assessed_before_publication_but_never_installed_directly() {
        let root = Path::new("/Library/Application Support/Milvago")
            .join(crate::extension_update::EDITION)
            .join("installation");
        let partial = root.join(".campaign-partial.pkg");
        for (action, tool, stream) in [
            (Action::Signature(&partial), "/usr/sbin/pkgutil", 1),
            (Action::Assessment(&partial), "/usr/sbin/spctl", 2),
        ] {
            let (program, args, output) = action.command().unwrap();
            assert_eq!(program, Path::new(tool));
            assert_eq!(args.last().copied(), Some(partial.as_os_str()));
            assert_eq!(output, Some(stream));
        }
        assert!(Action::Deposit(&partial).command().is_err());
        for path in [
            root.join("./.campaign-partial.pkg"),
            root.join("../installation/.campaign-partial.pkg"),
            root.join(".campaign-partial.pkg.bak"),
            root.join("campaign-partial.pkg"),
            root.join(".campaign-partial.pkg/"),
            Path::new("/tmp/.campaign-partial.pkg").to_path_buf(),
        ] {
            for action in [Action::Signature(&path), Action::Assessment(&path), Action::Deposit(&path)] {
                assert!(action.command().is_err());
            }
        }
    }

    #[test]
    fn privileged_tools_only_accept_the_edition_package() {
        let dir = Path::new("/Library/Application Support/Milvago")
            .join(crate::extension_update::EDITION);
        let expected = dir.join("installation/campaign-package.pkg");
        for path in [
            &expected,
            Path::new("/tmp/campaign-package.pkg"),
            Path::new("-help"),
            &dir.join("installation/../installation/campaign-package.pkg"),
        ] {
            for action in [
                Action::Signature(path),
                Action::Assessment(path),
                Action::Deposit(path),
            ] {
                assert_eq!(
                    action.command().is_ok(),
                    path.as_os_str() == expected.as_os_str()
                );
            }
        }
        #[cfg(not(feature = "enterprise-extension"))]
        assert!(Action::Receipt.command().is_ok());
    }
}
