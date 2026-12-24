//! Build metadata for an Agent executable; never a source or signing attestation.
use std::{env, fs::{self, OpenOptions}, io::Write, path::{Path, PathBuf}, time::{SystemTime, UNIX_EPOCH}};

pub const SOURCE_ENV: &str = "MILVAGO_MACOS_SOURCE_FREEZE_SHA256";

fn refused() -> String { "invalid macOS Agent build metadata".to_owned() }

fn version(text: &str) -> bool {
    if text.len() > 17 { return false; }
    let parts: Vec<_> = text.split('.').collect();
    parts.len() == 3 && parts.iter().all(|part| {
        !part.is_empty() && part.len() <= 5 && (part.len() == 1 || !part.starts_with('0'))
            && part.bytes().all(|byte| byte.is_ascii_digit()) && part.parse::<u16>().is_ok()
    })
}

pub fn info(executable: &str, edition: &str, release: &str, extension_release: &str, source: &str) -> Result<Vec<u8>, String> {
    tool_info(executable, edition, release, extension_release, source, "agent", "Milvago Agent")
}

pub fn verifier_info(edition: &str, release: &str, extension_release: &str, source: &str) -> Result<Vec<u8>, String> {
    tool_info("milvago-code-verifier", edition, release, extension_release, source, "code-verifier", "Milvago Code Verifier")
}

pub const REVIEW_RELEASE_ENV: &str = "MILVAGO_MACOS_AGENT_RELEASE";

/// The Review crate has its own library version. Shipping metadata uses the
/// Agent release selected and independently checked by the frozen build worker.
pub fn review_info(edition: &str, release: &str, extension_release: &str, source: &str) -> Result<Vec<u8>, String> {
    let _ = info("milvago-macos-review", edition, release, extension_release, source)?;
    Ok(format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\n\
<key>CFBundleIdentifier</key><string>ai.milvago.{edition}.review</string>\n\
<key>CFBundleName</key><string>Milvago Review</string>\n\
<key>CFBundleExecutable</key><string>milvago-macos-review</string>\n\
<key>CFBundlePackageType</key><string>APPL</string>\n\
<key>CFBundleShortVersionString</key><string>{release}</string>\n\
<key>CFBundleVersion</key><string>{release}</string>\n\
<key>CFBundleDevelopmentRegion</key><string>en</string>\n\
<key>LSMinimumSystemVersion</key><string>15.0</string>\n\
<key>LSUIElement</key><true/>\n\
<key>LSMultipleInstancesProhibited</key><false/>\n\
<key>NSPrincipalClass</key><string>NSApplication</string>\n\
<key>MilvagoEdition</key><string>{edition}</string>\n\
<key>MilvagoSourceFreezeSHA256</key><string>{source}</string>\n\
</dict></plist>\n").into_bytes())
}

/// System-extension metadata remains distinct from both Agent and Review.
pub fn provider_info(edition: &str, release: &str, extension_release: &str, source: &str) -> Result<Vec<u8>, String> {
    let _ = info("milvago-network-proxy", edition, release, extension_release, source)?;
    Ok(format!(r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>ai.milvago.{edition}.network-proxy</string>
<key>CFBundleName</key><string>Milvago</string>
<key>CFBundleDisplayName</key><string>Milvago</string>
<key>CFBundleExecutable</key><string>milvago-network-proxy</string>
<key>CFBundlePackageType</key><string>SYSX</string>
<key>CFBundleShortVersionString</key><string>{release}</string>
<key>CFBundleVersion</key><string>{release}</string>
<key>CFBundleSupportedPlatforms</key><array><string>MacOSX</string></array>
<key>CFBundleDevelopmentRegion</key><string>en</string>
<key>CFBundleLocalizations</key><array><string>en</string><string>fr</string><string>es</string><string>pt-BR</string></array>
<key>LSMinimumSystemVersion</key><string>15.0</string>
<key>NSSystemExtensionUsageDescription</key><string>Allow Milvago to apply your organization's rules to supported AI applications.</string>
<key>NetworkExtension</key><dict><key>NEProviderClasses</key><dict><key>com.apple.networkextension.app-proxy</key><string>MLVTransparentProxyProvider</string></dict></dict>
<key>MilvagoEdition</key><string>{edition}</string>
<key>MilvagoSourceFreezeSHA256</key><string>{source}</string>
</dict></plist>
"#).into_bytes())
}

pub fn emit_provider_if_requested(edition: &str, release: &str, extension_release: &str) -> Result<bool, String> {
    if !requested() { return Ok(false); }
    let source = env::var(SOURCE_ENV).map_err(|_| refused())?;
    let bytes = provider_info(edition, release, extension_release, &source)?;
    emit_info("milvago-network-proxy", &bytes)
}

pub fn emit_review_if_requested(edition: &str) -> Result<bool, String> {
    println!("cargo:rerun-if-env-changed={REVIEW_RELEASE_ENV}");
    if !requested() { return Ok(false); }
    let source = env::var(SOURCE_ENV).map_err(|_| refused())?;
    let release = env::var(REVIEW_RELEASE_ENV).map_err(|_| refused())?;
    let bytes = review_info(edition, &release, &release, &source)?;
    emit_info("milvago-macos-review", &bytes)
}

fn tool_info(executable: &str, edition: &str, release: &str, extension_release: &str, source: &str, role: &str, name: &str) -> Result<Vec<u8>, String> {
    if executable.is_empty() || executable.len() > 64 || !executable.as_bytes()[0].is_ascii_lowercase()
        || !executable.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_".contains(&byte))
        || !matches!(edition, "community" | "commercial") || !version(release) || release != extension_release
        || source.len() != 64 || source == "0".repeat(64)
        || !source.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) { return Err(refused()); }
    // Inputs have closed ASCII alphabets, so none can introduce XML or Cargo
    // directives. The signed artifact must still be checked against the build.
    Ok(format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\n\
<key>CFBundleIdentifier</key><string>ai.milvago.{edition}.{role}</string>\n\
<key>CFBundleExecutable</key><string>{executable}</string>\n\
<key>CFBundleName</key><string>{name}</string>\n\
<key>CFBundlePackageType</key><string>TOOL</string>\n\
<key>CFBundleShortVersionString</key><string>{release}</string>\n\
<key>CFBundleVersion</key><string>{release}</string>\n\
<key>MilvagoEdition</key><string>{edition}</string>\n\
<key>MilvagoSourceFreezeSHA256</key><string>{source}</string>\n\
</dict></plist>\n").into_bytes())
}

pub fn requested() -> bool {
    println!("cargo:rerun-if-env-changed={SOURCE_ENV}");
    env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") && env::var_os(SOURCE_ENV).is_some()
}

fn output_directory(path: &Path) -> Result<(), String> {
    let text = path.to_str().ok_or_else(refused)?;
    if !path.is_absolute() || text.len() > 3500 || text.bytes().any(|byte| matches!(byte, 0 | b'\r' | b'\n' | b',')) {
        return Err(refused());
    }
    // Cargo owns OUT_DIR. Release builds additionally require the OS sandbox's
    // private scratch and a readonly, independently frozen source/toolchain.
    if !fs::metadata(path).map_err(|_| refused())?.is_dir() { return Err(refused()); }
    Ok(())
}

fn write_info(directory: &Path, bytes: &[u8]) -> Result<PathBuf, String> {
    output_directory(directory)?;
    let time = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| refused())?.as_nanos();
    for attempt in 0..32 {
        let path = directory.join(format!("milvago-agent-info-{}-{time}-{attempt}.plist", std::process::id()));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)] {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(mut file) => {
                file.write_all(bytes).map_err(|_| refused())?;
                file.sync_all().map_err(|_| refused())?;
                return Ok(path);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(refused()),
        }
    }
    Err(refused())
}

pub fn emit_if_requested(executable: &str, edition: &str, release: &str, extension_release: &str) -> Result<bool, String> {
    if !requested() { return Ok(false); }
    let source = env::var(SOURCE_ENV).map_err(|_| refused())?;
    let bytes = info(executable, edition, release, extension_release, &source)?;
    emit_info(executable, &bytes)
}

pub fn emit_verifier_if_requested(edition: &str, release: &str, extension_release: &str) -> Result<bool, String> {
    if !requested() { return Ok(false); }
    let source = env::var(SOURCE_ENV).map_err(|_| refused())?;
    let bytes = verifier_info(edition, release, extension_release, &source)?;
    emit_info("milvago-code-verifier", &bytes)
}

fn emit_info(executable: &str, bytes: &[u8]) -> Result<bool, String> {
    let directory = PathBuf::from(env::var_os("OUT_DIR").ok_or_else(refused)?);
    let path = write_info(&directory, bytes)?;
    let path = path.to_str().ok_or_else(refused)?;
    // Scope the section to the actual executable. Library consumers must emit
    // their own argument; a dependency build script cannot link their binary.
    println!("cargo:rustc-link-arg-bin={executable}=-Wl,-sectcreate,__TEXT,__info_plist,{path}");
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn valid(executable: &str, edition: &str, release: &str, extension: &str, source: &str) -> bool {
        info(executable, edition, release, extension, source).is_ok()
    }
    #[test] fn agent_info_binds_role_release_and_source_without_library_version() {
        for edition in ["community", "commercial"] {
            let text = String::from_utf8(info("synthetic-agent", edition, "9.99.1", "9.99.1", &"a".repeat(64)).unwrap()).unwrap();
            assert!(text.contains(&format!("ai.milvago.{edition}.agent")));
            assert_eq!(text.matches("<string>9.99.1</string>").count(), 2);
            assert!(!text.contains("<string>0.1.0</string>"));
            assert!(text.contains(&format!("<string>{}</string>", "a".repeat(64))));
        }
    }
    #[test] fn agent_info_rejects_version_confusion_and_noncanonical_versions() {
        for release in ["", "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.65536", "1.2.3-beta", "1.2.3\n", "<image>", "１.2.3"] {
            assert!(!valid("synthetic-agent", "community", release, release, &"a".repeat(64)));
        }
        assert!(!valid("synthetic-agent", "community", "9.99.1", "9.99.2", &"a".repeat(64)));
        assert!(valid("synthetic-agent", "community", "0.7.44", "0.7.44", &"a".repeat(64)));
        assert!(valid("synthetic-agent", "community", "65535.65535.65535", "65535.65535.65535", &"a".repeat(64)));
    }
    #[test] fn agent_info_rejects_cargo_xml_and_path_injection() {
        for executable in ["", "../agent", "/agent", "a,b", "a\nb", "a=b", "a</string>", "a b", ".", "-agent", "AAgent", "a\0b", &"a".repeat(65)] {
            assert!(!valid(executable, "community", "9.99.1", "9.99.1", &"a".repeat(64)));
        }
    }
    #[test] fn agent_info_rejects_unknown_edition_and_source_digest_claims() {
        for edition in ["", "foreign", "Community", "community\n", "<image>"] {
            assert!(!valid("synthetic-agent", edition, "9.99.1", "9.99.1", &"a".repeat(64)));
        }
        for source in [String::new(), "a".repeat(63), "a".repeat(65), "0".repeat(64), "A".repeat(64), "g".repeat(64), format!("{}\n", "a".repeat(63))] {
            assert!(!valid("synthetic-agent", "community", "9.99.1", "9.99.1", &source));
        }
    }
    #[test] fn agent_info_refuses_nonabsolute_and_cargo_unsafe_output_paths() {
        for path in ["relative", "", "/synthetic,a", "/synthetic\narg", "/synthetic\rarg"] {
            assert!(output_directory(Path::new(path)).is_err());
        }
    }
    #[test] fn verifier_info_uses_a_separate_fixed_identifier_name_and_executable() {
        for edition in ["community", "commercial"] {
            let bytes=verifier_info(edition,"9.99.1","9.99.1",&"a".repeat(64)).unwrap();let text=String::from_utf8(bytes).unwrap();
            assert!(text.contains(&format!("ai.milvago.{edition}.code-verifier")));
            assert!(text.contains("<string>milvago-code-verifier</string>"));assert!(text.contains("<string>Milvago Code Verifier</string>"));
            assert!(!text.contains(&format!("ai.milvago.{edition}.agent")));assert_eq!(text.matches("<key>").count(),8);
            assert_eq!(text.matches("<string>9.99.1</string>").count(),2);
        }
    }
    #[test] fn verifier_info_refuses_stale_release_and_untrusted_source_values() {
        assert!(verifier_info("community","9.99.1","9.99.2",&"a".repeat(64)).is_err());
        for edition in ["unknown","commercial\n","<image>"] {assert!(verifier_info(edition,"9.99.1","9.99.1",&"a".repeat(64)).is_err());}
        for source in ["0".repeat(64),"a".repeat(63),"A".repeat(64)]{assert!(verifier_info("commercial","9.99.1","9.99.1",&source).is_err());}
    }

    #[test] fn review_info_uses_the_agent_release_and_fixed_application_metadata() {
        let value=String::from_utf8(review_info("commercial","9.99.1","9.99.1",&"b".repeat(64)).unwrap()).unwrap();
        assert_eq!(value.matches("<key>").count(),13);assert_eq!(value.matches("<string>9.99.1</string>").count(),2);
        for text in ["ai.milvago.commercial.review","milvago-macos-review","<string>APPL</string>","<key>LSUIElement</key><true/>","<key>LSMultipleInstancesProhibited</key><false/>"]{assert!(value.contains(text));}
        assert!(!value.contains("<string>0.1.0</string>"));
    }
    #[test] fn review_info_rejects_version_source_and_edition_confusion() {
        assert!(review_info("community","9.99.1","9.99.2",&"a".repeat(64)).is_err());
        assert!(review_info("other","9.99.1","9.99.1",&"a".repeat(64)).is_err());
        for source in ["0".repeat(64),"<image>".into()]{assert!(review_info("community","9.99.1","9.99.1",&source).is_err());}
    }

    #[test] fn provider_info_binds_the_system_extension_role_and_agent_release() {
        for edition in ["community","commercial"] {
            let text=String::from_utf8(provider_info(edition,"9.99.1","9.99.1",&"b".repeat(64)).unwrap()).unwrap();
            assert!(text.contains(&format!("ai.milvago.{edition}.network-proxy")));
            for item in ["milvago-network-proxy","<string>SYSX</string>","MLVTransparentProxyProvider","com.apple.networkextension.app-proxy","<string>15.0</string>","MilvagoSourceFreezeSHA256"] { assert!(text.contains(item)); }
            assert_eq!(text.matches("<string>9.99.1</string>").count(),2);
        }
    }
    #[test] fn provider_info_rejects_inconsistent_or_untrusted_build_context() {
        assert!(provider_info("community","9.99.1","9.99.2",&"a".repeat(64)).is_err());
        assert!(provider_info("image","9.99.1","9.99.1",&"a".repeat(64)).is_err());
        assert!(provider_info("commercial","9.99.1","9.99.1",&"0".repeat(64)).is_err());
    }

}
