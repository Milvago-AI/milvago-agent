//! Fixed launchd job for the release supervisor. It survives retirement of the
//! agent and TLS maintenance jobs and runs the installed supervisor directly.
pub(super) const ARG0: &str = "milvago-scheduled-release";

pub(super) fn names() -> (&'static str, &'static str) {
    if crate::extension_update::EDITION == "community" {
        (".ai.milvago.community.release-update.pending", "ai.milvago.community.release-update.plist")
    } else {
        (".ai.milvago.commercial.release-update.pending", "ai.milvago.commercial.release-update.plist")
    }
}

pub(super) fn label() -> &'static str { names().1.strip_suffix(".plist").expect("fixed label") }

pub(super) fn program() -> &'static str {
    if crate::extension_update::EDITION == "community" {
        "/Library/Application Support/Milvago/community/bin/milvago-browser-agent"
    } else {
        "/Library/Application Support/Milvago/commercial/bin/milvago-commercial-bridge"
    }
}

pub(super) fn plist() -> Vec<u8> {
    let executable = program();
    let label = label();
    format!(r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>{label}</string>
<key>Program</key><string>{executable}</string>
<key>ProgramArguments</key><array><string>{ARG0}</string><string>update-macos-release</string></array>
<key>RunAtLoad</key><true/>
<key>StartInterval</key><integer>60</integer>
<key>ProcessType</key><string>Background</string>
</dict></plist>
"#).into_bytes()
}
