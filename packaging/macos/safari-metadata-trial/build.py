"""Build the standalone local Safari trial. Signing is a separate release step."""
import argparse
import json
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
EXTENSION = HERE.parents[2] / "extension"
VERSION = "1.0.3"
APP_ID = "ai.milvago.community.metadata-trial"
DOMAINS = ["https://chatgpt.com/*", "https://claude.ai/*"]
NAME = "Milvago Safari Local"
APP = NAME + ".app"
ICON = "milvago-symbol-256.png"


def plist(path, value):
    path.write_bytes(plistlib.dumps(value))


def build_bundle(root, extension):
    contents = root / "Contents"
    executable = "metadata-extension" if extension else "metadata-app"
    (contents / "MacOS").mkdir(parents=True)
    info = dict(CFBundleIdentifier=APP_ID + (".extension" if extension else ""),
                CFBundleExecutable=executable, CFBundleDisplayName=NAME,
                CFBundleName=NAME, CFBundlePackageType="XPC!" if extension else "APPL",
                CFBundleDevelopmentRegion="fr", CFBundleVersion=VERSION,
                CFBundleShortVersionString=VERSION, LSMinimumSystemVersion="15.0")
    if extension:
        info["NSExtension"] = dict(NSExtensionPointIdentifier="com.apple.Safari.web-extension",
                                   NSExtensionPrincipalClass="MetadataTrialHandler")
    else:
        info["NSPrincipalClass"] = "NSApplication"
    plist(contents / "Info.plist", info)
    args = ["/usr/bin/xcrun", "--sdk", "macosx", "clang", "-fobjc-arc", "-Os",
            "-arch", "arm64", "-arch", "x86_64", "-mmacosx-version-min=15.0",
            "-framework", "SafariServices", "-framework", "Foundation"]
    if extension:
        args += ["-fapplication-extension", "-Wl,-e,_NSExtensionMain", "-framework", "Security",
                 str(HERE / "identity.m")]
    else:
        args += ["-framework", "Cocoa", str(HERE / "app.m")]
    subprocess.run(args + ["-o", str(contents / "MacOS" / executable)], check=True)
    return contents


def build(output):
    if not output.is_dir() or (output / APP).exists():
        raise ValueError("An existing output directory without the trial app is required")
    with tempfile.TemporaryDirectory(dir=output) as temp:
        app = Path(temp) / APP
        main = build_bundle(app, False)
        ext = build_bundle(main / "PlugIns" / "Milvago Safari Local.appex", True)
        resources = ext / "Resources"
        resources.mkdir()
        manifest = dict(manifest_version=2, name=NAME, version=VERSION,
                        description="Essai local des métadonnées de conversation dans Safari.",
                        browser_specific_settings={"safari":{"strict_min_version":"26.0"}},
                        permissions=["nativeMessaging", "storage", "webNavigation", *DOMAINS, "https://localhost/*"],
                        content_scripts=[dict(matches=DOMAINS, js=["adapters.js","safari-capture.js"],
                                              all_frames=False, run_at="document_start")],
                        background=dict(scripts=["background.mjs"], type="module", persistent=True),
                        icons={"256": ICON},
                        browser_action=dict(default_popup="status.html", default_title=NAME, default_icon=ICON),
                        content_security_policy="default-src 'none'; script-src 'self'; connect-src https://localhost:4020; object-src 'none'; base-uri 'none'")
        (resources / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        for file in ("safari-documents.js", "adapters.js", "safari-capture.js", ICON):
            shutil.copyfile(EXTENSION / file, resources / file)
        for file in ("background.mjs", "local-api.mjs", "pair.html", "pair.js", "status.html", "status.js"):
            shutil.copyfile(HERE / file, resources / file)
        app.rename(output / APP)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    build(parser.parse_args().output.resolve())
