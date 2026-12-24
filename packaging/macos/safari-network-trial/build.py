"""Build the standalone Safari network trial on a Mac. Signing is a separate step."""
import argparse
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
VERSION = '1.0.0'
APP_ID = 'ai.milvago.community.safari-network-trial'
NAME = 'Milvago Safari Network Trial'
GROUP = '{team}.ai.milvago.safari-network-trial'


def info(team, provider):
    value = dict(CFBundleIdentifier=APP_ID + ('.provider' if provider else ''), CFBundleName=NAME, CFBundleDisplayName=NAME,
                 CFBundleExecutable='trial-provider' if provider else 'trial-app',
                 CFBundlePackageType='SYSX' if provider else 'APPL', CFBundleDevelopmentRegion='en',
                 CFBundleVersion=VERSION, CFBundleShortVersionString=VERSION, LSMinimumSystemVersion='15.0')
    if provider:
        # macOS requires this service name to start with one of the provider's App Groups.
        value['NetworkExtension'] = dict(NEMachServiceName=GROUP.format(team=team) + '.provider',
                                         NEProviderClasses={'com.apple.networkextension.app-proxy': 'MLVSafariTrialProvider'})
    else:
        value['NSSystemExtensionUsageDescription'] = 'Checks whether Safari traffic to one test site can be inspected.'
    return value


def entitlements(team, provider):
    value = {'com.apple.application-identifier': team + '.' + APP_ID + ('.provider' if provider else ''),
             'com.apple.developer.team-identifier': team,
             'com.apple.developer.networking.networkextension': ['app-proxy-provider-systemextension'],
             'com.apple.security.application-groups': [GROUP.format(team=team)]}
    if not provider:
        value['com.apple.developer.system-extension.install'] = True
    return value


def compile_role(contents, team, provider):
    (contents / 'MacOS').mkdir(parents=True)
    (contents / 'Info.plist').write_bytes(plistlib.dumps(info(team, provider)))
    subprocess.run(['/usr/bin/xcrun', '--sdk', 'macosx', 'clang', '-fobjc-arc', '-Os', '-Wall', '-Wextra', '-Werror',
                    '-arch', 'arm64', '-arch', 'x86_64', '-mmacosx-version-min=15.0',
                    '-framework', 'Foundation', '-framework', 'NetworkExtension',
                    '-framework', 'Network' if provider else 'SystemExtensions',
                    str(HERE / ('provider.m' if provider else 'app.m')),
                    '-o', str(contents / 'MacOS' / info(team, provider)['CFBundleExecutable'])], check=True)


def build(output, team):
    if re.fullmatch('[A-Z0-9]{10}', team) is None:
        raise ValueError('A ten-character Apple team identifier is required')
    if not output.is_dir() or (output / (NAME + '.app')).exists():
        raise ValueError('An existing output directory without the trial app is required')
    subprocess.run(['cargo', 'build', '--release', '--locked', '--manifest-path', str(HERE / 'relay/Cargo.toml'),
                    '--target-dir', str(output / 'target')], check=True)
    shutil.copyfile(output / 'target/release/milvago-safari-network-trial', output / 'trial-relay')
    (output / 'trial-relay').chmod(0o755)
    for provider in (False, True):
        name = ('provider' if provider else 'app') + '.entitlements'
        (output / name).write_bytes(plistlib.dumps(entitlements(team, provider)))
    with tempfile.TemporaryDirectory(dir=output) as temp:
        app = Path(temp) / (NAME + '.app')
        compile_role(app / 'Contents', team, False)
        compile_role(app / 'Contents/Library/SystemExtensions' / (APP_ID + '.provider.systemextension') / 'Contents', team, True)
        app.rename(output / app.name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('team')
    args = parser.parse_args()
    build(args.output.resolve(), args.team)
