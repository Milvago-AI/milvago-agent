#!/usr/bin/env python3
"""Compare unsigned MDM inputs with signed macOS bundles, without installing them."""
import sys
if not sys.flags.isolated:
    raise SystemExit('Use isolated Python (-I)')
import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import subprocess
from xml.parsers.expat import ExpatError


def module(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


HERE = Path(__file__).resolve().parent
mdm = module(HERE / 'render-macos-mdm-profile.py')
safari = module(HERE / 'render-macos-safari-declaration.py')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def regular(path):
    require(path.is_absolute() and path.resolve(strict=True) == path, 'Expected a canonical absolute file path')
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, 'Expected a regular file without aliases')
    return info


def unchanged(before, now):
    require(os.path.samestat(before, now) and before.st_ctime_ns == now.st_ctime_ns
            and before.st_mtime_ns == now.st_mtime_ns and before.st_size == now.st_size
            and now.st_nlink == 1 and stat.S_ISREG(now.st_mode), 'Input changed during verification')


@contextmanager
def stable_inputs():
    """Keep the original files alive through all related signature and policy checks."""
    with ExitStack() as stack:
        held = []

        def hold(path):
            before = regular(path)
            stream = stack.enter_context(open(path, 'rb', opener=lambda name, flags:
                os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)))
            unchanged(before, os.fstat(stream.fileno()))
            held.append((path, stream, before))
            return stream, before

        yield hold
        for path, stream, before in held:
            unchanged(before, os.fstat(stream.fileno()))
            unchanged(before, regular(path))


def read(path, limit, hold=None):
    if hold is None:
        with stable_inputs() as keep:
            return read(path, limit, keep)
    stream, before = hold(path)
    require(0 < before.st_size <= limit, 'Unexpected file size')
    raw = stream.read(limit + 1)
    require(len(raw) == before.st_size, 'Input changed during verification')
    unchanged(before, os.fstat(stream.fileno()))
    return raw


def compare(path, expected, hold=None):
    # Compare generator output verbatim, before an MDM vendor re-encodes or signs it.
    require(read(path, len(expected), hold) == expected, 'Unexpected MDM content')
    return hashlib.sha256(expected).hexdigest()


def apple(*args):
    require(sys.platform == 'darwin', 'Signature checks require macOS')
    return subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, check=True,
                          timeout=30, env={'PATH': '/usr/bin:/bin', 'HOME': '/var/empty'}).stdout


def requirement(team, identifier):
    mdm.team_id(team)
    require(re.fullmatch(r'ai\.milvago\.[a-z.-]+', identifier), 'Invalid application identifier')
    return ('anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists '
            'and certificate leaf[field.1.2.840.113635.100.6.1.13] exists '
            'and certificate leaf[subject.OU] = "' + team + '" and identifier "' + identifier + '"')


def signed_bundle(bundle, team, version, identifier, executable, rights, hold=None):
    if hold is None:
        with stable_inputs() as keep:
            return signed_bundle(bundle, team, version, identifier, executable, rights, keep)
    require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version), 'Invalid expected version')
    contents = bundle / 'Contents'
    image = contents / 'MacOS' / executable
    _, before = hold(image)
    info = plistlib.loads(read(contents / 'Info.plist', 256 * 1024, hold))
    require(isinstance(info, dict) and info.get('CFBundleIdentifier') == identifier
            and info.get('CFBundleExecutable') == executable and info.get('CFBundleVersion') == version
            and info.get('CFBundleShortVersionString') == version, 'Unexpected bundle metadata')
    apple('/usr/bin/codesign', '--verify', '--strict', '--all-architectures',
          '-R=' + requirement(team, identifier), str(bundle))
    arches = apple('/usr/bin/lipo', '-archs', str(image)).decode('ascii').split()
    require(arches and len(arches) == len(set(arches)) and set(arches) <= {'arm64', 'x86_64'},
            'Unexpected signed architectures')
    for arch in arches:
        blob = apple('/usr/bin/codesign', '--display', '--arch', arch, '--entitlements', '-', '--xml', str(bundle))
        # plist serialization distinguishes Boolean permissions from integers.
        require(plistlib.dumps(plistlib.loads(blob)) == plistlib.dumps(rights), 'Unexpected signed entitlements')
    unchanged(before, regular(image))
    return sorted(arches)


def targets(args, services, hold=None):
    if hold is None:
        with stable_inputs() as keep:
            return targets(args, services, keep)
    edition, team = args.edition, args.team_id
    network = mdm.network_profile(edition, team, args.allow_unattended_removal)
    declaration = safari.declaration(edition, team, services)
    hashes = {
        'network': compare(args.network_profile, mdm.encode(network), hold),
        'safari': compare(args.safari_declaration, (json.dumps(declaration, indent=2) + '\n').encode(), hold),
    }
    app = 'ai.milvago.' + edition
    provider = app + '.network-proxy'
    contents = args.app / 'Contents'
    base = {'com.apple.security.app-sandbox': True, 'com.apple.developer.team-identifier': team,
            'com.apple.security.application-groups': [team + '.' + app],
            'com.apple.developer.networking.networkextension': ['app-proxy-provider-systemextension']}
    roles = [
        (args.app, app, 'milvago-safari-app', {**base, 'com.apple.application-identifier': team + '.' + app,
                                             'com.apple.developer.system-extension.install': True}),
        (contents / 'PlugIns/Milvago Safari.appex', app + '.safari-extension', 'milvago-safari-extension',
         {'com.apple.security.app-sandbox': True, 'com.apple.security.application-groups': [team + '.' + app + '.browser']}),
        (contents / 'Library/SystemExtensions' / (provider + '.systemextension'), provider, 'milvago-network-proxy',
         {**base, 'com.apple.application-identifier': team + '.' + provider, 'com.apple.security.network.client': True}),
    ]
    bundles = {name: signed_bundle(path, team, args.version, name, image, rights, hold)
               for path, name, image, rights in roles}
    require(all(set(arches) >= set(bundles[app]) for arches in bundles.values()),
            'Missing extension architecture')
    return {'version': args.version, 'team': team, 'signed_targets': bundles, 'input_sha256': hashes,
            'safari_token': declaration['ServerToken'], 'mdm_delivery_verified': False}


def arguments():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--app', type=Path, required=True)
    parser.add_argument('--team-id', type=mdm.team_id, required=True)
    parser.add_argument('--version', required=True)
    return parser


def report(check):
    try:
        result = check()
    except (OSError, ValueError, RuntimeError, TypeError, subprocess.SubprocessError,
            plistlib.InvalidFileException, ExpatError):
        raise SystemExit('MDM target verification failed. Check the original files, identities and signatures.')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    parser = arguments()
    parser.add_argument('--edition', choices=['community', 'commercial'], required=True)
    parser.add_argument('--network-profile', type=Path, required=True)
    parser.add_argument('--safari-declaration', type=Path, required=True)
    parser.add_argument('--allow-unattended-removal', action='store_true')
    options = parser.parse_args()
    report(lambda: targets(options, safari.load_settings(sys.stdin.buffer)))
