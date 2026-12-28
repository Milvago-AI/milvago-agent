#!/usr/bin/env python3
"""Prepare an Installer project from two private candidate trees; never sign or install."""
import sys
if not sys.flags.isolated:
    raise SystemExit('Use isolated Python (-I) inside the qualification sandbox')
import argparse
from contextlib import ExitStack
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import struct
import xml.etree.ElementTree as ET

HERE = Path(__file__).parent


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


packet = module('installer_packet', 'pack-macos-release.py')
resources = module('installer_resources', 'assemble-safari-resources.py')
TARGETS = ('aarch64-apple-darwin', 'x86_64-apple-darwin')
SEAL = 21 + len(packet.ASSETS)  # Safari resource seal, just before the provider files
EXECUTABLES = (0, 1, 3, 4, 8, 20, SEAL + 2)
PLISTS = (2, 7, 19, SEAL + 1)


def require(value):
    if not value:
        raise ValueError('installer project refused')


def release_version(value):
    require(type(value) is str and re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', value))
    require(all(int(part) <= 65535 for part in value.split('.')))
    return value


destination = packet.installer_destination


def inspect_candidate(candidate, edition, release, target):
    """Format/consistency checks only. Native signature inspection remains mandatory."""
    sizes = [record[1].st_size for record in candidate.files]
    require(sum(sizes[7:]) <= 128 * 1024 * 1024 and sum(sizes[21:SEAL]) <= 16 * 1024 * 1024)
    for index in PLISTS:
        require(sizes[index] <= 65536)
    for index in (5, 6, 10, SEAL, SEAL + 9, SEAL + 10):
        require(sizes[index] <= 2 * 1024 * 1024)
    for index in (9, SEAL + 8):
        require(sizes[index] <= 128 * 1024)
    for index in (*range(11, 19), *range(SEAL + 4, SEAL + 8)):
        require(sizes[index] <= 65536)
    require(sizes[SEAL + 3] <= 8192)
    cpu = 0x0100000C if target == TARGETS[0] else 0x01000007
    for index in EXECUTABLES:
        header = os.pread(candidate.files[index][0], 32, 0)
        require(len(header) == 32 and header[:4] == b'\xcf\xfa\xed\xfe')
        require(struct.unpack_from('<I', header, 4)[0] == cpu)
    require(candidate.files[1][2] == candidate.files[4][2])
    identities = ('ai.milvago.' + edition + suffix for suffix in ('.review', '', '.safari-extension', '.network-proxy'))
    info = []
    for index, identity in zip(PLISTS, identities):
        value = plistlib.loads(os.pread(candidate.files[index][0], sizes[index], 0))
        require(type(value) is dict and value.get('CFBundleIdentifier') == identity)
        require(value.get('CFBundleVersion') == value.get('CFBundleShortVersionString') == release)
        info.append(value)
    # Review and Provider embed the common source declaration. It is not provenance proof.
    declarations = [info[i].get('MilvagoSourceFreezeSHA256') for i in (0, 3)]
    require(declarations[0] == declarations[1] and type(declarations[0]) is str
            and re.fullmatch('[0-9a-f]{64}', declarations[0]))
    candidate.check()
    return declarations[0]


def create_file(root, relative, producer, mode=0o600):
    """Exclusive descriptor-relative output, including streamed large binaries."""
    parts = relative.split('/')
    require(all(part not in ('', '.', '..') for part in parts))
    parent = os.dup(root)
    try:
        for part in parts[:-1]:
            try:
                os.mkdir(part, 0o700, dir_fd=parent)
            except FileExistsError:
                pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            os.close(parent)
            parent = child
            info = os.fstat(parent)
            require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700 and resources.acl_safe(parent))
        fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
        try:
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid() and resources.acl_safe(fd))
            producer(fd)
            os.fchmod(fd, mode)
            os.fsync(fd)
            result = packet.stamp(os.fstat(fd))
        finally:
            os.close(fd)
        os.fsync(parent)
        return result
    finally:
        os.close(parent)


def check_output(root, expected):
    directories = {'': set()}
    for path in expected:
        parts = path.split('/')
        for index, part in enumerate(parts):
            directories.setdefault('/'.join(parts[:index]), set()).add(part)
            if index + 1 < len(parts):
                directories.setdefault('/'.join(parts[:index + 1]), set())
    with ExitStack() as stack:
        opened = {'': root}
        for path in sorted((p for p in directories if p), key=lambda p: (p.count('/'), p)):
            parent, _, name = path.rpartition('/')
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=opened[parent])
            stack.callback(os.close, fd)
            opened[path] = fd
        for path, fd in opened.items():
            info = os.fstat(fd)
            require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700 and resources.acl_safe(fd))
            with os.scandir(fd) as entries:
                require({entry.name for entry in entries} == directories[path])
        for path, (size, digest, mode, identity) in expected.items():
            parent, _, name = path.rpartition('/')
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=opened[parent])
            try:
                info = os.fstat(fd)
                require(packet.stamp(info) == identity and info.st_size == size and stat.S_IMODE(info.st_mode) == mode)
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid() and resources.acl_safe(fd))
                require(packet.Candidate.digest(fd, size).hex() == digest)
                require(packet.stamp(os.fstat(fd)) == identity
                        and packet.stamp(os.stat(name, dir_fd=opened[parent], follow_symlinks=False)) == identity)
            finally:
                os.close(fd)
        for path, fd in opened.items():
            if path:
                parent, _, name = path.rpartition('/')
                require(packet.stamp(os.fstat(fd))[:5] == packet.stamp(os.stat(name, dir_fd=opened[parent], follow_symlinks=False))[:5])


def preinstall(edition, release):
    # Read-only checks: leave all provisioning and service work to install-macos-agent.
    return ('''#!/bin/sh
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
uid=$(/usr/bin/id -u) || exit 1
[ "$uid" = 0 ] && [ "${3:-}" = / ] || exit 1
safe_parent() {
  [ ! -L "$1" ] && [ -d "$1" ] || return 1
  value=$(/usr/bin/stat -f '%u:%g:%OLp' "$1") || return 1
  case "$value" in 0:0:755|0:0:750|0:0:700|0:80:755|0:80:750|0:80:700) ;; *) return 1 ;; esac
  # Extended ACLs must not add access beyond the POSIX mode.
  listing=$(/bin/ls -lde "$1") || return 1
  [ "$(printf '%s\\n' "$listing" | /usr/bin/wc -l | /usr/bin/tr -d ' ')" = 1 ] || return 1
}
safe_parent /Library
safe_parent '/Library/Application Support'
base='/Library/Application Support/Milvago Installer'
if [ -e "$base" ] || [ -L "$base" ]; then safe_parent "$base"; fi
if [ -e "$base/EDITION" ] || [ -L "$base/EDITION" ]; then safe_parent "$base/EDITION"; fi
[ ! -e "$base/EDITION/RELEASE" ] && [ ! -L "$base/EDITION/RELEASE" ] || exit 1
exit 0
'''.replace('EDITION', edition).replace('RELEASE', release)).encode('utf-8')


def component_command(namespace, identifier, release, filename='payload.pkg', scripts='Scripts'):
    # pkgbuild includes "." in the BOM. Its permissions belong to Milvago staging.
    return ['/usr/bin/pkgbuild', '--root', 'Root/' + namespace,
            '--install-location', '/Library/Application Support/' + namespace,
            '--component-plist', 'Components.plist', '--scripts', scripts, '--ownership', 'recommended',
            '--identifier', identifier, '--version', release, filename]


def distribution(edition, release, *, title=None, components=None):
    if components is None:
        components = [('payload', 'ai.milvago.' + edition + '.initial-payload', 'payload.pkg')]
    root = ET.Element('installer-gui-script', {'minSpecVersion': '2'})
    ET.SubElement(root, 'title').text = title or ('Milvago ' + ('Community' if edition == 'community' else 'Enterprise'))
    ET.SubElement(root, 'options', {'customize': 'never', 'require-scripts': 'false'})
    ET.SubElement(root, 'domains', {'enable_anywhere': 'false', 'enable_currentUserHome': 'false', 'enable_localSystem': 'true'})
    versions = ET.SubElement(ET.SubElement(root, 'volume-check'), 'allowed-os-versions')
    ET.SubElement(versions, 'os-version', {'min': '15.0'})
    outline = ET.SubElement(root, 'choices-outline')
    for key, identifier, _ in components:
        ET.SubElement(outline, 'line', {'choice': key})
        choice = ET.SubElement(root, 'choice', {'id': key, 'visible': 'false', 'enabled': 'false', 'selected': 'true'})
        ET.SubElement(choice, 'pkg-ref', {'id': identifier})
    for _, identifier, filename in components:
        ET.SubElement(root, 'pkg-ref', {'id': identifier, 'version': release, 'onConclusion': 'none'}).text = filename
    return ET.tostring(root, encoding='utf-8', xml_declaration=True)


def prepare(arm, intel, edition, release, output_parent):
    require(edition in ('community', 'commercial'))
    release_version(release)
    with ExitStack() as stack:
        candidates = [stack.enter_context(packet.Candidate(path, edition)) for path in (arm, intel)]
        declarations = [inspect_candidate(candidate, edition, release, target) for candidate, target in zip(candidates, TARGETS)]
        require(declarations[0] == declarations[1])
        parent = stack.enter_context(resources.root_directory(output_parent, safe_ancestors=True))
        info = os.fstat(parent)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700 and resources.acl_safe(parent))
        name = 'installer-project-' + edition + '-' + release
        os.mkdir(name, 0o700, dir_fd=parent)
        root = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        stack.callback(os.close, root)
        root_identity = packet.stamp(os.fstat(root))[:5]
        output = {}
        def add(path, producer, size, digest, mode=0o600):
            identity = create_file(root, path, producer, mode)
            output[path] = (size, digest, mode, identity)
        for candidate, target in zip(candidates, TARGETS):
            base = 'Root/Milvago Installer/' + edition + '/' + release + '/' + target + '/'
            add(base + candidate.names[0], lambda fd: candidate.copy(0, fd), candidate.files[0][1].st_size, candidate.files[0][2].hex(), 0o755)
            for index, path in enumerate(candidate.names):
                add(base + 'Payload/' + destination(index, path), lambda fd, i=index: candidate.copy(i, fd), candidate.files[index][1].st_size, candidate.files[index][2].hex())
        recipe = {
            'schema': 1, 'edition': edition, 'release': release, 'targets': list(TARGETS),
            'declared_source_sha256': declarations[0], 'signature_verified': False,
            'source_provenance_verified': False, 'installable': False, 'native_qualified': False,
            'working_directory': name,
            'commands': [
                component_command('Milvago Installer', 'ai.milvago.' + edition + '.initial-payload', release),
                ['/usr/bin/productbuild', '--distribution', 'Distribution.xml', '--package-path', '.', 'unsigned-milvago-macos-package.pkg'],
            ],
            'candidate_files': {target: {path: {'bytes': record[1].st_size, 'sha256': record[2].hex()}
                                        for path, record in zip(candidate.names, candidate.files)}
                                for target, candidate in zip(TARGETS, candidates)},
        }
        for path, data, mode in (
            ('Components.plist', plistlib.dumps([]), 0o600),
            ('Distribution.xml', distribution(edition, release), 0o600),
            ('Scripts/preinstall', preinstall(edition, release), 0o755),
            ('BUILD-UNSIGNED.json', (json.dumps(recipe, sort_keys=True, indent=2) + '\n').encode(), 0o600),
        ):
            add(path, lambda fd, raw=data: packet.write_all(fd, raw), len(data), hashlib.sha256(data).hexdigest(), mode)
        for candidate in candidates:
            candidate.check()
        check_output(root, output)
        require(root_identity == packet.stamp(os.fstat(root))[:5]
                == packet.stamp(os.stat(name, dir_fd=parent, follow_symlinks=False))[:5])
        os.fsync(root)
        os.fsync(parent)
        path = str(Path(output_parent) / name)
    return path, recipe


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('arm', 'intel', 'edition', 'release', 'output-parent'):
        parser.add_argument('--' + name, required=True)
    args = parser.parse_args()
    try:
        path, _ = prepare(args.arm, args.intel, args.edition, args.release, args.output_parent)
        print(json.dumps({'status': 'installer_project_prepared', 'path': path, 'installable': False, 'native_qualified': False}))
        return 0
    except (OSError, ValueError, plistlib.InvalidFileException):
        print(json.dumps({'status': 'refused', 'partial_output_may_exist': True, 'installable': False}))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
