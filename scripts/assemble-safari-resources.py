#!/usr/bin/env python3
"""Assemble frozen Safari resources only; no executables, signing or installation."""
import sys

if not sys.flags.isolated:
    print('{"status":"refused","reason":"Use Python isolated mode (-I)"}')
    raise SystemExit(2)

import argparse
from contextlib import contextmanager
import ctypes
import errno
import hashlib
import json
import os
import plistlib
import re
import secrets
import stat
import xml.etree.ElementTree as ET

ASSETS = (
    'safari-entry.js', 'safari-background.js', 'safari-transport.js', 'safari-policy.js', 'safari-documents.js', 'safari-capture.js',
    'restored-values.js', 'restored-view.js', 'capture.js', 'safari-control.js', 'safari-control-background.js', 'safari-page-guard.js',
    'detection-runtime.js', 'detection.js', 'detection-factory.js', 'broker.js', 'policy.js', 'model-access.js', 'model-rules.js', 'adapters.js',
    'safari-popup.html', 'safari-popup.js', 'safari-popup-status.js', 'popup.css', 'brand.css', 'appearance.js',
    'blocked.html', 'blocked.js', 'milvago-symbol-256.png', 'milvago-logo-horizontal-inverse.svg', 'milvago-logo-horizontal-mono-black.svg', 'Inter-latin.woff2', 'Inter-OFL.txt',
)
LANGUAGES = ('en', 'fr', 'es', 'pt-BR')


def activation_entitlements(team, edition):
    require(type(team) is str and re.fullmatch('[A-Z0-9]{10}', team) is not None and edition in ('community', 'commercial'))
    return {'com.apple.security.app-sandbox': True,
            'com.apple.developer.system-extension.install': True,
            'com.apple.developer.networking.networkextension': ['app-proxy-provider-systemextension'],
            'com.apple.application-identifier': team + '.ai.milvago.' + edition,
            'com.apple.security.application-groups': [team + '.ai.milvago.' + edition],
            'com.apple.developer.team-identifier': team}

SYSTEM_USAGE = "Allow Milvago to apply your organization's rules to supported AI applications."
ACTIVATION_SOURCES = ('packaging/macos/activation-state.h', 'packaging/macos/activation-state.c', 'packaging/macos/activation-identity.h', 'packaging/macos/activation-identity.m', 'packaging/macos/activation-controller.h', 'packaging/macos/activation-controller.m', 'macos-safari/native/application.h', 'macos-safari/native/application.c', 'macos-safari/native/installed.c', 'macos-safari/native/safari.h')
APPLICATION_IDENTITY_SOURCES = ('macos-artifact-identity/native/identity.h',
    'macos-artifact-identity/native/layout.c','macos-artifact-identity/native/macho.c',
    'macos-artifact-identity/native/signature.c','macos-artifact-identity/native/correspondence.c',
    'macos-artifact-identity/native/identity.c','macos-artifact-identity/native/review.c',
    'macos-artifact-identity/native/provider.c','macos-artifact-identity/native/safari.c',
    'macos-artifact-identity/native/safari_macho.c','macos-artifact-identity/native/application.c',
    'macos-artifact-identity/native/application_expected.c','macos-artifact-identity/native/application_retirement.c',
    'macos-artifact-identity/native/application_agent.c','macos-artifact-identity/native/release_location.c')
ACTIVATION_SOURCES += ('packaging/macos/network-lifecycle.h', 'packaging/macos/network-lifecycle.c', 'packaging/macos/network-lifecycle.m', 'packaging/macos/deactivation-state.h', 'packaging/macos/deactivation-state.c', 'packaging/macos/deactivation-controller.h', 'packaging/macos/deactivation-controller.m')
ACTIVATION_SOURCES += APPLICATION_IDENTITY_SOURCES
ACTIVATION_SOURCES += tuple('packaging/macos/' + name for name in ('network-client.h', 'network-client.c', 'network-client.m'))
TEMPLATES = ('safari-app-Info.plist.in', 'safari-extension-Info.plist.in', 'safari-app.entitlements', 'safari-extension.entitlements.in', 'browser-agent.entitlements.in')
SOURCE_FILES = tuple(sorted(
    ['extension/' + name for name in ASSETS]
    + ['Cargo.toml', 'extension/package.json', 'extension/manifest.json', 'extension/safari-package.js',
       'scripts/plan-safari-resources.mjs', 'scripts/assemble-safari-resources.py',
       'packaging/macos/safari-resource-profile.json', 'packaging/macos/safari-app.m']
    + ['packaging/macos/' + name for name in TEMPLATES]
    + list(ACTIVATION_SOURCES)
    + ['packaging/macos/safari-app-resources/' + language + '.lproj/' + name for language in LANGUAGES for name in ('Localizable.strings','InfoPlist.strings')]
))
COMPLETE = 'RESOURCE_ASSEMBLY_COMPLETE.json'
APP = 'Milvago Browser.app/Contents'
APPEX = APP + '/PlugIns/Milvago Safari.appex/Contents'
DOCTYPE = '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">'
FILE_LIMIT = 2 * 1024 * 1024
TOTAL_LIMIT = 16 * 1024 * 1024


class Refused(ValueError):
    pass


class PublicationUncertain(Refused):
    publication_uncertain = True
    stage_path = None
    rollback_confirmed = None


def require(condition):
    if not condition:
        raise Refused('Safari resource assembly refused')


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf8')


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def json_data(data, limit=65536):
    require(type(data) is bytes and len(data) <= limit)
    value = json.loads(data.decode('utf8'), object_pairs_hook=_pairs, parse_constant=lambda _: require(False))
    pending, nodes = [(value, 0)], 0
    while pending:
        item, depth = pending.pop()
        nodes += 1
        require(nodes <= 4096 and depth <= 32)
        if type(item) is dict:
            pending.extend((child, depth + 1) for child in item.values())
        elif type(item) is list:
            pending.extend((child, depth + 1) for child in item)
    return value


def exact(value, keys):
    require(type(value) is dict and set(value) == set(keys))


def same(value, expected):
    if type(value) is not type(expected):
        return False
    if type(value) is dict:
        return set(value) == set(expected) and all(same(value[key], item) for key, item in expected.items())
    if type(value) is list:
        return len(value) == len(expected) and all(same(left, right) for left, right in zip(value, expected))
    return value == expected


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(value):
    require(type(value) is str and re.fullmatch('[0-9a-f]{64}', value) is not None)
    return value


def version(value, minimum=False):
    require(type(value) is str and len(value) <= 23)
    pieces = value.split('.')
    require(len(pieces) in ((2, 3) if minimum else (3,)))
    require(all(re.fullmatch('0|[1-9][0-9]{0,4}', piece) is not None and int(piece) <= 65535 for piece in pieces))
    result = tuple(int(piece) for piece in pieces)
    require(not minimum or result[:2] >= (16, 4))
    return result


def metadata(info):
    return tuple(getattr(info, name) for name in ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))


@contextmanager
def root_directory(path, safe_ancestors=False):
    require(os.name == 'posix' and type(path) is str and path.startswith('/') and '\0' not in path)
    parts = path.split('/')[1:]
    require(parts and all(part not in ('', '.', '..') for part in parts))
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open('/', flags)
    try:
        if safe_ancestors:
            safe_ancestor(fd)
        for part in parts:
            child = os.open(part, flags, dir_fd=fd)
            previous = fd
            fd = child
            os.close(previous)
            if safe_ancestors:
                safe_ancestor(fd)
        yield fd
    finally:
        os.close(fd)


def read_file(root, relative, limit=FILE_LIMIT, trusted=False):
    parts = relative.split('/')
    require(parts and all(part not in ('', '.', '..') for part in parts) and not relative.startswith('/'))
    directory = os.dup(root)
    fd = None
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            previous = directory
            directory = child
            os.close(previous)
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 <= before.st_size <= limit)
        if trusted:
            require(before.st_uid in (0, os.geteuid()) and before.st_mode & 0o022 == 0 and acl_safe(fd))
        chunks, size = [], 0
        while True:
            chunk = os.read(fd, min(65536, limit - size + 1))
            if not chunk:
                break
            size += len(chunk)
            require(size <= limit)
            chunks.append(chunk)
        require(size == before.st_size and metadata(before) == metadata(os.fstat(fd)))
        return b''.join(chunks)
    finally:
        try:
            if fd is not None:
                os.close(fd)
        finally:
            os.close(directory)


def acl_safe(fd):
    if sys.platform == 'darwin':
        # Constants and return conventions come from the macOS sys/acl.h API.
        libc = ctypes.CDLL(None, use_errno=True)
        libc.acl_get_fd_np.argtypes = [ctypes.c_int, ctypes.c_int]
        libc.acl_get_fd_np.restype = ctypes.c_void_p
        libc.acl_valid.argtypes = [ctypes.c_void_p]
        libc.acl_valid.restype = ctypes.c_int
        libc.acl_get_entry.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p)]
        libc.acl_get_entry.restype = ctypes.c_int
        libc.acl_get_tag_type.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
        libc.acl_get_tag_type.restype = ctypes.c_int
        libc.acl_free.argtypes = [ctypes.c_void_p]
        libc.acl_free.restype = ctypes.c_int
        ctypes.set_errno(0)
        acl = libc.acl_get_fd_np(fd, 0x100)
        if not acl:
            return ctypes.get_errno() == errno.ENOENT
        ok = False
        try:
            if libc.acl_valid(acl) == 0:
                for index in range(170):
                    entry, tag = ctypes.c_void_p(), ctypes.c_int()
                    ctypes.set_errno(0)
                    result = libc.acl_get_entry(acl, 0 if index == 0 else -1, ctypes.byref(entry))
                    if result == -1:
                        ok = ctypes.get_errno() == errno.EINVAL
                        break
                    if result != 0 or index == 169 or not entry.value or libc.acl_get_tag_type(entry, ctypes.byref(tag)) != 0 or tag.value != 2:
                        break
        finally:
            ok = libc.acl_free(acl) == 0 and ok
        return ok
    if sys.platform.startswith('linux'):
        try:
            return not any(name in ('system.posix_acl_access', 'system.posix_acl_default') for name in os.listxattr(fd))
        except OSError as error:
            return error.errno in (errno.ENOTSUP, errno.EOPNOTSUPP)
    return False


def safe_ancestor(fd):
    info = os.fstat(fd)
    require(info.st_uid in (0, os.geteuid()) and acl_safe(fd))
    # A sticky trusted ancestor permits private children without permitting a
    # different OS account to rename or replace those children.
    require(info.st_mode & 0o022 == 0 or info.st_mode & stat.S_ISVTX != 0)


def plist_data(raw, replacements, expected):
    require(len(raw) <= 16384)
    text = raw.decode('utf8')
    for key, value in replacements.items():
        text = text.replace('@' + key + '@', value)
    require('@' not in text and '<!ENTITY' not in text.upper())
    text = text.replace(DOCTYPE, '')
    require('<!DOCTYPE' not in text.upper())
    tree = ET.fromstring(text)
    require(tree.tag == 'plist' and tree.attrib == {'version': '1.0'} and len(tree) == 1)
    count = [0]

    def parse(node, depth=0):
        count[0] += 1
        require(depth <= 16 and count[0] <= 256 and not node.attrib and not (node.tail or '').strip())
        if node.tag == 'string':
            require(not len(node) and len(node.text or '') <= 4096)
            return node.text or ''
        require(not (node.text or '').strip())
        if node.tag in ('true', 'false'):
            require(not len(node))
            return node.tag == 'true'
        if node.tag == 'array':
            return [parse(child, depth + 1) for child in node]
        require(node.tag == 'dict' and len(node) % 2 == 0)
        result = {}
        for index in range(0, len(node), 2):
            key = node[index]
            require(key.tag == 'key' and not key.attrib and not len(key) and key.text and key.text not in result and not (key.tail or '').strip())
            result[key.text] = parse(node[index + 1], depth + 1)
        return result

    value = parse(tree[0])
    require(same(value, expected))
    return plistlib.dumps(value, fmt=plistlib.FMT_XML, sort_keys=False)


def cargo_version(raw):
    text = raw.decode('utf8')
    require(len(raw) <= 65536)
    sections = re.split(r'(?m)^\[package\]\s*$', text)
    require(len(sections) == 2)
    package = re.split(r'(?m)^\s*\[', sections[1], maxsplit=1)[0]
    require('"""' not in package and "'''" not in package)
    lines = [line for line in package.splitlines() if re.match(r'^\s*version\b', line)]
    require(len(lines) == 1)
    match = re.fullmatch(r'\s*version\s*=\s*"([0-9.]+)"\s*(?:#.*)?', lines[0])
    require(match is not None)
    version(match.group(1))
    return match.group(1)


def strings_data(raw, expected):
    require(len(raw) <= 65536 and b'\0' not in raw)
    values = {}
    for line in raw.decode('utf8').splitlines():
        if not line.strip() or line.lstrip().startswith('//'):
            continue
        match = re.fullmatch(r'\s*("(?:[^"\\]|\\.)*")\s*=\s*("(?:[^"\\]|\\.)*")\s*;\s*', line)
        require(match is not None)
        key, value = json.loads(match.group(1)), json.loads(match.group(2))
        require(key not in values and type(value) is str and value and len(value) <= 4096)
        values[key] = value
    require(set(values) == set(expected))
    return raw


def locale_data(raw):
    return strings_data(raw, ['safariBody', 'safariOpen', 'safariSettingsUnavailable', 'safariSettingsHint', 'close', 'networkBody', 'networkActivate', 'networkIdle', 'networkChecking', 'networkActivating', 'networkApproval', 'networkSaving', 'networkStarting', 'networkConnecting', 'networkConnected', 'networkDisconnecting', 'networkDisconnected', 'networkReboot', 'networkInvalid', 'networkReconcile', 'networkRetire', 'networkRetireIdle', 'networkRetireChecking', 'networkRetireStopping', 'networkRetireRemoving', 'networkRetireApproval', 'networkRetireRemoved', 'networkRetireReboot', 'networkRetireInvalid', 'networkRetireReconcile', 'quit'])


def system_locale_data(raw):
    return strings_data(raw, ['NSSystemExtensionUsageDescription'])


def expected_manifest(base, freeze):
    require(type(base) is dict and type(base.get('name')) is str and type(base.get('description')) is str)
    for key, limit in [('name', 128), ('description', 512)]:
        value = base[key]
        require(value.strip() and len(value) <= limit and not re.search(r'[\x00-\x1f\x7f]', value) and '__MSG_' not in value)
        value.encode('utf8')
    scripts = base.get('content_scripts')
    require(type(scripts) is list and len(scripts) == 1 and type(scripts[0]) is dict)
    matches = scripts[0].get('matches')
    require(type(matches) is list and 1 <= len(matches) <= 64 and all(type(value) is str for value in matches) and len(set(matches)) == len(matches))
    for value in matches:
        require(value.startswith('https://') and value.endswith('/*') and len(value) <= 265)
        host = value[8:-2]
        require('.' in host and len(host) <= 253 and all(0 < len(label) <= 63 and re.fullmatch('[a-z0-9](?:[a-z0-9-]*[a-z0-9])?', label) for label in host.split('.')))
    return {
        'manifest_version': 2, 'name': base['name'], 'description': base['description'], 'version': freeze['release'],
        'permissions': ['nativeMessaging', 'storage', 'alarms', 'declarativeNetRequestWithHostAccess', 'webRequest', 'webNavigation', 'tabs', 'scripting', 'https://*/*'],
        'background': {'scripts': ['safari-entry.js'], 'type': 'module', 'persistent': True},
        'browser_specific_settings': {'safari': {'strict_min_version': freeze['minimum_safari_version']}},
        'browser_action': {'default_popup': 'safari-popup.html', 'default_title': base['name'], 'default_icon': 'milvago-symbol-256.png'},
        'icons': {'256': 'milvago-symbol-256.png'},
        'content_scripts': [{'matches': matches, 'js': ['adapters.js', 'restored-view.js', 'capture.js', 'safari-control.js', 'safari-capture.js'], 'run_at': 'document_start', 'all_frames': False}],
        'web_accessible_resources': ['blocked.html', 'milvago-logo-horizontal-inverse.svg', 'milvago-logo-horizontal-mono-black.svg', 'Inter-latin.woff2'],
        'content_security_policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'",
    }


def _write(root, relative, data):
    parts = relative.split('/')
    require(all(part not in ('', '.', '..') for part in parts))
    directory = os.dup(root)
    try:
        for part in parts[:-1]:
            try:
                os.mkdir(part, 0o700, dir_fd=directory)
            except FileExistsError:
                pass
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            previous = directory
            directory = child
            os.close(previous)
            info = os.fstat(directory)
            require(info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0 and acl_safe(directory))
        fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644, dir_fd=directory)
        try:
            require(stat.S_ISREG(os.fstat(fd).st_mode) and os.fstat(fd).st_nlink == 1)
            remaining = memoryview(data)
            while remaining:
                count = os.write(fd, remaining)
                require(count > 0)
                remaining = remaining[count:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(directory)
    finally:
        os.close(directory)


def inventory(root):
    files, folded = set(), set()

    def walk(fd, prefix='', depth=0):
        require(depth <= 16)
        for name in os.listdir(fd):
            relative = prefix + name
            require(len(files) + len(folded) <= 256 and relative.casefold() not in folded)
            folded.add(relative.casefold())
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            require(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))
            if stat.S_ISDIR(info.st_mode):
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                try:
                    walk(child, relative + '/', depth + 1)
                finally:
                    os.close(child)
            else:
                require(info.st_nlink == 1)
                files.add(relative)
    walk(root)
    return files


def sync_directories(root, depth=0, count=None):
    if count is None:
        count = [0]
    count[0] += 1
    require(depth <= 16 and count[0] <= 256)
    for name in os.listdir(root):
        info = os.stat(name, dir_fd=root, follow_symlinks=False)
        require(stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode))
        if stat.S_ISDIR(info.st_mode):
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root)
            try:
                sync_directories(child, depth + 1, count)
            finally:
                os.close(child)
    os.fsync(root)


def unlink_owned(root, name, identity):
    try:
        info = os.stat(name, dir_fd=root, follow_symlinks=False)
    except FileNotFoundError:
        return True
    if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != identity:
        return False
    os.unlink(name, dir_fd=root)
    return True


def publish_receipt(root, data, publication):
    temporary = '.resource-receipt-' + secrets.token_hex(16)
    fd = os.open(temporary, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=root)
    identity = None
    try:
        info = os.fstat(fd)
        identity = (info.st_dev, info.st_ino)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
        remaining = memoryview(data)
        while remaining:
            count = os.write(fd, remaining)
            require(count > 0)
            remaining = remaining[count:]
        require(os.fstat(fd).st_size == len(data))
        os.fsync(fd)
        named = os.stat(temporary, dir_fd=root, follow_symlinks=False)
        require(stat.S_ISREG(named.st_mode) and named.st_nlink == 1 and (named.st_dev, named.st_ino) == identity)
        # linkat creates the final name exclusively, with a complete payload.
        # A post-publication failure has a separate reconciliation outcome.
        publication['attempted'] = True
        os.link(temporary, COMPLETE, src_dir_fd=root, dst_dir_fd=root, follow_symlinks=False)
        require(unlink_owned(root, temporary, identity) and os.fstat(fd).st_nlink == 1)
        os.fsync(root)
    except BaseException:
        rollback = True
        try:
            if publication['attempted']:
                rollback = unlink_owned(root, COMPLETE, identity)
            if identity is not None:
                rollback = unlink_owned(root, temporary, identity) and rollback
            if publication['attempted']:
                os.fsync(root)
        except BaseException:
            rollback = False
        publication['rollback_confirmed'] = rollback
        raise
    finally:
        os.close(fd)


def write_stage(output_parent, edition, release, output, receipt):
    publication = {'attempted': False, 'stage_path': None, 'rollback_confirmed': None}
    try:
        with root_directory(output_parent, safe_ancestors=True) as parent:
            info = os.fstat(parent)
            require(info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0 and acl_safe(parent))
            name = 'safari-resources-' + edition + '-' + release + '-' + secrets.token_hex(16)
            publication['stage_path'] = os.path.join(output_parent, name)
            os.mkdir(name, 0o700, dir_fd=parent)
            stage = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            try:
                for relative, raw in sorted(output.items()):
                    _write(stage, relative, raw)
                require(inventory(stage) == set(output))
                for relative, raw in output.items():
                    require(read_file(stage, relative) == raw)
                sync_directories(stage)
                os.fsync(parent)
                require(inventory(stage) == set(output))
                publish_receipt(stage, canonical(receipt) + b'\n', publication)
            finally:
                os.close(stage)
        return publication['stage_path'], receipt
    except BaseException as error:
        # The kernel may have committed a link before Python receives an error.
        # Closures are ambiguous too: never retry close or report a clean refusal
        # after the final name might have existed.
        if publication['attempted']:
            uncertain = PublicationUncertain('Resource publication must be reconciled')
            uncertain.stage_path = publication['stage_path']
            uncertain.rollback_confirmed = publication['rollback_confirmed']
            raise uncertain from error
        raise


def prepare_resources(source_root, freeze, plan, reservation):
    exact(freeze, ('schema', 'edition', 'release', 'minimum_safari_version', 'team_id', 'source_freeze_sha256', 'manifest_sha256', 'files'))
    exact(plan, ('schema', 'manifest', 'assets'))
    exact(reservation, ('schema', 'edition', 'release', 'source_freeze_sha256', 'resources_sha256', 'reservation_id'))
    require(all(type(value['schema']) is int and value['schema'] == 1 for value in (freeze, plan, reservation)))
    require(freeze['edition'] in ('community', 'commercial') and type(freeze['edition']) is str)
    version(freeze['release'])
    version(freeze['minimum_safari_version'], True)
    require(type(freeze['team_id']) is str and re.fullmatch('[A-Z0-9]{10}', freeze['team_id']) is not None)
    digest(freeze['source_freeze_sha256'])
    digest(freeze['manifest_sha256'])
    exact(freeze['files'], SOURCE_FILES)
    for value in freeze['files'].values():
        digest(value)
    require(type(reservation['reservation_id']) is str and re.fullmatch('[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}', reservation['reservation_id']) is not None)
    require(all(reservation[key] == freeze[key] for key in ('edition', 'release', 'source_freeze_sha256')))
    resource_digest = sha(b'milvago-safari-resources-v1\0' + canonical(freeze))
    require(digest(reservation['resources_sha256']) == resource_digest)
    require(same(plan['assets'], list(ASSETS)) and len(set(path.casefold() for path in SOURCE_FILES)) == len(SOURCE_FILES))
    data, size = {}, 0
    with root_directory(source_root) as root:
        require(os.fstatvfs(root).f_flag & os.ST_RDONLY != 0)
        for relative in SOURCE_FILES:
            raw = read_file(root, relative)
            size += len(raw)
            require(size <= TOTAL_LIMIT and sha(raw) == digest(freeze['files'][relative]))
            data[relative] = raw
    profile = json_data(data['packaging/macos/safari-resource-profile.json'], 4096)
    exact(profile, ('schema', 'edition', 'previous_release'))
    require(type(profile['schema']) is int and profile['schema'] == 1 and profile['edition'] == freeze['edition'])
    require(version(freeze['release']) > version(profile['previous_release']))
    base = json_data(data['extension/manifest.json'])
    package = json_data(data['extension/package.json'])
    require(type(base) is dict and type(package) is dict and base.get('version') == package.get('version') == cargo_version(data['Cargo.toml']) == freeze['release'])
    require(same(plan['manifest'], expected_manifest(base, freeze)))
    manifest = (json.dumps(plan['manifest'], ensure_ascii=False, indent=2, allow_nan=False) + '\n').encode('utf8')
    require(sha(manifest) == freeze['manifest_sha256'])
    edition, release = freeze['edition'], freeze['release']
    substitutions = {'EDITION': edition, 'AGENT_VERSION': release, 'TEAM_ID': freeze['team_id']}
    common = {'CFBundleName': 'Milvago Browser', 'CFBundleDisplayName': 'Milvago Browser', 'CFBundleShortVersionString': release,
              'CFBundleVersion': release, 'CFBundleDevelopmentRegion': 'en', 'LSMinimumSystemVersion': '15.0'}
    app_info = dict(common, CFBundleIdentifier='ai.milvago.' + edition, CFBundleExecutable='milvago-safari-app',
                    CFBundlePackageType='APPL', CFBundleLocalizations=list(LANGUAGES), NSPrincipalClass='NSApplication', NSSystemExtensionUsageDescription=SYSTEM_USAGE)
    extension_info = dict(common, CFBundleIdentifier='ai.milvago.' + edition + '.safari-extension', CFBundleExecutable='milvago-safari-extension',
                          CFBundlePackageType='XPC!', NSExtension={'NSExtensionPointIdentifier': 'com.apple.Safari.web-extension', 'NSExtensionPrincipalClass': 'MLVSafariRequestHandler'})
    group = freeze['team_id'] + '.ai.milvago.' + edition + '.browser'
    output = {
        APP + '/Info.plist': plist_data(data['packaging/macos/safari-app-Info.plist.in'], substitutions, app_info),
        APPEX + '/Info.plist': plist_data(data['packaging/macos/safari-extension-Info.plist.in'], substitutions, extension_info),
        APPEX + '/Resources/manifest.json': manifest,
        'Signing/safari-app.entitlements': plist_data(data['packaging/macos/safari-app.entitlements'], substitutions, activation_entitlements(freeze['team_id'], edition)),
        'Signing/safari-extension.entitlements': plist_data(data['packaging/macos/safari-extension.entitlements.in'], substitutions, {'com.apple.security.app-sandbox': True, 'com.apple.security.application-groups': [group]}),
        'Signing/browser-agent.entitlements': plist_data(data['packaging/macos/browser-agent.entitlements.in'], substitutions, {'com.apple.security.application-groups': [group]}),
    }
    for language in LANGUAGES:
        output[APP + '/Resources/' + language + '.lproj/Localizable.strings'] = locale_data(data['packaging/macos/safari-app-resources/' + language + '.lproj/Localizable.strings'])
        output[APP + '/Resources/' + language + '.lproj/InfoPlist.strings'] = system_locale_data(data['packaging/macos/safari-app-resources/' + language + '.lproj/InfoPlist.strings'])
    for name in ASSETS:
        output[APPEX + '/Resources/' + name] = data['extension/' + name]
    receipt = {'schema': 1, 'kind': 'safari-resources-only', 'installable': False, 'signed': False, 'native_verified': False,
               'global_release_availability_verified': False, 'edition': edition, 'release': release, 'team_id': freeze['team_id'],
               'reservation_id': reservation['reservation_id'], 'source_freeze_sha256': freeze['source_freeze_sha256'],
               'resources_sha256': resource_digest, 'files': {path: {'sha256': sha(raw), 'bytes': len(raw)} for path, raw in sorted(output.items())}}
    return output, receipt


def assemble(source_root, output_parent, freeze, plan, reservation):
    output, receipt = prepare_resources(source_root, freeze, plan, reservation)
    return write_stage(output_parent, receipt['edition'], receipt['release'], output, receipt)


def capture_stage(root, expected):
    """Return bounded bytes, never an authorization to reopen mutable paths."""
    captured = {}
    total = [0]

    def walk(fd, prefix='', depth=0):
        before = os.fstat(fd)
        require(depth <= 16 and stat.S_ISDIR(before.st_mode) and before.st_uid == os.geteuid())
        require(stat.S_IMODE(before.st_mode) == 0o700 and acl_safe(fd))
        children = {path[len(prefix):].split('/')[0] for path in expected if path.startswith(prefix)}
        names = set()
        with os.scandir(fd) as entries:
            for entry in entries:
                require(entry.name in children and entry.name not in names)
                names.add(entry.name)
        require(names == children)
        for name in sorted(names):
            relative = prefix + name
            named = os.stat(name, dir_fd=fd, follow_symlinks=False)
            require(named.st_uid == os.geteuid())
            if relative in expected:
                mode = stat.S_IMODE(named.st_mode)
                allowed = 0o600 if relative == COMPLETE else 0o644
                require(stat.S_ISREG(named.st_mode) and named.st_nlink == 1 and mode & ~allowed == 0 and mode & 0o400)
                raw = read_file(fd, name, trusted=True)
                total[0] += len(raw)
                require(total[0] <= TOTAL_LIMIT and raw == expected[relative])
                captured[relative] = raw
            else:
                require(stat.S_ISDIR(named.st_mode))
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                try:
                    require(metadata(named) == metadata(os.fstat(child)))
                    walk(child, relative + '/', depth + 1)
                finally:
                    os.close(child)
            require(metadata(named) == metadata(os.stat(name, dir_fd=fd, follow_symlinks=False)))
        require(metadata(before) == metadata(os.fstat(fd)))

    walk(root)
    require(set(captured) == set(expected))
    return captured


def verify_stage(source_root, stage_path, freeze, plan, reservation):
    # Recompute from the readonly source, including the receipt. A self-reported
    # hash inventory or a lost CLI acknowledgement cannot authorize consumption.
    expected, receipt = prepare_resources(source_root, freeze, plan, reservation)
    require(type(stage_path) is str)
    parent_path, separator, name = stage_path.rpartition('/')
    require(separator and parent_path and re.fullmatch(
        'safari-resources-' + re.escape(receipt['edition']) + '-' + re.escape(receipt['release']) + '-[0-9a-f]{32}', name) is not None)
    expected[COMPLETE] = canonical(receipt) + b'\n'
    with root_directory(parent_path, safe_ancestors=True) as parent:
        info = os.fstat(parent)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700 and acl_safe(parent))
        named = os.stat(name, dir_fd=parent, follow_symlinks=False)
        require(stat.S_ISDIR(named.st_mode))
        stage = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
        try:
            require(metadata(named) == metadata(os.fstat(stage)))
            captured = capture_stage(stage, expected)
            require(metadata(named) == metadata(os.stat(name, dir_fd=parent, follow_symlinks=False)))
        finally:
            os.close(stage)
    del captured[COMPLETE]
    return captured, receipt


def config_file(path, trusted=False):
    require(type(path) is str and path.startswith('/'))
    parent, leaf = path.rsplit('/', 1)
    with root_directory(parent, safe_ancestors=trusted) as root:
        return json_data(read_file(root, leaf, 65536, trusted=trusted))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'freeze', 'plan', 'reservation'):
        parser.add_argument('--' + name, required=True)
    destination = parser.add_mutually_exclusive_group(required=True)
    destination.add_argument('--output-parent')
    destination.add_argument('--verify-stage')
    args = parser.parse_args()
    values = (config_file(args.freeze, trusted=True), config_file(args.plan), config_file(args.reservation, trusted=True))
    if args.verify_stage:
        _, receipt = verify_stage(args.source, args.verify_stage, *values)
        print(json.dumps({'status': 'resources_verified', 'path': args.verify_stage, 'resources_sha256': receipt['resources_sha256'],
                          'installable': False, 'signed': False, 'native_verified': False, 'global_release_availability_verified': False}))
    else:
        path, _ = assemble(args.source, args.output_parent, *values)
        print(json.dumps({'status': 'resources_assembled', 'path': path, 'installable': False, 'signed': False}))


if __name__ == '__main__':
    try:
        main()
    except PublicationUncertain as error:
        print(json.dumps({'status': 'needs_validation', 'reason': 'Resource publication outcome uncertain', 'path': error.stage_path,
                          'rollback_confirmed': error.rollback_confirmed, 'installable': False, 'signed': False}))
        raise SystemExit(3)
    except (OSError, ValueError, TypeError, KeyError, UnicodeError, ET.ParseError, AttributeError, RecursionError, OverflowError):
        print(json.dumps({'status': 'refused', 'reason': 'Safari resource inputs or output refused'}))
        raise SystemExit(2)
