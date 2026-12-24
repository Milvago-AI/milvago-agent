#!/usr/bin/env python3
"""Offline build worker: source-bound unsigned Agent phase, never sign or install."""
import sys
if not sys.flags.isolated:
    raise SystemExit('Use Python isolated mode (-I)')
import argparse
import base64
from contextlib import ExitStack
import importlib.util
import io
import ipaddress
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import struct
import subprocess
import time
import tempfile
import unicodedata
import zipfile
import zlib

HERE = Path(__file__).parent


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


resources = module('native_resources', HERE / 'assemble-safari-resources.py')
firefox_signature = module('native_firefox', HERE / 'macos-firefox-signature.py')
artifact = module('native_artifact', HERE / 'macos-artifact.py')
factory_recipe = module('native_factory_recipe', HERE / 'macos-factory-recipe.py')
require = resources.require
MAX_FILES = 2000
SOURCE_LIMIT = 128 * 1024 * 1024
ARTIFACT_LIMIT = 128 * 1024 * 1024
# The second list keeps Safari sites open under page control: test builds only.
AGENT_FEATURES = (['portable-proxy', 'safari-browser'], ['portable-proxy', 'safari-browser', 'safari-page-control'])
ROLES = ('agent', 'code-verifier', 'review', 'network-provider', 'containing-app', 'safari-extension')


def role_fact_key(role):
    require(role in ROLES)
    return {'agent': 'agent', 'code-verifier': 'verifier', 'review': 'review', 'network-provider': 'provider', 'containing-app': 'application', 'safari-extension': 'safari'}[role]


def carrier_kind(role):
    require(role in ROLES)
    return {'agent': 'unsigned-agent-resource-carrier', 'code-verifier': 'unsigned-code-verifier-resource-carrier', 'review': 'unsigned-review-resource-carrier', 'network-provider': 'unsigned-network-provider-resource-carrier', 'containing-app': 'unsigned-containing-app-resource-carrier', 'safari-extension': 'unsigned-safari-extension-resource-carrier'}[role]


def phase_kind(role):
    require(role in ROLES)
    return {'agent': 'unsigned-agent-phase', 'code-verifier': 'unsigned-code-verifier-phase', 'review': 'unsigned-review-phase', 'network-provider': 'unsigned-network-provider-phase', 'containing-app': 'unsigned-containing-app-phase', 'safari-extension': 'unsigned-safari-extension-phase'}[role]



class ExportIncomplete(resources.Refused):
    """Precreated transport files may be partial; they never authorize signing."""


def export_bytes(output_root, binary, files, role="agent"):
    """Write two bounded, precreated transport leaves inside the build sandbox.

    The outer coordinator exposes only these leaves, with a hard OS file-size
    limit. It must stop the whole sandbox before capturing them. The JSON carrier
    is untrusted data; interpret it only inside a subsequent isolated verifier.
    """
    require(role in ROLES)
    require(type(binary)is bytes and 0<len(binary)<=ARTIFACT_LIMIT)
    require(type(files)is dict and 1<=len(files)<=255)
    total=0;encoded={};aliases=set()
    for path,raw in files.items():
        relative(path);alias=unicodedata.normalize('NFD',path).casefold()
        require(alias not in aliases and type(raw)is bytes and len(raw)<=2*1024*1024)
        aliases.add(alias);total+=len(raw);require(total<=64*1024*1024)
        encoded[path]=base64.b64encode(raw).decode('ascii')
    carrier=resources.canonical({'schema':1,'kind':carrier_kind(role),'files':encoded})
    require(len(carrier)<=ARTIFACT_LIMIT)
    return _export_encoded(output_root,binary,carrier)


def _export_encoded(output_root,binary,carrier):
    # The fixed opaque transport keeps the existing per-leaf OS/capture limit.
    require(type(binary)is bytes and 0<len(binary)<=ARTIFACT_LIMIT)
    require(type(carrier)is bytes and 0<len(carrier)<=ARTIFACT_LIMIT)
    values={'agent.bin':binary,'resources.json':carrier};started=False
    try:
        with resources.root_directory(output_root,safe_ancestors=True) as root,ExitStack() as opened:
            root_info=os.fstat(root)
            require(root_info.st_uid==os.geteuid() and stat.S_IMODE(root_info.st_mode)==0o700 and resources.acl_safe(root))
            descriptors={}
            for name in values:
                fd=os.open(name,os.O_WRONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=root)
                opened.callback(os.close,fd);info=os.fstat(fd)
                require(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1 and info.st_size==0 and resources.acl_safe(fd))
                require(resources.metadata(info)==resources.metadata(os.stat(name,dir_fd=root,follow_symlinks=False)))
                descriptors[name]=(fd,info)
            require(len({(info.st_dev,info.st_ino)for _,info in descriptors.values()})==2)
            for name,raw in values.items():
                fd,before=descriptors[name];started=True;view=memoryview(raw)
                while view:
                    count=os.write(fd,view);require(count>0);view=view[count:]
                os.fsync(fd);after=os.fstat(fd)
                require(resources.metadata(before)[:6]==resources.metadata(after)[:6] and after.st_size==len(raw) and resources.acl_safe(fd))
                require(resources.metadata(after)==resources.metadata(os.stat(name,dir_fd=root,follow_symlinks=False)))
            require(resources.metadata(root_info)==resources.metadata(os.fstat(root)))
        return {'kind':'unsigned-byte-transport','files':{name:{'bytes':len(raw),'sha256':resources.sha(raw)}for name,raw in values.items()},'signed':False,'source_provenance_verified':False,'installable':False}
    except BaseException as error:
        if started:raise ExportIncomplete('partial transport files require reconciliation')from error
        raise


def relative(path, empty=False):
    require(type(path) is str and (empty and path == '' or 0 < len(path.encode('utf8')) <= 512))
    if path:
        require(all(part not in ('', '.', '..', '.git') and len(part.encode('utf8')) <= 255 for part in path.split('/')))
        require(not re.search(r'[\x00-\x1f\x7f]', path))
    return path


def inventory(root):
    files, directories, aliases = set(), set(), set()
    def walk(fd, prefix='', depth=0):
        require(depth <= 32)
        with os.scandir(fd) as entries:
            for entry in entries:
                path = relative(prefix + entry.name)
                alias = unicodedata.normalize('NFD', path).casefold()
                require(len(aliases) < MAX_FILES * 2 and alias not in aliases)
                aliases.add(alias)
                info = os.stat(entry.name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    directories.add(path)
                    child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                    try: walk(child, path + '/', depth + 1)
                    finally: os.close(child)
                else:
                    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
                    files.add(path)
    walk(root)
    return files, directories


def capture_source(source_root, freeze):
    resources.exact(freeze, ('schema', 'edition', 'release', 'source_sha256', 'files'))
    require(type(freeze['schema']) is int and freeze['schema'] == 1 and freeze['edition'] in ('community', 'commercial'))
    resources.version(freeze['release'])
    require(type(freeze['files']) is dict and 1 <= len(freeze['files']) <= MAX_FILES)
    directories, aliases = set(), set()
    for path, checksum in freeze['files'].items():
        relative(path)
        resources.digest(checksum)
        alias = unicodedata.normalize('NFD', path).casefold()
        require(alias not in aliases)
        aliases.add(alias)
        parts = path.split('/')
        directories.update('/'.join(parts[:index]) for index in range(1, len(parts)))
    expected_digest = resources.sha(b'milvago-macos-source-v1\0' + resources.canonical({key: freeze[key] for key in ('schema', 'edition', 'release', 'files')}))
    require(resources.digest(freeze['source_sha256']) == expected_digest)
    captured, size = {}, 0
    with resources.root_directory(source_root) as root:
        require(os.fstatvfs(root).f_flag & os.ST_RDONLY != 0)
        require(inventory(root) == (set(freeze['files']), directories))
        for path, checksum in sorted(freeze['files'].items()):
            data = resources.read_file(root, path, 8 * 1024 * 1024)
            size += len(data)
            require(size <= SOURCE_LIMIT and resources.sha(data) == checksum)
            captured[path] = data
        require(inventory(root) == (set(freeze['files']), directories))
    return captured


def crx_fields(raw, order):
    # crxpack emits only canonical length-delimited protobuf fields in this order.
    offset = 0
    def integer():
        nonlocal offset
        value = 0
        for shift in range(0, 28, 7):
            require(offset < len(raw))
            byte = raw[offset]
            offset += 1
            value |= (byte & 127) << shift
            if byte < 128:
                require(shift == 0 or byte != 0)
                return value
        raise resources.Refused('invalid CRX3 field')
    result = []
    for field in order:
        require(integer() == field * 8 + 2)
        size = integer()
        require(0 < size <= len(raw) - offset)
        result.append(raw[offset:offset + size])
        offset += size
    require(offset == len(raw))
    return result


def verify_crx3(header, archive, key_text, expected_id):
    require(0 < len(header) <= 16384)
    proof, signed = crx_fields(header, (2, 10000))
    key, signature = crx_fields(proof, (1, 2))
    require(len(key) <= 2048 and 256 <= len(signature) <= 1024)
    require(base64.b64encode(key).decode('ascii') == key_text)
    identifier = hashlib.sha256(key).digest()[:16]
    require(crx_fields(signed, (1,)) == [identifier])
    require(identifier.hex().translate(str.maketrans('0123456789abcdef', 'abcdefghijklmnop')) == expected_id)
    message = b'CRX3 SignedData\0' + struct.pack('<I', len(signed)) + signed + archive
    # The builder only receives the release's public key. The OpenSSL binary is
    # part of its pinned image. All temporary files contain public data.
    with tempfile.TemporaryDirectory() as work:
        pem = Path(work) / 'public.pem'
        pem.write_bytes(b'-----BEGIN PUBLIC KEY-----\n' + base64.encodebytes(key) + b'-----END PUBLIC KEY-----\n')
        detached = Path(work) / 'signature'
        detached.write_bytes(signature)
        result = subprocess.run(['/usr/bin/openssl', 'dgst', '-sha256', '-verify', str(pem),
                                 '-signature', str(detached)], input=message, cwd=work,
                                env={'PATH':'/usr/bin:/bin', 'LC_ALL':'C'}, timeout=10,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    require(result.returncode == 0)


def compare_browser_archive(raw, expected, firefox, addon_id=None):
    # Check signatures over the actual ZIP bytes, including Mozilla's own
    # manifest serialization, independently of the source comparison.
    require(0 < len(raw) <= 8 * 1024 * 1024 and 1 <= len(expected) <= 128)
    # Bound index bytes as well as the declared count before ZipFile allocates.
    end = raw.rfind(b'PK\x05\x06', max(0, len(raw) - 65557))
    require(0 <= end <= len(raw) - 22)
    disk, index_disk, disk_count, count, index_size, start, comment = struct.unpack_from('<4H2IH', raw, end + 4)
    require(disk == index_disk == 0 and disk_count == count and 1 <= count <= 150)
    require(index_size <= 256 * 1024 and start + index_size == end and end + 22 + comment == len(raw))
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            items = archive.infolist()
            names = {item.filename for item in items}
            require(len(items) == len(names) == count)
            require(all(item.orig_filename == item.filename for item in items))
            require(len({item.header_offset for item in items}) == count)
            require(all(0 <= item.header_offset < start and not item.flag_bits & 1 and
                        item.compress_type in (zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED) for item in items))
            signatures = firefox_signature.SIGNATURES if firefox else set()
            require(names == set(expected) | signatures and not signatures.intersection(expected))
            payload = {}
            envelopes = {}
            for name in signatures:
                info = archive.getinfo(name)
                require(0 < info.file_size <= 262144)
                envelopes[name] = archive.read(info)
                require(len(envelopes[name]) == info.file_size)
            for name, data in expected.items():
                info = archive.getinfo(name)
                if name == 'manifest.json':
                    require(0 < info.file_size <= 65536)
                else:
                    require(info.file_size == len(data))
                with archive.open(info) as source:
                    content = source.read(info.file_size + 1)
                require(len(content) == info.file_size)
                if firefox:
                    payload[name] = content
                if name == 'manifest.json':
                    # Mozilla may reformat JSON. Preserve nested value types even
                    # when Python equality treats a boolean and a number as equal.
                    require(resources.canonical(resources.json_data(content)) ==
                            resources.canonical(resources.json_data(data)))
                else:
                    require(content == data)
            if firefox:
                firefox_signature.verify(payload, envelopes, addon_id)
    except (zipfile.BadZipFile, RuntimeError, ValueError, OSError, subprocess.TimeoutExpired,
            EOFError, zlib.error, struct.error) as error:
        raise resources.Refused('browser package archive refused') from error


def public_bytes(value, size):
    require(type(value) is str and len(value) <= (32768 if size is None else 4 * ((size + 2) // 3)))
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        require(False)
    require(base64.b64encode(raw).decode('ascii') == value and any(raw))
    require(size is None or len(raw) == size)
    return raw


def bootstrap_origin(value):
    # Compare endpoint identities without changing the source-bound strings.
    # No resolver calls on the isolated builder. Rust rechecks the full profile.
    require(type(value) is str and len(value) <= 512)
    match = re.fullmatch(r'https://([a-zA-Z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::([1-9][0-9]{0,4}))?/?', value)
    require(match and int(match[2] or 443) <= 65535)
    host, port = match[1], int(match[2] or 443)
    if host.startswith('['):
        try:
            address = ipaddress.IPv6Address(host[1:-1])
        except ValueError:
            raise resources.Refused from None
        return str(address.ipv4_mapped or address), port

    name = (host[:-1] if host.endswith('.') else host).lower()
    require(0 < len(name) <= 253)
    labels = name.split('.')
    require(all(0 < len(label) <= 63 and not label.startswith('-') and not label.endswith('-')
                for label in labels))
    # URL parsers can expand integer, octal, hex and shortened IPv4 forms.
    # Require dotted decimal whenever the final label denotes a number.
    if re.fullmatch(r'[0-9]+|0x[0-9a-f]*', labels[-1]):
        try:
            address = ipaddress.IPv4Address(name)
        except ValueError:
            raise resources.Refused from None
        require(str(address) == name)
    return name, port


def channel_environment(profile):
    # Cross builds have no access to the release host's environment. Only public
    # inputs from the measured source profile may reach the Rust compiler.
    keys = ('schema', 'edition', 'resource_root', 'agent_manifest', 'agent_binary', 'agent_features')
    require(type(profile) is dict and type(profile.get('schema')) is int)
    require(type(profile.get('agent_features')) is list and 'hybrid-channel' not in profile['agent_features'])
    if profile['schema'] == 1:
        resources.exact(profile, keys)
        return {}
    require(profile['schema'] == 2)
    resources.exact(profile, (*keys, 'channel'))
    channel = profile['channel']
    require(type(channel) is dict and channel.get('mode') in ('strict', 'migration'))
    strict = channel['mode'] == 'strict'
    resources.exact(channel, ('mode', 'publisher', 'bootstrap') if strict else ('mode', 'publisher'))
    publisher = channel['publisher']
    require(type(publisher) is str and len(publisher) <= 512)
    parts = publisher.split(':')
    require(len(parts) == 4 and re.fullmatch('[a-zA-Z0-9._-]{1,128}', parts[0]))
    require(re.fullmatch('[1-9][0-9]{0,19}', parts[1]) and int(parts[1]) < 2**64)
    public_bytes(parts[2], 32)
    public_bytes(parts[3], 64)
    result = {'MILVAGO_PUBLISHER_V2': publisher}
    if strict:
        bootstrap = channel['bootstrap']
        resources.exact(bootstrap, ('origin', 'operational', 'enrollment', 'anchor'))
        origins = {bootstrap_origin(bootstrap[field]) for field in ('origin', 'enrollment', 'operational')}
        require(len(origins) == 3)
        anchor = public_bytes(bootstrap['anchor'], None)
        # A mislabeled private key or trailing material must never enter a binary.
        cert = subprocess.run(['/usr/bin/openssl', 'x509', '-inform', 'der', '-outform', 'der'],
            input=anchor, env={'PATH':'/usr/bin:/bin', 'LC_ALL':'C'}, timeout=10,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        require(cert.returncode == 0 and cert.stdout == anchor)
        raw = resources.canonical(bootstrap)
        require(len(raw) <= 32768)
        result['MILVAGO_HYBRID_BOOTSTRAP'] = raw.decode('ascii')
    return result


def channel_build(profile, role):
    require(role in ROLES)
    environment = channel_environment(profile)
    if not environment or role in ('safari-extension', 'containing-app'):
        return profile['agent_features'], {}
    return [*profile['agent_features'], 'hybrid-channel'], environment


def expected_trust_receipt(profile, environment, embedded, captured):
    """Match the Rust test's compiled inputs to the frozen source, in a fixed order."""
    edition = profile['edition']
    kind = 'milvago-release-trust' if embedded else 'milvago-safari-only-trust'
    label = kind + '/' + edition + '/' + profile['channel']['mode']
    prefix = profile['resource_root'] + '/' if profile['resource_root'] else ''
    manifest = prefix + 'Cargo.toml'
    require(type(captured) is dict and type(captured.get(manifest)) is bytes)
    release = resources.cargo_version(captured[manifest])
    fields = [label.encode('ascii'), release.encode('ascii'),
              environment['MILVAGO_MACOS_SOURCE_FREEZE_SHA256'].encode('ascii'),
              environment['MILVAGO_PUBLISHER_V2'].encode('ascii'),
              environment.get('MILVAGO_HYBRID_BOOTSTRAP', '').encode('ascii')]
    folder = prefix + 'packaging/macos/browser-updates/' + edition + '/'
    for leaf in ('milvago.crx', 'milvago.crx.v2.json', 'milvago.xpi', 'milvago.xpi.v2.json'):
        raw = captured.get(folder + leaf, b'')
        require(type(raw) is bytes and bool(raw) == embedded)
        fields.append(raw)
    digest = hashlib.sha256(b'milvago/macos/release-trust/v1\0')
    for field in fields:
        digest.update(hashlib.sha256(field).digest())
    return label + '/' + digest.hexdigest()


def verify_release_trust(source_root, work, profile, environment, embedded, captured):
    """Run the endpoint's real trust checks on the isolated Linux builder."""
    channel = channel_environment(profile)
    if not channel:
        return
    require(all(environment.get(key) == channel.get(key)
                for key in ('MILVAGO_HYBRID_BOOTSTRAP', 'MILVAGO_PUBLISHER_V2')))
    require(re.fullmatch('[a-f0-9]{64}', environment.get('MILVAGO_MACOS_SOURCE_FREEZE_SHA256', '')))
    require(environment.get('MILVAGO_EMBED_EXTENSION') == ('1' if embedded else '0'))
    edition = profile['edition']
    require(edition in ('community', 'commercial'))
    features = ['hybrid-channel']
    if edition == 'commercial':
        features.extend(['model-control', 'enterprise-extension'])
    manifest = os.path.join(source_root, profile['resource_root'], 'Cargo.toml')
    check = 'verify_release_trust' if embedded else 'verify_safari_only_trust'
    receipt = expected_trust_receipt(profile, environment, embedded, captured)
    args = ['/usr/local/cargo/bin/cargo', 'test', '--offline', '--locked', '--lib',
            '--manifest-path', manifest, '--features', ','.join(features), '--target-dir', work + '/trust',
            '--config', 'source.crates-io.replace-with="milvago-local"',
            '--config', 'source.milvago-local.local-registry="/registry"',
            'extension_update::' + check, '--', '--ignored', '--exact', '--nocapture']
    output = command(args, {**environment, 'CARGO_PROFILE_TEST_DEBUG':'0'}, 600)
    receipts = [line for line in output.splitlines()
                if line.startswith(('milvago-release-trust/', 'milvago-safari-only-trust/'))]
    require(receipts == [receipt])


def verify_channel_inputs(binary, captured, profile, freeze):
    # Presence checks supplement the signed artifact and the Rust signature checks.
    # Run them again when consuming an unsigned phase from a separate builder.
    environment = channel_environment(profile)
    if environment:
        require(all(value.encode('ascii') in binary for value in environment.values()))
    if browser_update_bundle(captured, profile, freeze):
        prefix = profile['resource_root'] + '/' if profile['resource_root'] else ''
        folder = prefix + 'packaging/macos/browser-updates/' + freeze['edition'] + '/'
        for name in ('milvago.crx', 'milvago.xpi'):
            require(captured[folder + name] in binary)
            if environment:
                require(captured[folder + name + '.v2.json'] in binary)


def check_companion_binding(raw, profile, scope, identity, version, package):
    # Reject mixed snapshots before compilation. Rust still authenticates both
    # signatures; matching a digest and signature lengths cannot confer trust.
    wire = resources.json_data(raw, 67584)
    require(type(wire) is list and len(wire) == 3 and resources.canonical(wire) == raw)
    keyset, revision, _, _ = profile['channel']['publisher'].split(':')
    payload = resources.canonical([identity, version, hashlib.sha384(package).hexdigest()])
    expected = resources.canonical(['milvago/v2', 'extension', profile['edition'], 'publisher',
        scope, revision, keyset, base64.b64encode(payload).decode('ascii')])
    require(wire[0] == base64.b64encode(expected).decode('ascii'))
    public_bytes(wire[1], 64)
    public_bytes(wire[2], 29792)


def browser_update_bundle(captured, profile, freeze):
    """Select only the edition's prepared browser packages inside the measured tree."""
    prefix = profile['resource_root']
    base = prefix + '/' if prefix else ''
    area = base + 'packaging/macos/browser-updates/'
    paths = {path[len(area):] for path in captured if path.startswith(area)}
    if not paths:
        return False
    edition = freeze['edition']
    names = ('milvago.crx', 'milvago.xpi', 'extension-id.txt', 'version.txt',
             'firefox-id.txt', 'firefox-version.txt')
    hybrid = bool(channel_environment(profile))
    if hybrid:
        for name in ('milvago.crx.v2.json', 'milvago.xpi.v2.json'):
            path = area + edition + '/' + name
            require(path in captured and 0 < len(captured[path]) <= 67584)
            names += (name,)
    require(paths == {edition + '/' + name for name in names})
    folder = area + edition + '/'
    def text(path):
        value = captured[path]
        require(0 < len(value) <= 256)
        return value.decode('ascii').strip()
    id_name = 'extension-id.txt' if edition == 'community' else 'extension-id-enterprise.txt'
    chromium_id = text(folder + 'extension-id.txt')
    require(re.fullmatch('[a-p]{32}', chromium_id) and chromium_id == text(base + id_name))
    gecko_id = 'browser-' + ('community' if edition == 'community' else 'enterprise') + '@milvago.app'
    require(text(folder + 'firefox-id.txt') == gecko_id)
    chromium_version = resources.json_data(captured[base + 'extension/manifest.json'])['version']
    require(text(folder + 'version.txt') == chromium_version == freeze['release'])
    require(text(folder + 'firefox-version.txt') == text(base + 'extension/firefox-version.txt'))
    crx, xpi = (captured[folder + name] for name in names[:2])
    if hybrid:
        check_companion_binding(captured[folder + 'milvago.crx.v2.json'], profile,
                                'chromium', chromium_id, chromium_version, crx)
        check_companion_binding(captured[folder + 'milvago.xpi.v2.json'], profile,
                                'firefox', gecko_id, text(folder + 'firefox-version.txt'), xpi)
    require(12 < len(crx) <= 8 * 1024 * 1024 and crx[:8] == b'Cr24\x03\x00\x00\x00')
    header_end = 12 + int.from_bytes(crx[8:12], 'little')
    require(12 < header_end < len(crx) and crx[header_end:header_end + 4] == b'PK\x03\x04')
    require(4 < len(xpi) <= 8 * 1024 * 1024 and xpi.startswith(b'PK\x03\x04'))
    tree = 'community' if edition == 'community' else 'enterprise'
    ports = resources.json_data(captured[base + 'extension-ports.json'])
    for firefox, package in ((False, crx[header_end:]), (True, xpi)):
        source = base + ('extension-firefox-' if firefox else 'extension-') + tree + '/'
        ignored = {'.amo-upload-uuid'} if firefox else {'extension-id.txt', 'extension-firefox-id.txt'}
        expected = {path[len(source):]: data for path, data in captured.items()
                    if path.startswith(source) and path[len(source):] not in ignored}
        require('manifest.json' in expected and 'background.js' in expected)
        manifest = resources.json_data(expected['manifest.json'])
        if firefox:
            gecko = manifest['browser_specific_settings']['gecko']
            require(manifest['version'] == text(folder + 'firefox-version.txt') and gecko['id'] == gecko_id)
            require(gecko['update_url'] == 'https://127.0.0.1:' + str(ports['firefox_' + edition]) + '/ext/updates.json')
        else:
            key_file = 'extension-key.txt' if edition == 'community' else 'extension-key-enterprise.txt'
            require(manifest['key'] == captured[base + key_file].decode('ascii').strip())
            verify_crx3(crx[12:header_end], package, manifest['key'], chromium_id)
            require(manifest['version'] == chromium_version and
                    manifest['update_url'] == 'http://127.0.0.1:' + str(ports[edition]) + '/ext/update.xml')
        compare_browser_archive(package, expected, firefox, gecko_id if firefox else None)
    return True


def source_context(source_root, freeze, resource_freeze):
    captured = capture_source(source_root, freeze)
    resource_root = str(HERE.parent)
    prefix = os.path.relpath(resource_root, source_root)
    prefix = '' if prefix == '.' else relative(prefix)
    lead = prefix + '/' if prefix else ''
    require(resource_root == os.path.join(source_root, prefix) or not prefix and resource_root == source_root)
    require(all(lead + name in captured for name in ('scripts/build-macos-native.py', 'scripts/macos-artifact.py', 'packaging/macos/agent-info.rs')))
    profile = resources.json_data(captured[lead + 'packaging/macos/native-build-profile.json'])
    channel_environment(profile)
    require(profile['edition'] == freeze['edition'] == resource_freeze['edition'])
    if profile['schema'] == 2:
        commercial = profile['edition'] == 'commercial'
        require(profile['agent_manifest'] == ('commercial/bridge/Cargo.toml' if commercial else 'Cargo.toml')
                and profile['agent_binary'] == ('milvago-commercial-bridge' if commercial else 'milvago-browser-agent')
                and profile['agent_features'] in AGENT_FEATURES)
    require(profile['resource_root'] == prefix and relative(profile['agent_manifest']) in captured)
    require(type(profile['agent_binary']) is str and re.fullmatch('[a-z][a-z0-9_-]{0,63}', profile['agent_binary']) is not None)
    features = profile['agent_features']
    require(type(features) is list and 1 <= len(features) <= 16 and all(type(value) is str and re.fullmatch('[a-z][a-z0-9-]{0,63}', value) for value in features))
    require(len(features) == len(set(features)) and 'safari-browser' in features)
    require(freeze['release'] == resource_freeze['release'] and freeze['source_sha256'] == resource_freeze['source_freeze_sha256'])
    require(resources.cargo_version(captured[profile['agent_manifest']]) == freeze['release'])
    for path, checksum in resource_freeze['files'].items():
        require(lead + path in captured and resources.sha(captured[lead + path]) == checksum)
    return captured, profile, resource_root


def admit_factory_recipe(source_root,freeze,resource_freeze,plan,reservation,value,captured=None,profile=None):
    if value is None:return None
    if captured is None:captured,profile,_=source_context(source_root,freeze,resource_freeze)
    prefix=profile['resource_root']+'/'if profile['resource_root']else''
    require(all(prefix+name in captured for name in factory_recipe.IMPLEMENTATIONS))
    return factory_recipe.admit(value,freeze,resource_freeze,plan,reservation,profile)


def preflight(source_root, freeze, resource_freeze, plan, reservation, stage):
    captured, profile, resource_root = source_context(source_root, freeze, resource_freeze)
    output, receipt = resources.verify_stage(resource_root, stage, resource_freeze, plan, reservation)
    return captured, profile, output, receipt


def agent_info(freeze, profile):
    return {'CFBundleIdentifier': 'ai.milvago.' + freeze['edition'] + '.agent', 'CFBundleExecutable': profile['agent_binary'],
        'CFBundleName': 'Milvago Agent', 'CFBundlePackageType': 'TOOL', 'CFBundleShortVersionString': freeze['release'],
        'CFBundleVersion': freeze['release'], 'MilvagoEdition': freeze['edition'], 'MilvagoSourceFreezeSHA256': freeze['source_sha256']}


def agent_entitlements(freeze, resource_freeze, profile):
    groups = [resource_freeze['team_id'] + '.ai.milvago.' + freeze['edition'] + '.browser']
    if 'portable-proxy' in profile['agent_features']:
        groups.append(resource_freeze['team_id'] + '.ai.milvago.' + freeze['edition'])
    return resources.plistlib.dumps({'com.apple.security.application-groups': sorted(groups)}, fmt=resources.plistlib.FMT_XML)


def select_role_profile(captured, original, freeze, role):
    require(role in ROLES)
    if role == 'agent':
        return original
    prefix = original['resource_root'] + '/' if original['resource_root'] else ''
    commercial = freeze['edition'] == 'commercial'
    require(original['resource_root'] == ('endpoint' if commercial else '')
        and original['agent_manifest'] == ('commercial/bridge/Cargo.toml' if commercial else 'Cargo.toml')
        and original['agent_binary'] == ('milvago-commercial-bridge' if commercial else 'milvago-browser-agent')
        and original['agent_features'] in AGENT_FEATURES)
    manifest = prefix + 'Cargo.toml'
    require(manifest in captured and resources.cargo_version(captured[manifest]) == freeze['release'])
    if role == 'safari-extension':
        for path in ('macos-safari/Cargo.toml','macos-safari/Cargo.lock','macos-safari/build.rs','macos-safari/src/lib.rs','scripts/macos-safari-artifact.py'):
            require(prefix+path in captured)
        require(resources.cargo_version(captured[prefix+'macos-safari/Cargo.toml'])=='0.1.0')
        resources.plist_data(captured[prefix+'packaging/macos/safari-extension-Info.plist.in'],
            {'EDITION':freeze['edition'],'AGENT_VERSION':freeze['release']},role_info(freeze,original,role))
        return {**original,'agent_manifest':prefix+'macos-safari/Cargo.toml','agent_binary':'milvago-safari-extension','agent_features':['commercial']if commercial else[]}
    if role == 'containing-app':
        for path in ('packaging/macos/safari-app.m','packaging/macos/safari-app-Info.plist.in','packaging/macos/safari-app.entitlements'):
            require(prefix+path in captured)
        resources.plist_data(captured[prefix+'packaging/macos/safari-app-Info.plist.in'],
            {'EDITION':freeze['edition'],'AGENT_VERSION':freeze['release']},role_info(freeze,original,role))
        resources.plist_data(captured[prefix+'packaging/macos/safari-app.entitlements'],{'TEAM_ID':'AAAAAAAAAA','EDITION':freeze['edition']}, resources.activation_entitlements('AAAAAAAAAA',freeze['edition']))
        return {**original,'agent_manifest':manifest,'agent_binary':'milvago-safari-app','agent_features':[]}
    if role == 'code-verifier':
        entitlements = prefix + 'packaging/macos/code-verifier.entitlements'
        require(entitlements in captured)
        resources.plist_data(captured[entitlements], {}, {'com.apple.security.app-sandbox': True})
        return {**original, 'agent_manifest': manifest, 'agent_binary': 'milvago-code-verifier',
            'agent_features': ['portable-proxy', 'model-control', 'enterprise-extension'] if commercial else ['portable-proxy']}
    if role == 'network-provider':
        for path in ('src/bin/milvago-network-proxy.rs', 'macos-flow-ipc/native/provider.m', 'packaging/macos/network-proxy-Info.plist.in', 'packaging/macos/network-provider.entitlements.in'):
            require(prefix + path in captured)
        resources.plist_data(captured[prefix+'packaging/macos/network-proxy-Info.plist.in'],
            {'EDITION':freeze['edition'],'AGENT_VERSION':freeze['release'],'SOURCE_SHA256':freeze['source_sha256']},role_info(freeze,original,role))
        resources.plist_data(captured[prefix+'packaging/macos/network-provider.entitlements.in'],
            {'EDITION':freeze['edition'],'TEAM_ID':'AAAAAAAAAA'},provider_entitlements('AAAAAAAAAA',freeze['edition']))
        for language in ('en','fr','es','pt-BR'):
            path=prefix+'packaging/macos/network-proxy-resources/'+language+'.lproj/InfoPlist.strings'
            require(path in captured)
            provider_locale(captured[path])
        return {**original,'agent_manifest':manifest,'agent_binary':'milvago-network-proxy','agent_features':['network-extension']}
    manifest = prefix + 'macos-review/Cargo.toml'
    require(manifest in captured and resources.cargo_version(captured[manifest]) == '0.1.0')
    for path in ('macos-review/build.rs', 'macos-review/src/main.rs', 'packaging/macos/review.entitlements', 'packaging/macos/review-Info.plist.in'):
        require(prefix + path in captured)
    resources.plist_data(captured[prefix+'packaging/macos/review.entitlements'], {}, {})
    resources.plist_data(captured[prefix+'packaging/macos/review-Info.plist.in'],
        {'EDITION': freeze['edition'], 'AGENT_VERSION': freeze['release'], 'SOURCE_SHA256': freeze['source_sha256']}, role_info(freeze, original, role))
    return {**original, 'agent_manifest': manifest, 'agent_binary': 'milvago-macos-review', 'agent_features': ['commercial'] if commercial else []}


def role_info(freeze, profile, role):
    require(role in ROLES)
    if role == 'agent':
        return agent_info(freeze, profile)
    if role == 'safari-extension':
        return {'CFBundleIdentifier':'ai.milvago.'+freeze['edition']+'.safari-extension','CFBundleName':'Milvago Browser','CFBundleDisplayName':'Milvago Browser',
            'CFBundleExecutable':'milvago-safari-extension','CFBundlePackageType':'XPC!','CFBundleShortVersionString':freeze['release'],'CFBundleVersion':freeze['release'],
            'CFBundleDevelopmentRegion':'en','LSMinimumSystemVersion':'15.0',
            'NSExtension':{'NSExtensionPointIdentifier':'com.apple.Safari.web-extension','NSExtensionPrincipalClass':'MLVSafariRequestHandler'}}
    if role == 'containing-app':
        return {'CFBundleIdentifier':'ai.milvago.'+freeze['edition'],'CFBundleName':'Milvago Browser','CFBundleDisplayName':'Milvago Browser',
            'CFBundleExecutable':'milvago-safari-app','CFBundlePackageType':'APPL','CFBundleShortVersionString':freeze['release'],
            'CFBundleVersion':freeze['release'],'CFBundleDevelopmentRegion':'en','CFBundleLocalizations':['en','fr','es','pt-BR'],
            'LSMinimumSystemVersion':'15.0','NSPrincipalClass':'NSApplication','NSSystemExtensionUsageDescription':resources.SYSTEM_USAGE}
    if role == 'network-provider':
        return {'CFBundleIdentifier':'ai.milvago.'+freeze['edition']+'.network-proxy','CFBundleName':'Milvago','CFBundleDisplayName':'Milvago',
            'CFBundleExecutable':'milvago-network-proxy','CFBundlePackageType':'SYSX','CFBundleShortVersionString':freeze['release'],'CFBundleVersion':freeze['release'],
            'CFBundleSupportedPlatforms':['MacOSX'],'CFBundleDevelopmentRegion':'en','CFBundleLocalizations':['en','fr','es','pt-BR'],'LSMinimumSystemVersion':'15.0',
            'NSSystemExtensionUsageDescription':"Allow Milvago to apply your organization's rules to supported AI applications.",
            'NetworkExtension':{'NEProviderClasses':{'com.apple.networkextension.app-proxy':'MLVTransparentProxyProvider'}},
            'MilvagoEdition':freeze['edition'],'MilvagoSourceFreezeSHA256':freeze['source_sha256']}
    if role == 'review':
        return {'CFBundleIdentifier': 'ai.milvago.'+freeze['edition']+'.review', 'CFBundleName': 'Milvago Review',
            'CFBundleExecutable': 'milvago-macos-review', 'CFBundlePackageType': 'APPL',
            'CFBundleShortVersionString': freeze['release'], 'CFBundleVersion': freeze['release'],
            'CFBundleDevelopmentRegion': 'en', 'LSMinimumSystemVersion': '15.0', 'LSUIElement': True,
            'LSMultipleInstancesProhibited': False, 'NSPrincipalClass': 'NSApplication',
            'MilvagoEdition': freeze['edition'], 'MilvagoSourceFreezeSHA256': freeze['source_sha256']}
    return {'CFBundleIdentifier': 'ai.milvago.' + freeze['edition'] + '.code-verifier',
        'CFBundleExecutable': 'milvago-code-verifier', 'CFBundleName': 'Milvago Code Verifier',
        'CFBundlePackageType': 'TOOL', 'CFBundleShortVersionString': freeze['release'],
        'CFBundleVersion': freeze['release'], 'MilvagoEdition': freeze['edition'],
        'MilvagoSourceFreezeSHA256': freeze['source_sha256']}


def role_paths(profile, target, role):
    require(role in ROLES)
    if role == 'agent':
        return 'Agent/' + target + '/' + profile['agent_binary'], 'Signing/agent.entitlements', 'UNSIGNED_AGENT_PHASE.json'
    if role == 'safari-extension':
        return 'Safari/Milvago Safari.appex/Contents/MacOS/milvago-safari-extension','Signing/safari-extension.entitlements','UNSIGNED_SAFARI_EXTENSION_PHASE.json'
    if role == 'containing-app':
        return application_bundle_root(profile)+'MacOS/milvago-safari-app','Signing/containing-app.entitlements','UNSIGNED_CONTAINING_APP_PHASE.json'
    if role == 'network-provider':
        return provider_bundle_root(profile)+'MacOS/milvago-network-proxy','Signing/network-provider.entitlements','UNSIGNED_NETWORK_PROVIDER_PHASE.json'
    if role == 'review':
        return 'Review/Milvago Review.app/Contents/MacOS/milvago-macos-review', 'Signing/review.entitlements', 'UNSIGNED_REVIEW_PHASE.json'
    return 'Helpers/code-verifier/' + target + '/milvago-code-verifier', 'Signing/code-verifier.entitlements', 'UNSIGNED_CODE_VERIFIER_PHASE.json'


def role_entitlements(freeze, resource_freeze, profile, role):
    require(role in ROLES)
    if role == 'safari-extension':return resources.plistlib.dumps({'com.apple.security.app-sandbox':True,'com.apple.security.application-groups':[resource_freeze['team_id']+'.ai.milvago.'+freeze['edition']+'.browser']},fmt=resources.plistlib.FMT_XML)
    if role == 'containing-app':return resources.plistlib.dumps(resources.activation_entitlements(resource_freeze['team_id'],freeze['edition']),fmt=resources.plistlib.FMT_XML)
    if role == 'network-provider':return resources.plistlib.dumps(provider_entitlements(resource_freeze['team_id'],freeze['edition']),fmt=resources.plistlib.FMT_XML)
    return agent_entitlements(freeze, resource_freeze, profile) if role == 'agent' else resources.plistlib.dumps({'com.apple.security.app-sandbox': True} if role == 'code-verifier' else {}, fmt=resources.plistlib.FMT_XML)


def inspect_role(binary, target, freeze, profile, role, pin_bytes=None, team=None):
    require(role in ROLES)
    if role=='safari-extension':return artifact.inspect_safari_pins(binary,target,role_info(freeze,profile,role),team,pin_bytes,resources)
    if role=='containing-app':return artifact.inspect_application_pins(binary,target,role_info(freeze,profile,role),team,freeze['source_sha256'],pin_bytes,resources)
    inspect = {'agent': artifact.inspect_agent, 'code-verifier': artifact.inspect_verifier, 'review': artifact.inspect_review, 'network-provider': artifact.inspect_provider, 'containing-app': artifact.inspect_application}[role]
    return inspect(binary, target, role_info(freeze, profile, role), resources)


def application_bundle_root(profile):
    require(profile['edition'] in ('community','commercial'))
    name='Community'if profile['edition']=='community'else'Enterprise'
    return 'Application/Milvago '+name+'.app/Contents/'


def provider_bundle_root(profile):
    require(profile['edition'] in ('community','commercial'))
    return 'Provider/ai.milvago.'+profile['edition']+'.network-proxy.systemextension/Contents/'


def provider_entitlements(team,edition):
    require(type(team)is str and re.fullmatch('[A-Z0-9]{10}',team)is not None and edition in ('community','commercial'))
    return {'com.apple.security.app-sandbox':True,'com.apple.security.network.client':True,
        'com.apple.security.application-groups':[team+'.ai.milvago.'+edition],
        'com.apple.developer.networking.networkextension':['app-proxy-provider-systemextension'],
        'com.apple.application-identifier':team+'.ai.milvago.'+edition+'.network-proxy','com.apple.developer.team-identifier':team}


def provider_locale(raw):
    require(type(raw)is bytes and 0<len(raw)<=4096 and b'\0'not in raw)
    values={}
    for line in raw.decode('utf8').splitlines():
        if not line.strip()or line.lstrip().startswith('//'):continue
        match=re.fullmatch(r'\s*("(?:[^"\\]|\\.)*")\s*=\s*("(?:[^"\\]|\\.)*")\s*;\s*',line)
        require(match is not None)
        key,value=json.loads(match.group(1)),json.loads(match.group(2))
        require(key not in values and type(value)is str and 0<len(value)<=512 and all(ord(c)>=32 for c in value))
        values[key]=value
    require(set(values)=={'CFBundleDisplayName','NSSystemExtensionUsageDescription'} and values['CFBundleDisplayName']=='Milvago')
    return raw


def role_bundle_files(binary, target, freeze, profile, role, captured=None, resource_output=None):
    require(role in ROLES)
    if role == 'safari-extension':
        require(type(resource_output)is dict)
        original=resources.APPEX+'/'
        files={'Safari/Milvago Safari.appex/Contents/'+path[len(original):]:raw for path,raw in resource_output.items()if path.startswith(original)}
        require(set(files)=={'Safari/Milvago Safari.appex/Contents/'+name for name in ['Info.plist','Resources/manifest.json',*['Resources/'+asset for asset in resources.ASSETS]]})
        files['Safari/Milvago Safari.appex/Contents/Info.plist']=artifact.safari_bundle_info(binary,target,role_info(freeze,profile,role),resources)
        return files
    if role == 'containing-app':
        require(type(captured)is dict)
        root=application_bundle_root(profile);prefix=profile['resource_root']+'/'if profile['resource_root']else''
        files={root+'Info.plist':artifact.application_bundle_info(binary,target,role_info(freeze,profile,role),resources)}
        for language in ('en','fr','es','pt-BR'):
            path=prefix+'packaging/macos/safari-app-resources/'+language+'.lproj/Localizable.strings'
            require(path in captured)
            files[root+'Resources/'+language+'.lproj/Localizable.strings']=resources.locale_data(captured[path])
            system_path=prefix+'packaging/macos/safari-app-resources/'+language+'.lproj/InfoPlist.strings'
            files[root+'Resources/'+language+'.lproj/InfoPlist.strings']=resources.system_locale_data(captured[system_path])
        return files
    if role == 'network-provider':
        require(type(captured)is dict)
        root=provider_bundle_root(profile);prefix=profile['resource_root']+'/'if profile['resource_root']else''
        files={root+'Info.plist':artifact.provider_bundle_info(binary,target,role_info(freeze,profile,role),resources)}
        for language in ('en','fr','es','pt-BR'):
            files[root+'Resources/'+language+'.lproj/InfoPlist.strings']=provider_locale(captured[prefix+'packaging/macos/network-proxy-resources/'+language+'.lproj/InfoPlist.strings'])
        return files
    if role != 'review': return {}
    info = artifact.review_bundle_info(binary, target, role_info(freeze, profile, role), resources)
    return {'Review/Milvago Review.app/Contents/Info.plist': info}


def phase_receipt(freeze, resource_receipt, reservation, target, facts, role="agent", pin_context=None, factory_recipe_sha256=None):
    require(role in ROLES)
    receipt = {'schema': 1, 'kind': phase_kind(role), 'edition': freeze['edition'], 'release': freeze['release'],
        'source_sha256': freeze['source_sha256'], 'resources_sha256': resource_receipt['resources_sha256'], 'reservation_id': reservation['reservation_id'],
        'target': target, role_fact_key(role): facts, 'installable': False, 'signed': False, 'source_to_signed_artifact_verified': False,
        'global_release_availability_verified': False, 'needs_trusted_parent_capture_after_sandbox_exit': True}
    if factory_recipe_sha256 is not None:
        resources.digest(factory_recipe_sha256);receipt['factory_recipe_sha256']=factory_recipe_sha256
    if role=='safari-extension':
        require(type(pin_context)is dict)
        receipt.update(safari_input_sha256=pin_context['binding_sha256'],compiled_agent_pins_sha256=pin_context['pins_sha256'],agent_pins_authenticated=False,needs_authenticated_agent_pins=True)
    if role == 'network-provider':receipt['needs_signed_agent_pins']=True
    if role == 'containing-app':
        require(type(pin_context)is dict)
        receipt.update(needs_safari_extension=True,needs_network_provider=True,network_activation_implemented=True,network_activation_qualified=False,
            application_input_sha256=pin_context['binding_sha256'],compiled_root_agent_pins_sha256=pin_context['pins_sha256'],root_agent_pin_authenticated=False)
    return receipt


def command(arguments, environment, seconds=300):
    require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL)
    process = subprocess.Popen(arguments, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               env=environment, start_new_session=True)
    data, deadline = bytearray(), time.monotonic() + seconds
    ended, killed, anchored = None, False, True
    def kill_group():
        nonlocal killed
        if not killed and anchored:
            try: os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError: pass
            killed = True
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while selector.get_map() or ended is None:
                remaining = deadline - time.monotonic()
                require(remaining > 0)
                try: ended = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                except ChildProcessError:
                    anchored = False
                    require(False)
                if ended is not None: kill_group()
                if not selector.get_map():
                    if ended is None: time.sleep(min(remaining, 0.01))
                    continue
                for key, _ in selector.select(min(remaining, 0.05)):
                    chunk = os.read(key.fileobj.fileno(), 8192)
                    if not chunk: selector.unregister(key.fileobj)
                    else:
                        require(len(data) + len(chunk) <= 256 * 1024)
                        data.extend(chunk)
        require(ended.si_code == os.CLD_EXITED and ended.si_status == 0)
        return data.decode('utf8', errors='strict')
    finally:
        # Keep the original leader unreaped until its private process group is
        # killed. PID reuse must never redirect this cleanup at another group.
        kill_group()
        process.wait()
        process.stdout.close()


def cargo_bytes(root, path):
    parts = relative(path).split('/')
    directory, fd = os.dup(root), None
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            previous = directory
            directory = child
            os.close(previous)
        named = os.stat(parts[-1], dir_fd=directory, follow_symlinks=False)
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
        before = os.fstat(fd)
        require(resources.metadata(before) == resources.metadata(named))
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid() and before.st_nlink >= 1
                and before.st_mode & 0o6000 == 0 and 32 < before.st_size <= ARTIFACT_LIMIT)
        data, size = [], 0
        while True:
            raw = os.read(fd, min(65536, ARTIFACT_LIMIT - size + 1))
            if not raw: break
            size += len(raw)
            require(size <= ARTIFACT_LIMIT)
            data.append(raw)
        require(size == before.st_size and resources.metadata(before) == resources.metadata(os.fstat(fd)))
        require(resources.metadata(before) == resources.metadata(os.stat(parts[-1], dir_fd=directory, follow_symlinks=False)))
        return b''.join(data)
    finally:
        try:
            if fd is not None:
                os.close(fd)
        finally:
            os.close(directory)


def private_child(parent_path, name, state=None):
    with resources.root_directory(parent_path, safe_ancestors=True) as parent:
        info=os.fstat(parent)
        require(info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o700 and resources.acl_safe(parent))
        if state is not None:state['candidate_path']=parent_path+'/'+name+'/Candidate'
        os.mkdir(name,0o700,dir_fd=parent)


def safari_input_context(freeze,resource_freeze,reservation,profile,role,safari_input,safari_input_sha256):
    if role!='safari-extension':
        require(safari_input is None and safari_input_sha256 is None)
        return None
    resources.exact(safari_input,('schema','kind','reservation_sha256','native_source_sha256','pins'))
    require(type(safari_input['schema'])is int and safari_input['schema']==1 and safari_input['kind']=='safari-agent-pin-input')
    expected=resources.digest(safari_input_sha256)
    actual=resources.sha(resources.canonical(safari_input))
    require(expected==actual and safari_input['reservation_sha256']==resources.sha(resources.canonical(reservation))
        and safari_input['native_source_sha256']==freeze['source_sha256'])
    pins=resources.canonical(safari_input['pins'])
    artifact.safari_expected_pins(role_info(freeze,profile,role),resource_freeze['team_id'],pins,resources)
    return {'bytes':pins,'pins_sha256':resources.sha(pins),'binding_sha256':actual}


def application_input_context(freeze,resource_freeze,reservation,profile,role,target,application_input,application_input_sha256):
    if role!='containing-app':
        require(application_input is None and application_input_sha256 is None);return None
    value=application_input
    resources.exact(value,('status','schema','kind','edition','team_id','release','source_sha256','target','native_freeze_sha256','reservation_sha256','claim_sha256',
        'agent','unsigned_agent','section','source_provenance_verified','signer_operation_observed','signing_authorized','reservation_authenticated','claim_authenticated','installable','native_agent_runtime_qualified'))
    require(type(value['schema'])is int and value['schema']==1 and value['status']=='measured_application_agent_pin_input'and value['kind']=='containing-app-agent-pin-input')
    resources.digest(application_input_sha256);actual=resources.sha(resources.canonical(value));require(actual==application_input_sha256)
    require(value['edition']==freeze['edition']and value['release']==freeze['release']and value['team_id']==resource_freeze['team_id']
        and value['source_sha256']==freeze['source_sha256']and value['target']==target
        and value['native_freeze_sha256']==resources.sha(resources.canonical(freeze))and value['reservation_sha256']==resources.sha(resources.canonical(reservation)))
    resources.digest(value['claim_sha256']);require(value['claim_sha256']!='0'*64)
    for key in ('source_provenance_verified','signer_operation_observed','signing_authorized','reservation_authenticated','claim_authenticated','installable','native_agent_runtime_qualified'):
        require(type(value[key])is bool and value[key]is False)
    agent=value['agent'];unsigned=value['unsigned_agent'];section=value['section']
    resources.exact(agent,('bytes','sha256','cdhash'));resources.exact(unsigned,('bytes','sha256'));resources.exact(section,('bytes','hex'))
    require(type(agent['bytes'])is int and 64<=agent['bytes']<=128*1024*1024 and type(unsigned['bytes'])is int and 64<=unsigned['bytes']<agent['bytes'])
    resources.digest(agent['sha256']);resources.digest(unsigned['sha256']);require(agent['sha256']!='0'*64 and unsigned['sha256']!='0'*64)
    require(type(section['bytes'])is int and section['bytes']==128 and type(section['hex'])is str and len(section['hex'])==256 and all(v in'0123456789abcdef'for v in section['hex']))
    expected=artifact.application_agent_pin_frame(freeze['edition'],resource_freeze['team_id'],freeze['release'],freeze['source_sha256'],target,agent['cdhash'],resources)
    require(bytes.fromhex(section['hex'])==expected)
    artifact.application_expected_pins(role_info(freeze,profile,role),resource_freeze['team_id'],target,freeze['source_sha256'],expected,resources)
    # Claim/reservation authentication remains the owning parent's responsibility.
    return {'bytes':expected,'pins_sha256':resources.sha(expected),'binding_sha256':actual}


def link_safari(compile_root,source_root,work,captured,freeze,profile,target,environment):
    prefix=profile['resource_root']+'/'if profile['resource_root']else''
    info=resources.plist_data(captured[prefix+'packaging/macos/safari-extension-Info.plist.in'],
        {'EDITION':freeze['edition'],'AGENT_VERSION':freeze['release']},role_info(freeze,profile,'safari-extension'))
    resources._write(compile_root,'safari-info.plist',info)
    library=work+'/target/'+target+'/release/libmilvago_macos_safari.a'
    architecture='arm64'if target=='aarch64-apple-darwin'else'x86_64'
    command([work+'/ld64.lld','-arch',architecture,'-platform_version','macos','15.0','26.5','-syslibroot','/apple-sdk',
        '-no_adhoc_codesign','-application_extension','-fixup_chains','-e','_NSExtensionMain','-ObjC',library,
        '-sectcreate','__TEXT','__info_plist',work+'/safari-info.plist','-framework','Foundation','-framework','SafariServices','-framework','Security',
        '-lproc','-lSystem','-lobjc','-liconv','-lresolv','-o',work+'/safari-extension.bin'],environment)
    symbols=command(['/clang/usr/lib/llvm-19/bin/llvm-nm','--defined-only','--extern-only','--just-symbol-name',work+'/safari-extension.bin'],environment,15).splitlines()
    require(all(name in symbols for name in ('_OBJC_CLASS_$_MLVSafariRequestHandler','_mlv_safari_begin','_mlv_safari_call')))
    return cargo_bytes(compile_root,'safari-extension.bin')


def compile_application(compile_root,source_root,work,captured,freeze,resource_freeze,profile,target,environment,pin_context):
    # Fixed sources, flags and compiled expectations belong to the same freeze.
    prefix=profile['resource_root']+'/'if profile['resource_root']else''
    info=resources.plist_data(captured[prefix+'packaging/macos/safari-app-Info.plist.in'],
        {'EDITION':freeze['edition'],'AGENT_VERSION':freeze['release']},role_info(freeze,profile,'containing-app'))
    resources._write(compile_root,'application-info.plist',info)
    require(type(pin_context)is dict)
    artifact.application_expected_pins(role_info(freeze,profile,'containing-app'),resource_freeze['team_id'],target,freeze['source_sha256'],pin_context['bytes'],resources)
    resources._write(compile_root,'application-root-pins.frame',pin_context['bytes'])
    clang='/clang/usr/lib/llvm-19/bin/clang';objects=[]
    sources=['packaging/macos/safari-app.m','packaging/macos/activation-controller.m','packaging/macos/activation-identity.m',
        'packaging/macos/activation-state.c','packaging/macos/network-lifecycle.c','packaging/macos/network-lifecycle.m',
        'packaging/macos/deactivation-state.c','packaging/macos/deactivation-controller.m','macos-safari/native/application.c','macos-safari/native/installed.c']
    sources += ['packaging/macos/network-client.c', 'packaging/macos/network-client.m']
    sources += [name for name in resources.APPLICATION_IDENTITY_SOURCES if name.endswith('.c')]
    definitions=['-DMILVAGO_ACTIVATION_'+key+'='+resources.json.dumps(value)for key,value in
        [('TEAM',resource_freeze['team_id']),('RELEASE',freeze['release']),('EDITION',freeze['edition'])]]
    for index,name in enumerate(sources):
        require(prefix+name in captured)
        output=work+'/application-'+str(index)+'.o';objects.append(output)
        objc=['-fobjc-arc','-fobjc-arc-exceptions','-fblocks']if name.endswith('.m')else[]
        command([clang,'--target='+target,'-isysroot','/apple-sdk','-mmacosx-version-min=15.0','-Os','-std=gnu11',
            '-I'+source_root+'/'+prefix+'macos-safari/native','-I'+source_root+'/'+prefix+'macos-artifact-identity/native',*objc,*definitions,'-c',source_root+'/'+prefix+name,'-o',output],environment)
    architecture='arm64'if target=='aarch64-apple-darwin'else'x86_64'
    command([work+'/ld64.lld','-arch',architecture,'-platform_version','macos','15.0','26.5','-syslibroot','/apple-sdk',
        '-no_adhoc_codesign','-sectcreate','__TEXT','__info_plist',work+'/application-info.plist',
        '-sectcreate','__TEXT','__mlv_rpins',work+'/application-root-pins.frame',*objects,
        '-framework','AppKit','-framework','Foundation','-framework','SafariServices','-framework','SystemExtensions',
        '-framework','NetworkExtension','-framework','CoreFoundation','-framework','Security','-lbsm','-lproc','-lSystem','-lobjc','-o',work+'/application.bin'],environment)
    symbols=command(['/clang/usr/lib/llvm-19/bin/llvm-nm','--defined-only','--extern-only','--just-symbol-name',work+'/application.bin'],environment,15).splitlines()
    require(all(name in symbols for name in ('_OBJC_CLASS_$_MLVSafariApp','_OBJC_CLASS_$_MLVActivationController',
        '_OBJC_CLASS_$_MLVActivationIdentity','_mlv_activation_begin','_mlv_application_open',
        '_mlv_identity_application_expected_open','_mlv_identity_application_expected_check','_mlv_identity_application_expected_close',
        '_mlv_identity_application_installed_open','_mlv_identity_application_delivery_check','_mlv_identity_application_delivery_close',
        '_mlv_application_expected_decode','_mlv_application_retirement_decode','_mlv_identity_application_retirement_open',
        '_mlv_identity_application_retirement_check','_mlv_network_acquire','_mlv_network_quarantine','_mlv_deactivation_begin',
        '_OBJC_CLASS_$_MLVNetworkLifecycle','_OBJC_CLASS_$_MLVDeactivationController',
        '_OBJC_CLASS_$_MLVNetworkClient','_OBJC_CLASS_$_MLVNetworkReceipt','_mlv_network_reply','_main')))
    return cargo_bytes(compile_root,'application.bin')


def build(source_root, freeze, resource_freeze, plan, reservation, resource_stage, output_parent, target, state=None, work_parent=None, stage_nonce=None, export_root=None, role="agent", safari_input=None, safari_input_sha256=None, recipe=None, application_input=None, application_input_sha256=None):
    state = {} if state is None else state
    require(sys.platform.startswith('linux') and target in ('aarch64-apple-darwin', 'x86_64-apple-darwin'))
    captured, profile, output, resource_receipt = preflight(source_root, freeze, resource_freeze, plan, reservation, resource_stage)
    admitted_recipe=admit_factory_recipe(source_root,freeze,resource_freeze,plan,reservation,recipe,captured,profile)
    embed_browsers = role == 'agent' and browser_update_bundle(captured, profile, freeze)
    profile = select_role_profile(captured, profile, freeze, role)
    pin_context=safari_input_context(freeze,resource_freeze,reservation,profile,role,safari_input,safari_input_sha256)
    app_context=application_input_context(freeze,resource_freeze,reservation,profile,role,target,application_input,application_input_sha256)
    if role=='containing-app':pin_context=app_context
    resource_output=output
    binary_path, entitlement_path, receipt_path = role_paths(profile, target, role)
    if role != 'agent': output = {}
    # All tools and dependencies are provided by the outer pinned OS sandbox.
    # This worker gets no signer, keychain, socket or network capability.
    for path in ('/clang', '/apple-sdk', '/registry', '/cross-sysroot', '/usr/local/rustup'):
        require(os.statvfs(path).f_flag & os.ST_RDONLY != 0)
    with resources.root_directory('/apple-sdk') as sdk:
        require(resources.json_data(resources.read_file(sdk, 'SDKSettings.json', 1024 * 1024), 1024 * 1024)['CanonicalName'] == 'macosx26.5')
    nonce=resources.secrets.token_hex(16) if stage_nonce is None else stage_nonce
    require(type(nonce)is str and re.fullmatch('[0-9a-f]{32}',nonce)is not None)
    name='native-'+role+'-'+freeze['edition']+'-'+freeze['release']+'-'+nonce
    candidate_root=output_parent+'/'+name
    private_child(output_parent,name,state)
    work=candidate_root if work_parent is None or work_parent==output_parent else work_parent+'/'+name
    if work!=candidate_root:private_child(work_parent,name)
    with ExitStack() as context:
        root=context.enter_context(resources.root_directory(candidate_root,safe_ancestors=True))
        compile_root=root if work==candidate_root else context.enter_context(resources.root_directory(work,safe_ancestors=True))
        for directory in ('home','cargo','tmp'):os.mkdir(directory,0o700,dir_fd=compile_root)
        os.mkdir('Candidate',0o700,dir_fd=root)
        for path, raw in sorted(output.items()):
            resources._write(root, 'Candidate/Resources/' + path, raw)
        environment = {'PATH': '/usr/local/cargo/bin:/usr/local/bin:/usr/bin:/bin', 'HOME': work + '/home', 'TMPDIR': work + '/tmp',
            'CARGO_HOME': work + '/cargo', 'RUSTUP_HOME': '/usr/local/rustup', 'RUSTUP_AUTO_INSTALL': '0', 'CARGO_BUILD_JOBS': '2',
            'CARGO_INCREMENTAL': '0', 'CARGO_PROFILE_RELEASE_DEBUG': '0', 'MILVAGO_EMBED_EXTENSION': '1' if embed_browsers else '0',
            'MILVAGO_MACOS_SOURCE_FREEZE_SHA256': freeze['source_sha256'], 'MACOSX_DEPLOYMENT_TARGET': '15.0', 'SDKROOT': '/apple-sdk',
            'LD_LIBRARY_PATH': '/clang/usr/lib/llvm-19/lib:/clang/usr/lib/aarch64-linux-gnu'}
        if role == 'review': environment['MILVAGO_MACOS_AGENT_RELEASE'] = freeze['release']
        if role=='safari-extension':environment['MILVAGO_SAFARI_ROLE_PINS_JSON']=pin_context['bytes'].decode('utf8')
        for compiler_variable, tool in (('CC', 'clang'), ('AR', 'llvm-ar')):
            environment[compiler_variable + '_' + target.replace('-', '_')] = '/clang/usr/lib/llvm-19/bin/' + tool
        sysroot = command(['/usr/local/cargo/bin/rustc', '--print', 'sysroot'], environment, 10).strip()
        require(re.fullmatch('/usr/local/rustup/toolchains/[A-Za-z0-9_.+-]+', sysroot) is not None)
        linker = sysroot + '/lib/rustlib/aarch64-unknown-linux-gnu/bin/rust-lld'
        require(os.statvfs(linker).f_flag & os.ST_RDONLY != 0)
        os.symlink(linker, 'ld64.lld', dir_fd=compile_root)
        flags = ['--sysroot', '/cross-sysroot', '--remap-path-prefix=' + source_root + '=/milvago-source',
            '--remap-path-prefix=' + work + '=/milvago-build', '-Clink-arg=--target=' + target, '-Clink-arg=-fuse-ld=' + work + '/ld64.lld',
            '-Clink-arg=-isysroot', '-Clink-arg=/apple-sdk', '-Clink-arg=-mmacosx-version-min=15.0',
            '-Clink-arg=-Wl,-platform_version,macos,15.0,26.5', '-Clink-arg=-Wl,-no_adhoc_codesign']
        features, channel = channel_build(profile, role)
        environment.update(channel)
        if role == 'agent' and channel:
            verify_release_trust(source_root, work, profile, environment, embed_browsers, captured)
        args = ['/usr/local/cargo/bin/cargo', 'build', '--release', '--offline', '--locked', '--manifest-path', source_root + '/' + profile['agent_manifest'],
            *(['--lib']if role=='safari-extension'else['--bin', profile['agent_binary']]), *(['--features', ','.join(features)] if features else []), '--target', target, '--target-dir', work + '/target',
            '--config', 'source.crates-io.replace-with="milvago-local"', '--config', 'source.milvago-local.local-registry="/registry"',
            '--config', 'target.' + target + '.linker="/clang/usr/lib/llvm-19/bin/clang"', '--config', 'target.' + target + '.rustflags=' + json.dumps(flags)]
        if role == 'safari-extension':
            command(args,environment)
            binary=link_safari(compile_root,source_root,work,captured,freeze,profile,target,environment)
        elif role == 'containing-app':
            binary=compile_application(compile_root,source_root,work,captured,freeze,resource_freeze,profile,target,environment,pin_context)
        else:
            command(args, environment)
            # Cargo's own aliases may be hardlinked; capture independent bytes.
            relative_binary = 'target/' + target + '/release/' + profile['agent_binary']
            binary = cargo_bytes(compile_root, relative_binary)
        facts = inspect_role(binary, target, freeze, profile, role,None if pin_context is None else pin_context['bytes'],resource_freeze['team_id'])
        if role == 'agent':
            verify_channel_inputs(binary, captured, profile, freeze)
        bundle_files = role_bundle_files(binary, target, freeze, profile, role, captured, resource_output)
        for relative, raw in bundle_files.items(): resources._write(root, 'Candidate/' + relative, raw)
        path = 'Candidate/' + binary_path
        resources._write(root, path, binary)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root)
        try: os.fchmod(fd, 0o755); os.fsync(fd)
        finally: os.close(fd)
        entitlements = role_entitlements(freeze, resource_freeze, profile, role)
        resources._write(root, 'Candidate/' + entitlement_path, entitlements)
        # Only captured resource bytes are copied. Neither a stage path nor its
        # completion receipt is used as an ongoing authority after preflight.
        require(capture_source(source_root, freeze) == captured)
        for path, raw in output.items(): require(resources.read_file(root, 'Candidate/Resources/' + path) == raw)
        with resources.root_directory(candidate_root + '/Candidate') as candidate:
            expected_files = {'Resources/' + path for path in output} | {binary_path, entitlement_path} | set(bundle_files)
            expected_directories = set()
            for path in expected_files:
                pieces = path.split('/')
                expected_directories.update('/'.join(pieces[:index]) for index in range(1, len(pieces)))
            require(inventory(candidate) == (expected_files, expected_directories))
            require(resources.read_file(candidate, binary_path, ARTIFACT_LIMIT) == binary)
            for relative, raw in bundle_files.items(): require(resources.read_file(candidate, relative) == raw)
        if admitted_recipe is not None:admitted_recipe.recheck()
        receipt = phase_receipt(freeze, resource_receipt, reservation, target, facts, role,pin_context,None if admitted_recipe is None else admitted_recipe.digest())
        resources._write(root, 'Candidate/' + receipt_path, resources.canonical(receipt) + b'\n')
        if export_root is not None:
            files={'Resources/'+path:raw for path,raw in output.items()}
            files.update(bundle_files)
            files[entitlement_path]=entitlements
            files[receipt_path]=resources.canonical(receipt)+b'\n'
            export_bytes(export_root,binary,files,role)
    return candidate_root + '/Candidate', receipt


def config(path, native=False):
    parent, leaf = path.rsplit('/', 1)
    with resources.root_directory(parent, safe_ancestors=True) as root:
        return resources.json_data(resources.read_file(root, leaf, 1024 * 1024 if native else 65536, trusted=True), 1024 * 1024 if native else 65536)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'native-freeze', 'resource-freeze', 'plan', 'reservation', 'resource-stage', 'output-parent', 'target'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--work-parent')
    parser.add_argument('--stage-nonce')
    parser.add_argument('--export-root')
    parser.add_argument('--role', choices=ROLES, default='agent')
    parser.add_argument('--safari-input')
    parser.add_argument('--safari-input-sha256')
    parser.add_argument('--application-input')
    parser.add_argument('--application-input-sha256')
    parser.add_argument('--factory-recipe')
    args = parser.parse_args()
    state = {}
    try:
        path, receipt = build(args.source, config(args.native_freeze, True), config(args.resource_freeze), config(args.plan), config(args.reservation), args.resource_stage, args.output_parent, args.target, state, args.work_parent, args.stage_nonce, args.export_root, args.role,None if args.safari_input is None else config(args.safari_input),args.safari_input_sha256,None if args.factory_recipe is None else config(args.factory_recipe),None if args.application_input is None else config(args.application_input),args.application_input_sha256)
        print(json.dumps({'status': {'agent': 'unsigned_agent_phase_built', 'code-verifier': 'unsigned_verifier_phase_built', 'review': 'unsigned_review_phase_built', 'network-provider': 'unsigned_network_provider_phase_built', 'containing-app': 'unsigned_containing_app_phase_built', 'safari-extension': 'unsigned_safari_extension_phase_built'}[args.role], 'path': path, 'source_sha256': receipt['source_sha256'],
            **({'factory_recipe_sha256':receipt['factory_recipe_sha256']}if 'factory_recipe_sha256'in receipt else {}),
            'installable': False, 'signed': False, 'source_to_signed_artifact_verified': False, 'needs_trusted_parent_capture_after_sandbox_exit': True}))
    except BaseException:
        path = state.get('candidate_path')
        print(json.dumps({'status': 'needs_validation' if path else 'refused', 'path': path,
            'reason': 'Partial unsigned candidate must be reconciled' if path else 'Native Agent phase inputs refused',
            'transport_requires_reconciliation':bool(path and args.export_root),
            'installable': False, 'signed': False, 'source_to_signed_artifact_verified': False}))
        raise SystemExit(3 if path else 2)


if __name__ == '__main__':
    main()
