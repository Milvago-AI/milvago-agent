#!/usr/bin/env python3
"""Isolated unsigned-transport verification; never execute on the host or sign."""
import sys
if not sys.flags.isolated or not sys.platform.startswith('linux'):
    raise SystemExit('Use isolated Python inside the Linux OS verification sandbox')
import argparse
import base64
import importlib.util
import json
import os
from pathlib import Path
import stat
import time

HERE = Path(__file__).parent
spec = importlib.util.spec_from_file_location('transport_worker', HERE / 'build-macos-native.py')
worker = importlib.util.module_from_spec(spec); spec.loader.exec_module(worker)
resources = worker.resources
require = resources.require
FILES = ('agent.bin', 'resources.json')
EXPORT_FILES = (*FILES, 'accepted.manifest.json')
MANIFEST_LIMIT = 1024 * 1024
EXPORT_LIMIT = 256 * 1024 * 1024


def _capture_leaves(path, expected):
    """Read two known leaves; return bytes, never permission to reopen paths."""
    captured = {}
    with resources.root_directory(path, safe_ancestors=True) as root:
        before_root = os.fstat(root)
        require(before_root.st_uid == os.geteuid() and stat.S_IMODE(before_root.st_mode) == 0o700 and resources.acl_safe(root))
        def inventory():
            names = set()
            with os.scandir(root) as entries:
                for entry in entries:
                    require(entry.name in expected and entry.name not in names)
                    names.add(entry.name)
            require(names == set(expected))
        inventory()
        for name in expected:
            limit = MANIFEST_LIMIT if name == 'accepted.manifest.json' else worker.ARTIFACT_LIMIT
            named = os.stat(name, dir_fd=root, follow_symlinks=False)
            require(stat.S_ISREG(named.st_mode))
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=root)
            try:
                before = os.fstat(fd)
                require(resources.metadata(named) == resources.metadata(before))
                require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid() and before.st_nlink == 1
                    and stat.S_IMODE(before.st_mode) == 0o600 and 0 < before.st_size <= limit and resources.acl_safe(fd))
                chunks, size = [], 0
                while True:
                    raw = os.read(fd, min(65536, limit - size + 1))
                    if not raw: break
                    size += len(raw); require(size <= limit); chunks.append(raw)
                require(size == before.st_size and resources.metadata(before) == resources.metadata(os.fstat(fd)))
                require(resources.metadata(before) == resources.metadata(os.stat(name, dir_fd=root, follow_symlinks=False)))
                captured[name] = b''.join(chunks)
            finally:
                os.close(fd)
        inventory()
        require(resources.metadata(before_root) == resources.metadata(os.fstat(root)))
    return captured


def capture_transport(path):
    return _capture_leaves(path, FILES)


def _validate_record(record, names):
    resources.exact(record, ('kind', 'files', 'bytes', 'signed', 'source_provenance_verified', 'installable'))
    require(record['kind'] == 'post-sandbox-byte-capture' and type(record['bytes']) is int)
    require(all(record[key] is False for key in ('signed', 'source_provenance_verified', 'installable')))
    require(type(record['files']) is dict and set(record['files']) == set(names))
    total = 0
    for name, value in record['files'].items():
        resources.exact(value, ('bytes', 'sha256'))
        limit = MANIFEST_LIMIT if name == 'accepted.manifest.json' else worker.ARTIFACT_LIMIT
        require(type(value['bytes']) is int and 0 < value['bytes'] <= limit)
        resources.digest(value['sha256']); total += value['bytes']
    require(record['bytes'] == total and total <= EXPORT_LIMIT)


def validate_capture_record(record):
    _validate_record(record, FILES)


def expected_phase(source_root,freeze,resource_freeze,plan,reservation,binary,target,role,safari_input=None,safari_input_sha256=None,factory_recipe_sha256=None,application_input=None,application_input_sha256=None):
    """Derive unsigned phase files from frozen inputs, never from a receipt."""
    require(target in ('aarch64-apple-darwin','x86_64-apple-darwin') and role in worker.ROLES)
    captured_source, profile, resource_root = worker.source_context(source_root, freeze, resource_freeze)
    profile = worker.select_role_profile(captured_source, profile, freeze, role)
    binary_path, entitlement_path, receipt_path = worker.role_paths(profile, target, role)
    prefix = profile['resource_root'] + '/' if profile['resource_root'] else ''
    require(prefix + 'scripts/verify-macos-native.py' in captured_source)
    output, resource_receipt = resources.prepare_resources(resource_root, resource_freeze, plan, reservation)
    resource_output=output
    pin_context=worker.safari_input_context(freeze,resource_freeze,reservation,profile,role,safari_input,safari_input_sha256)
    app_context=worker.application_input_context(freeze,resource_freeze,reservation,profile,role,target,application_input,application_input_sha256)
    if role=='containing-app':pin_context=app_context
    if role != "agent": output = {}
    facts = worker.inspect_role(binary,target,freeze,profile,role,None if pin_context is None else pin_context['bytes'],resource_freeze['team_id'])
    if role == 'agent':
        worker.verify_channel_inputs(binary, captured_source, profile, freeze)
    expected = {'Resources/' + path: raw for path, raw in output.items()}
    expected.update(worker.role_bundle_files(binary, target, freeze, profile, role, captured_source,resource_output))
    expected[entitlement_path] = worker.role_entitlements(freeze, resource_freeze, profile, role)
    receipt = worker.phase_receipt(freeze, resource_receipt, reservation, target, facts, role,pin_context,factory_recipe_sha256)
    expected[receipt_path] = resources.canonical(receipt) + b'\n'
    return binary_path,expected,facts,captured_source


def _verify_bytes(source_root, freeze, resource_freeze, plan, reservation, transport, target, capture_record, role="agent", safari_input=None, safari_input_sha256=None, recipe=None, application_input=None, application_input_sha256=None):
    """Check captured bytes against frozen inputs, without granting signer authority.

    The trusted coordinator supplies the frozen source and expected inputs. A
    worker-provided freeze or this verifier's JSON output is not an attestation.
    capture_record must come from the trusted coordinator's actual FD capture,
    separately from the worker's files and reports. It binds transfer bytes only.
    Run from that same complete read-only source snapshot, in a fresh sandbox.
    """
    require(target in ('aarch64-apple-darwin', 'x86_64-apple-darwin'))
    validate_capture_record(capture_record)
    require(type(transport) is dict and set(transport) == set(FILES))
    for name, raw in transport.items():
        require(resources.same(capture_record['files'][name], {'bytes': len(raw), 'sha256': resources.sha(raw)}))
    binary = transport['agent.bin']
    admitted_recipe=worker.admit_factory_recipe(source_root,freeze,resource_freeze,plan,reservation,recipe)
    recipe_sha256=None if admitted_recipe is None else admitted_recipe.digest()
    binary_path,expected,facts,captured_source=expected_phase(source_root,freeze,resource_freeze,plan,reservation,binary,target,role,safari_input,safari_input_sha256,recipe_sha256,application_input,application_input_sha256)
    carrier = resources.json_data(transport['resources.json'], worker.ARTIFACT_LIMIT)
    resources.exact(carrier, ('schema', 'kind', 'files'))
    require(type(carrier['schema']) is int and carrier['schema'] == 1 and carrier['kind'] == worker.carrier_kind(role))
    require(type(carrier['files']) is dict and 1 <= len(carrier['files']) <= 255 and set(carrier['files']) == set(expected))
    require(resources.canonical(carrier) == transport['resources.json'])
    decoded, total = {}, 0
    # Only the recomputed, trusted keyset is used; carrier paths are never opened.
    for path, original in expected.items():
        value = carrier['files'][path]
        require(type(value) is str and len(value) <= ((2 * 1024 * 1024 + 2) // 3) * 4)
        raw = base64.b64decode(value, validate=True)
        total += len(raw)
        require(len(raw) <= 2 * 1024 * 1024 and total <= 64 * 1024 * 1024)
        require(base64.b64encode(raw).decode('ascii') == value and raw == original)
        decoded[path] = raw
    require(worker.capture_source(source_root, freeze) == captured_source)
    if admitted_recipe is not None:admitted_recipe.recheck()
    decoded[binary_path] = binary
    summary = {'schema': 1, 'kind': 'unsigned-transport-consistency', 'edition': freeze['edition'], 'release': freeze['release'],
        'source_sha256': freeze['source_sha256'], 'target': target, worker.role_fact_key(role): facts,
        'files': {path: {'bytes': len(raw), 'sha256': resources.sha(raw)} for path, raw in sorted(decoded.items())},
        'signed': False, 'source_provenance_verified': False, 'source_to_signed_artifact_verified': False,
        'installable': False, 'global_release_availability_verified': False, 'signing_authorized': False}
    if recipe_sha256 is not None:summary['factory_recipe_sha256']=recipe_sha256
    if role=='safari-extension':summary.update(safari_input_sha256=safari_input_sha256,compiled_agent_pins_sha256=facts['compiled_agent_pins_sha256'],agent_pins_authenticated=False,needs_authenticated_agent_pins=True)
    if role=='containing-app':summary.update(application_input_sha256=application_input_sha256,compiled_root_agent_pins_sha256=facts['compiled_root_agent_pins_sha256'],root_agent_pin_authenticated=False)
    return decoded, summary, binary_path


def verify(source_root, freeze, resource_freeze, plan, reservation, transport_root, target, capture_record, role="agent", safari_input=None, safari_input_sha256=None, recipe=None, application_input=None, application_input_sha256=None):
    validate_capture_record(capture_record)
    values, summary, _ = _verify_bytes(source_root, freeze, resource_freeze, plan, reservation,
        capture_transport(transport_root), target, capture_record, role, safari_input, safari_input_sha256, recipe, application_input, application_input_sha256)
    return values, summary


def _snapshot(value, limit):
    # Preserve insertion order: the frozen Safari manifest commits pretty-printed
    # bytes. Canonical sorting is only for context hashes, never this snapshot.
    raw = json.dumps(value, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode('utf8')
    require(len(raw) <= limit)
    return resources.json_data(raw, limit)


def _inputs(freeze, resource_freeze, plan, reservation, record, safari_input, recipe=None, application_input=None):
    return tuple(None if value is None else _snapshot(value, limit) for value, limit in
        ((freeze, MANIFEST_LIMIT), (resource_freeze, 65536), (plan, 65536),
         (reservation, 65536), (record, 65536), (safari_input, 65536), (recipe, 65536), (application_input, 65536)))


class VerifiedUnsignedRoleCapture:
    """Owned accepted bytes, not authority or a compiler/signing attestation.

    Only the verification paths below construct this API result. There is no
    JSON constructor. Python object isolation is not protection against hostile
    code in the trusted coordinator's own process.
    """
    __slots__ = ('_files', '_manifest', '_summary', '_binary', '_role')

    def __new__(cls, *args, **kwargs):
        raise TypeError('use the actual unsigned verification path')

    def __setattr__(self, name, value):
        raise TypeError('accepted capture is immutable')

    def __init_subclass__(cls, **kwargs):
        raise TypeError('accepted capture cannot be subclassed')

    def files(self):
        return self._files

    def manifest_bytes(self):
        return self._manifest

    def summary(self):
        return resources.json_data(self._summary, MANIFEST_LIMIT)

    def export(self, root, precreated=False):
        """Export only three fixed leaves into the verifier's private scratch.

        The caller retains the directory FD. A supervisor may precreate the
        three empty single-link leaves exclusively before exposing just those
        writable leaves to the verifier. No existing nonempty file is reused.
        The parent must stop the whole verifier before capturing the export.
        """
        require(type(precreated) is bool)
        values = dict(self._files)
        binary = values.pop(self._binary)
        carrier = resources.canonical({'schema': 1, 'kind': worker.carrier_kind(self._role),
            'files': {path: base64.b64encode(raw).decode('ascii') for path, raw in values.items()}})
        require(0 < len(binary) <= worker.ARTIFACT_LIMIT and 0 < len(carrier) <= worker.ARTIFACT_LIMIT)
        return _export(root, {'agent.bin': binary, 'resources.json': carrier,
            'accepted.manifest.json': self._manifest}, precreated)


def _accepted(values, summary, binary_path, role, inputs, target, safari_input_sha256, application_input_sha256=None):
    freeze, resource_freeze, plan, reservation, record, safari_input, recipe, application_input = inputs
    manifest = {'schema': 1, 'kind': 'verified-unsigned-role-capture', 'role': role, 'target': target,
        'inputs': {key: resources.sha(resources.canonical(value)) for key, value in
            (('native_freeze', freeze), ('resource_freeze', resource_freeze), ('plan', plan),
             ('reservation', reservation), ('capture_record', record))},
        'safari_input_sha256': safari_input_sha256,
        'phase': summary, 'signed': False, 'source_provenance_verified': False,
        'source_to_signed_artifact_verified': False, 'signing_authorized': False,
        'global_release_availability_verified': False, 'installable': False}
    if safari_input is not None:
        manifest['inputs']['safari_input'] = resources.sha(resources.canonical(safari_input))
    if application_input is not None:
        manifest['inputs']['application_input']=resources.sha(resources.canonical(application_input))
        manifest['application_input_sha256']=application_input_sha256
    if recipe is not None:manifest['inputs']['factory_recipe']=resources.sha(resources.canonical(recipe))
    raw = resources.canonical(manifest)
    require(0 < len(raw) <= MANIFEST_LIMIT and binary_path in values)
    result = object.__new__(VerifiedUnsignedRoleCapture)
    for name, value in (('_files', tuple(sorted(values.items()))), ('_manifest', raw),
                        ('_summary', resources.canonical(summary)), ('_binary', binary_path), ('_role', role)):
        object.__setattr__(result, name, value)
    return result


def verify_capture(source_root, freeze, resource_freeze, plan, reservation, transport_root, target, capture_record, role="agent", safari_input=None, safari_input_sha256=None, recipe=None, application_input=None, application_input_sha256=None):
    frozen = _inputs(freeze, resource_freeze, plan, reservation, capture_record, safari_input, recipe, application_input)
    freeze, resource_freeze, plan, reservation, record, safari_input, recipe, application_input = frozen
    validate_capture_record(record)
    values, summary, binary = _verify_bytes(source_root, freeze, resource_freeze, plan, reservation,
        capture_transport(transport_root), target, record, role, safari_input, safari_input_sha256, recipe, application_input, application_input_sha256)
    return _accepted(values, summary, binary, role, frozen, target, safari_input_sha256, application_input_sha256)


def verify_export_capture(source_root, freeze, resource_freeze, plan, reservation, transport_root, target, capture_record, role="agent", safari_input=None, safari_input_sha256=None, recipe=None, application_input=None, application_input_sha256=None):
    """Reverify all bytes against source; an accepted-export tag is no proof."""
    frozen = _inputs(freeze, resource_freeze, plan, reservation, capture_record, safari_input, recipe, application_input)
    freeze, resource_freeze, plan, reservation, record, safari_input, recipe, application_input = frozen
    _validate_record(record, EXPORT_FILES)
    captured = _capture_leaves(transport_root, EXPORT_FILES)
    for name, raw in captured.items():
        require(resources.same(record['files'][name], {'bytes': len(raw), 'sha256': resources.sha(raw)}))
    subset = {name: record['files'][name] for name in FILES}
    transfer = {'kind': 'post-sandbox-byte-capture', 'files': subset,
        'bytes': sum(value['bytes'] for value in subset.values()), 'signed': False,
        'source_provenance_verified': False, 'installable': False}
    values, summary, binary = _verify_bytes(source_root, freeze, resource_freeze, plan, reservation,
        {name: captured[name] for name in FILES}, target, transfer, role, safari_input, safari_input_sha256, recipe, application_input, application_input_sha256)
    frozen = (freeze, resource_freeze, plan, reservation, transfer, safari_input, recipe, application_input)
    result = _accepted(values, summary, binary, role, frozen, target, safari_input_sha256, application_input_sha256)
    require(result.manifest_bytes() == captured['accepted.manifest.json'])
    return result


class AcceptedExportIncomplete(resources.Refused):
    """A created or written export requires explicit reconciliation."""


def _export(root, values, precreated):
    require(type(root) is int and root >= 0 and not os.get_inheritable(root))
    require(set(values) == set(EXPORT_FILES) and sum(map(len, values.values())) <= EXPORT_LIMIT)
    started = False
    owned = []
    begin = time.monotonic()
    def budget():
        require(time.monotonic() - begin < 30)
    def private(fd):
        m = os.fstat(fd)
        require(stat.S_ISDIR(m.st_mode) and m.st_uid == os.geteuid()
            and stat.S_IMODE(m.st_mode) == 0o700 and resources.acl_safe(fd))
        return m
    def inventory(fd):
        names = set()
        with os.scandir(fd) as entries:
            for entry in entries:
                require(entry.name in EXPORT_FILES and entry.name not in names)
                names.add(entry.name)
        return names
    try:
        try:
            duplicate = os.dup(root); owned.append(duplicate)
            before_root = private(duplicate)
            require(inventory(duplicate) == (set(EXPORT_FILES) if precreated else set()))
            descriptors = {}
            for name in EXPORT_FILES:
                budget()
                flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
                if not precreated:
                    flags |= os.O_CREAT | os.O_EXCL
                fd = os.open(name, flags, 0o600, dir_fd=duplicate); owned.append(fd)
                if not precreated: started = True
                m = os.fstat(fd)
                require(stat.S_ISREG(m.st_mode) and m.st_uid == os.geteuid() and m.st_nlink == 1
                    and stat.S_IMODE(m.st_mode) == 0o600 and m.st_size == 0 and resources.acl_safe(fd))
                require(resources.metadata(m) == resources.metadata(os.stat(name, dir_fd=duplicate, follow_symlinks=False)))
                descriptors[name] = (fd, m)
            require(len({(m.st_dev, m.st_ino) for _, m in descriptors.values()}) == 3)
            for name in EXPORT_FILES:
                raw = values[name]
                limit = MANIFEST_LIMIT if name == 'accepted.manifest.json' else worker.ARTIFACT_LIMIT
                require(type(raw) is bytes and 0 < len(raw) <= limit)
                fd, initial = descriptors[name]; started = True
                view = memoryview(raw)
                while view:
                    budget(); count = os.write(fd, view); require(count > 0); view = view[count:]
                os.fsync(fd); budget(); after = os.fstat(fd)
                require(resources.metadata(initial)[:6] == resources.metadata(after)[:6]
                    and after.st_size == len(raw) and resources.acl_safe(fd))
                offset = 0
                while offset < len(raw):
                    budget(); chunk = os.pread(fd, min(65536, len(raw) - offset), offset)
                    require(chunk and chunk == raw[offset:offset+len(chunk)]); offset += len(chunk)
                require(os.pread(fd, 1, len(raw)) == b'')
                require(resources.metadata(after) == resources.metadata(os.fstat(fd)))
                require(resources.metadata(after) == resources.metadata(os.stat(name, dir_fd=duplicate, follow_symlinks=False)))
            require(inventory(duplicate) == set(EXPORT_FILES))
            after_root = private(duplicate)
            require((before_root.st_dev, before_root.st_ino, before_root.st_mode, before_root.st_uid, before_root.st_gid)
                == (after_root.st_dev, after_root.st_ino, after_root.st_mode, after_root.st_uid, after_root.st_gid))
            os.fsync(duplicate); budget()
        finally:
            failure = None
            for fd in reversed(owned):
                try: os.close(fd)
                except BaseException as error:
                    if failure is None: failure = error
            if failure is not None: raise failure
        budget()
        result = {'kind': 'accepted-unsigned-byte-export', 'files': {name: {'bytes': len(raw),
            'sha256': resources.sha(raw)} for name, raw in values.items()},
            'signed': False, 'source_provenance_verified': False, 'installable': False,
            'signing_authorized': False}
        budget()
        return result
    except BaseException as error:
        if started: raise AcceptedExportIncomplete('partial accepted export requires reconciliation') from error
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'native-freeze', 'resource-freeze', 'plan', 'reservation', 'transport-root', 'target', 'capture-record'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--role', choices=worker.ROLES, default='agent')
    parser.add_argument('--safari-input')
    parser.add_argument('--safari-input-sha256')
    parser.add_argument('--application-input')
    parser.add_argument('--application-input-sha256')
    parser.add_argument('--input-format', choices=('worker-transport', 'accepted-export'), default='worker-transport')
    parser.add_argument('--export-root')
    parser.add_argument('--precreated-export', action='store_true')
    parser.add_argument('--factory-recipe')
    args = parser.parse_args()
    export_possible = False
    export_begin = None
    try:
        require(not args.precreated_export or args.export_root is not None)
        inspect = verify_capture if args.input_format == 'worker-transport' else verify_export_capture
        accepted = inspect(args.source, worker.config(args.native_freeze, True), worker.config(args.resource_freeze),
            worker.config(args.plan), worker.config(args.reservation), args.transport_root, args.target,
            worker.config(args.capture_record), args.role,
            None if args.safari_input is None else worker.config(args.safari_input), args.safari_input_sha256,
            None if args.factory_recipe is None else worker.config(args.factory_recipe),
            None if args.application_input is None else worker.config(args.application_input),args.application_input_sha256)
        row = {'status': 'unsigned_transport_consistent', **accepted.summary()}
        if args.export_root is not None:
            export_begin = time.monotonic()
            with resources.root_directory(args.export_root, safe_ancestors=True) as root:
                require(time.monotonic() - export_begin < 30)
                export_possible = True
                row['accepted_export'] = accepted.export(root, args.precreated_export)
            require(time.monotonic() - export_begin < 30)
            row['status'] = 'unsigned_transport_exported'
        if args.input_format == 'accepted-export': row['accepted_export_reverified'] = True
        response = json.dumps(row)
        if export_possible: require(time.monotonic() - export_begin < 30)
        print(response, flush=True)
    except BaseException as error:
        print(json.dumps({'status': 'refused', 'signed': False, 'source_provenance_verified': False,
            'source_to_signed_artifact_verified': False, 'installable': False, 'signing_authorized': False,
            'export_requires_reconciliation': export_possible or isinstance(error, AcceptedExportIncomplete)}), flush=True)
        raise SystemExit(2)


if __name__ == '__main__':
    main()
