"""Frozen UNAPPROVED context for isolated factory qualification only.

Preparation is a separate sandbox operation. Consumers compare its stopped byte
capture and the supplied source freeze, then admit the original recipe against
the actual readonly tools. They never describe new expectations on consumption.
Nothing in this document grants release, source, image or signing authority.
"""
import importlib.util
import json
import os
import stat
from pathlib import Path

HERE = Path(__file__).parent
spec = importlib.util.spec_from_file_location('qualification_context_worker', HERE / 'build-macos-native.py')
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)
b = worker.resources
LIMIT = 1024 * 1024
SENTINEL = b'MILVAGO UNAPPROVED QUALIFICATION CONTEXT v1\n'
FLAGS = ('recipe_expectations_approved', 'release_authority', 'signing_authorized', 'installable')
REQUIRED_DOCUMENTS = ('native_freeze', 'resource_freeze', 'plan', 'reservation', 'factory_recipe')
DOCUMENTS = (*REQUIRED_DOCUMENTS, 'safari_input', 'application_input')


def encode(value):
    # Manifest insertion order is part of its frozen pretty-printed bytes.
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode('utf8')


def describe(native, freeze, plan, reserve, recipe, role, target, safari_input=None, application_input=None):
    value = {'schema': 1, 'kind': 'unapproved-macos-qualification-context', 'role': role, 'target': target,
        **dict(zip(DOCUMENTS, (native, freeze, plan, reserve, recipe, safari_input, application_input))),
        **{key: False for key in FLAGS}}
    return decode(encode(value))


def decode(raw):
    b.require(type(raw) is bytes and 0 < len(raw) <= LIMIT)
    value = b.json_data(raw, LIMIT)
    b.exact(value, ('schema', 'kind', 'role', 'target', *DOCUMENTS, *FLAGS))
    b.require(type(value['schema']) is int and value['schema'] == 1
        and value['kind'] == 'unapproved-macos-qualification-context'
        and type(value['role']) is str and value['role'] in worker.ROLES
        and type(value['target']) is str and value['target'] in worker.factory_recipe.TARGETS
        and all(value[key] is False for key in FLAGS) and encode(value) == raw)
    for key in REQUIRED_DOCUMENTS:
        b.require(type(value[key]) is dict and 0 < len(encode(value[key])) <= (LIMIT if key == 'native_freeze' else 65536))
    native, freeze, plan, reserve, recipe, safari, application = (value[key] for key in DOCUMENTS)
    b.exact(native, ('schema', 'edition', 'release', 'source_sha256', 'files'))
    b.require(type(native['schema']) is int and native['schema'] == 1 and native['edition'] in ('community', 'commercial'))
    b.version(native['release'])
    b.require(type(native['files']) is dict and 0 < len(native['files']) <= worker.MAX_FILES)
    for name, checksum in native['files'].items():
        worker.relative(name); b.digest(checksum)
    b.require(native['source_sha256'] == b.sha(b'milvago-macos-source-v1\0' + b.canonical({key: native[key] for key in ('schema', 'edition', 'release', 'files')})))
    for document in (freeze, reserve, recipe):
        b.require(document.get('edition') == native['edition'] and document.get('release') == native['release'])
    b.require(freeze.get('source_freeze_sha256') == reserve.get('source_freeze_sha256') == recipe.get('source_sha256') == native['source_sha256'])
    b.require(type(plan.get('manifest')) is dict and freeze.get('manifest_sha256') == b.sha((json.dumps(plan['manifest'], ensure_ascii=False, indent=2) + '\n').encode('utf8')))
    b.require(reserve.get('resources_sha256') == b.sha(b'milvago-safari-resources-v1\0' + b.canonical(freeze)))
    expected_inputs = {key: b.sha(b.canonical(document)) for key, document in
        (('native_freeze', native), ('resource_freeze', freeze), ('plan', plan), ('reservation', reserve))}
    b.require(type(recipe.get('inputs')) is dict and all(recipe['inputs'].get(key) == checksum for key, checksum in expected_inputs.items()))
    b.require(recipe.get('team_id') == freeze.get('team_id'))
    for document, required in ((safari, value['role'] == 'safari-extension'),
                               (application, value['role'] == 'containing-app')):
        b.require(type(document) is dict and 0 < len(encode(document)) <= 65536 if required else document is None)
    return value


def commitments(value):
    return {key: None if value[key] is None else b.sha(b.canonical(value[key])) for key in DOCUMENTS}


def captured(root, record):
    """Read two bounded known leaves from the parent's readonly stopped capture."""
    b.exact(record, ('kind', 'files', 'bytes', 'signed', 'source_provenance_verified', 'installable'))
    b.require(record['kind'] == 'post-sandbox-byte-capture' and type(record['bytes']) is int
        and all(record[key] is False for key in ('signed', 'source_provenance_verified', 'installable')))
    b.exact(record['files'], ('agent.bin', 'resources.json'))
    values = {}
    with b.root_directory(root, safe_ancestors=True) as directory:
        before = os.fstat(directory)
        b.require(before.st_uid == os.geteuid() and stat.S_IMODE(before.st_mode) == 0o700
            and b.acl_safe(directory) and os.fstatvfs(directory).f_flag & os.ST_RDONLY)
        def inventory():
            with os.scandir(directory) as entries:
                names = set()
                for entry in entries:
                    b.require(entry.name in record['files'] and entry.name not in names)
                    names.add(entry.name)
            b.require(names == set(record['files']))
        inventory()
        for name, limit in (('agent.bin', len(SENTINEL)), ('resources.json', LIMIT)):
            row = record['files'][name]
            b.exact(row, ('bytes', 'sha256'))
            b.require(type(row['bytes']) is int and 0 < row['bytes'] <= limit)
            b.digest(row['sha256'])
            raw = b.read_file(directory, name, limit, trusted=True)
            b.require(b.same(row, {'bytes': len(raw), 'sha256': b.sha(raw)}))
            values[name] = raw
        inventory()
        b.require(b.metadata(before) == b.metadata(os.fstat(directory)))
    b.require(record['bytes'] == sum(map(len, values.values())) and values['agent.bin'] == SENTINEL)
    return decode(values['resources.json'])


def admit(value, source_root, expected_native, role, target):
    # This validates content consistency, never the approval of these fixture pins.
    owned = decode(encode(value))
    b.require(b.same(owned['native_freeze'], expected_native) and owned['role'] == role and owned['target'] == target)
    native, freeze, plan, reserve, recipe, safari, application = (owned[key] for key in DOCUMENTS)
    source, profile, resource_root = worker.source_context(source_root, native, freeze)
    b.prepare_resources(resource_root, freeze, plan, reserve)
    admitted = worker.admit_factory_recipe(source_root, native, freeze, plan, reserve, recipe, source, profile)
    worker.safari_input_context(native, freeze, reserve, profile, role, safari, None if safari is None else b.sha(b.canonical(safari)))
    worker.application_input_context(native, freeze, reserve, profile, role, target, application, None if application is None else b.sha(b.canonical(application)))
    b.require(worker.capture_source(source_root, native) == source)
    admitted.recheck()
    return owned


def from_environment(source_root, expected_native, role, target):
    root = os.environ['NATIVE_PREPARED_CONTEXT']
    record = worker.config(os.environ['NATIVE_PREPARED_CONTEXT_RECORD'])
    return admit(captured(root, record), source_root, expected_native, role, target)
