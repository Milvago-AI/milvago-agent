"""Focused frozen-context regressions; run only in the offline OS sandbox."""
import sys
if not sys.flags.isolated or not sys.platform.startswith('linux'):
    raise SystemExit('isolated Linux OS sandbox required')
import copy
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).parent
def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec); spec.loader.exec_module(value); return value

context = module('qualification_context_tests', HERE / 'macos-qualification-context.py')
fixture = module('qualification_context_test_fixture', HERE / 'test-build-macos-native.py')
b = context.b


class FrozenContext(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root, cls.native, _, _, _ = fixture.settings()
        cls.record = context.worker.config(os.environ['NATIVE_PREPARED_CONTEXT_RECORD'])
        cls.good = context.captured(os.environ['NATIVE_PREPARED_CONTEXT'], cls.record)

    def setUp(self):
        self.value = copy.deepcopy(self.good)

    def refused(self):
        with self.assertRaises((ValueError, TypeError, KeyError)):
            context.decode(context.encode(self.value))

    def test_captured_context_keeps_exact_manifest_byte_order_and_commitments(self):
        raw = context.encode(self.good)
        self.assertEqual(len(raw), self.record['files']['resources.json']['bytes'])
        self.assertEqual(b.sha(raw), self.record['files']['resources.json']['sha256'])
        self.assertEqual(context.commitments(context.decode(raw)), context.commitments(self.good))
        manifest = (json.dumps(self.good['plan']['manifest'], ensure_ascii=False, indent=2) + '\n').encode()
        self.assertEqual(b.sha(manifest), self.good['resource_freeze']['manifest_sha256'])

    def test_actual_source_resources_and_tool_recipe_are_admitted(self):
        value = context.admit(self.good, self.root, self.native, self.good['role'], fixture.TARGET)
        self.assertEqual(value, self.good)
        self.assertTrue(all(value[key] is False for key in context.FLAGS))

    def test_source_hash_is_not_the_native_document_hash(self):
        self.assertNotEqual(self.good['native_freeze']['source_sha256'], context.commitments(self.good)['native_freeze'])
        self.value['native_freeze']['source_sha256'] = context.commitments(self.good)['native_freeze']
        self.refused()

    def test_unknown_fields_and_non_integer_schema_are_rejected(self):
        self.value['extra'] = 'ignored?'; self.refused()
        self.value = copy.deepcopy(self.good); self.value['schema'] = True; self.refused()

    def test_approval_and_signing_flags_cannot_be_upgraded(self):
        for key in context.FLAGS:
            self.value = copy.deepcopy(self.good); self.value[key] = True; self.refused()

    def test_image_instead_of_document_and_nonfinite_json_are_rejected(self):
        self.value['plan'] = ['image', 'data:fixture']; self.refused()
        with self.assertRaises(ValueError):
            context.decode(context.encode(self.good).replace(b'"schema":1', b'"schema":NaN', 1))

    def test_duplicate_keys_and_oversized_context_are_rejected(self):
        with self.assertRaises(ValueError):
            context.decode(context.encode(self.good).replace(b'"schema":1', b'"schema":1,"schema":1', 1))
        with self.assertRaises(ValueError):
            context.decode(b' ' * (context.LIMIT + 1))

    def test_role_target_and_safari_dependency_are_closed(self):
        for key, value in (('role', 'application-bundle'), ('target', 'arm64e-apple-darwin')):
            self.value = copy.deepcopy(self.good); self.value[key] = value; self.refused()
        self.value = copy.deepcopy(self.good); self.value['safari_input'] = {'image': 'fixture'}
        with self.assertRaises(ValueError):
            context.admit(self.value, self.root, self.native, self.good['role'], fixture.TARGET)

    def test_application_input_is_required_only_for_app_and_legacy_context_is_refused(self):
        self.assertEqual(self.good['application_input'] is not None,self.good['role']=='containing-app')
        self.value.pop('application_input');self.refused()
        self.value=copy.deepcopy(self.good);self.value['application_input']={'image':'fixture'}
        with self.assertRaises(ValueError):context.admit(self.value,self.root,self.native,self.good['role'],fixture.TARGET)
        if self.good['role']=='containing-app':
            self.value=copy.deepcopy(self.good);self.value['application_input']=None;self.refused()
    def test_application_pin_context_and_frozen_commitment_cannot_be_silently_replaced(self):
        if self.good['role']!='containing-app':
            self.assertIsNone(context.commitments(self.good)['application_input']);return
        original=copy.deepcopy(self.good)
        for path,value in [(('target',),'x86_64-apple-darwin'if fixture.TARGET.startswith('aarch64')else'aarch64-apple-darwin'),(('claim_sha256',),'0'*64),(('agent','cdhash'),'55'*20),(('section','hex'),'00'*128),(('signing_authorized',),True)]:
            changed=copy.deepcopy(original);at=changed['application_input']
            for key in path[:-1]:at=at[key]
            at[path[-1]]=value
            with self.assertRaises(ValueError):context.admit(changed,self.root,self.native,self.good['role'],fixture.TARGET)
        altered=copy.deepcopy(original);altered['application_input']['agent']['sha256']='44'*32
        self.assertNotEqual(context.commitments(altered)['application_input'],context.commitments(original)['application_input'])
        self.assertEqual(original,self.good)
    def test_other_role_or_target_cannot_consume_same_context(self):
        for role, target in (('review' if self.good['role'] == 'agent' else 'agent', fixture.TARGET), (self.good['role'], 'x86_64-apple-darwin' if fixture.TARGET.startswith('aarch64') else 'aarch64-apple-darwin')):
            with self.assertRaises(ValueError):
                context.admit(self.good, self.root, self.native, role, target)

    def test_other_native_freeze_cannot_consume_context(self):
        native = copy.deepcopy(self.native); native['release'] = '9.99.2'
        with self.assertRaises(ValueError):
            context.admit(self.good, self.root, native, self.good['role'], fixture.TARGET)

    def test_edition_release_and_source_cannot_be_mixed(self):
        for document, key, value in (('reservation', 'edition', 'foreign'), ('factory_recipe', 'release', '9.99.2'), ('resource_freeze', 'source_freeze_sha256', 'f' * 64)):
            self.value = copy.deepcopy(self.good); self.value[document][key] = value; self.refused()

    def test_canonical_sorting_cannot_replace_frozen_manifest_order(self):
        self.value = json.loads(b.canonical(self.good))
        self.assertNotEqual(list(self.value['plan']['manifest']), list(self.good['plan']['manifest']))
        self.refused()

    def test_changed_plan_reservation_or_recipe_input_is_rejected(self):
        for document in ('plan', 'reservation'):
            self.value = copy.deepcopy(self.good); self.value[document]['extra'] = 'changed'; self.refused()
        for key in ('native_freeze', 'resource_freeze', 'plan', 'reservation'):
            self.value = copy.deepcopy(self.good); self.value['factory_recipe']['inputs'][key] = 'a' * 64; self.refused()

    def test_changed_tool_mount_is_refused_instead_of_repinning(self):
        original = copy.deepcopy(self.good)
        tools = copy.deepcopy(self.good['factory_recipe']['tools'])
        tools['sdk']['sha256'] = 'b' * 64
        with mock.patch.object(context.worker.factory_recipe, 'measure_tools', return_value=tools):
            with self.assertRaises(ValueError):
                context.admit(self.good, self.root, self.native, self.good['role'], fixture.TARGET)
        self.assertEqual(self.good, original)

    def test_capture_record_bytes_digest_and_false_authority_are_required(self):
        for change in ('digest', 'size', 'total', 'authority'):
            record = copy.deepcopy(self.record)
            if change == 'digest': record['files']['resources.json']['sha256'] = 'a' * 64
            if change == 'size': record['files']['resources.json']['bytes'] += 1
            if change == 'total': record['bytes'] += 1
            if change == 'authority': record['signed'] = True
            with self.assertRaises(ValueError):
                context.captured(os.environ['NATIVE_PREPARED_CONTEXT'], record)

    def test_writable_context_directory_is_refused_before_consumption(self):
        with tempfile.TemporaryDirectory(dir=os.environ['NATIVE_FIXTURE_WORK']) as temp:
            path = Path(temp)
            for name, raw in (('agent.bin', context.SENTINEL), ('resources.json', context.encode(self.good))):
                leaf = path / name; leaf.write_bytes(raw); leaf.chmod(0o600)
            with self.assertRaises(ValueError):
                context.captured(str(path), self.record)


if __name__ == '__main__':
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(FrozenContext)
    names = [test._testMethodName for test in suite]
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print('FROZEN_CONTEXT_RESULTS:' + json.dumps({'run': result.testsRun, 'names': names,
        'failures': len(result.failures), 'errors': len(result.errors), 'skipped': len(result.skipped)}))
    raise SystemExit(0 if result.wasSuccessful() else 1)
