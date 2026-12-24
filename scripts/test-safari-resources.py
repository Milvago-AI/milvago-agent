import sys
if not sys.flags.isolated:
    raise SystemExit('Use Python isolated mode (-I)')

import copy
import ctypes
import errno
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import shutil
import stat
import subprocess
import tempfile
import types
import unittest
from unittest import mock

HERE = Path(__file__).parent
spec = importlib.util.spec_from_file_location('safari_assembly', HERE / 'assemble-safari-resources.py')
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
FIXTURES = json.loads(Path(os.environ['MILVAGO_RESOURCE_FIXTURES']).read_text())
PLAN = json.loads(Path(os.environ['MILVAGO_RESOURCE_PLAN']).read_text())


def settings(name='valid', plan=None):
    info = FIXTURES['cases'][name]
    plan = copy.deepcopy(PLAN if plan is None else plan)
    if name == 'old-release':
        plan['manifest']['version'] = info['release']
    manifest = (json.dumps(plan['manifest'], ensure_ascii=False, indent=2) + '\n').encode()
    freeze = {'schema': 1, 'edition': FIXTURES['edition'], 'release': info['release'], 'minimum_safari_version': '26.0',
              'team_id': 'AAAAAAAAAA', 'source_freeze_sha256': '9' * 64, 'manifest_sha256': hashlib.sha256(manifest).hexdigest(), 'files': copy.deepcopy(info['hashes'])}
    reservation = {'schema': 1, 'edition': freeze['edition'], 'release': freeze['release'], 'source_freeze_sha256': freeze['source_freeze_sha256'],
                   'resources_sha256': hashlib.sha256(b'milvago-safari-resources-v1\0' + json.dumps(freeze, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
                   'reservation_id': '11111111-1111-4111-8111-111111111111'}
    return info['root'], freeze, plan, reservation


class SafariResources(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(dir=os.environ['MILVAGO_RESOURCE_WORK'])
        self.addCleanup(self.directory.cleanup)
        self.output = self.directory.name

    def refused(self, name='valid', change=None):
        source, freeze, plan, reservation = settings(name)
        if change:
            change(freeze, plan, reservation)
        with self.assertRaises((builder.Refused, OSError, ValueError, TypeError, KeyError)):
            builder.assemble(source, self.output, freeze, plan, reservation)
        self.assertEqual(list(Path(self.output).iterdir()), [])

    def test_actual_factory_plan_assembles_complete_bound_resources(self):
        source, freeze, plan, reservation = settings()
        path, receipt = builder.assemble(source, self.output, freeze, plan, reservation)
        stage = Path(path)
        self.assertEqual(receipt['kind'], 'safari-resources-only')
        for key in ('installable', 'signed', 'native_verified', 'global_release_availability_verified'):
            self.assertIs(receipt[key], False)
        self.assertEqual(receipt['release'], '9.99.1')
        self.assertEqual(receipt['edition'], FIXTURES['edition'])
        self.assertEqual(receipt['resources_sha256'], reservation['resources_sha256'])
        self.assertEqual(set(receipt['files']), {str(p.relative_to(stage)) for p in stage.rglob('*') if p.is_file()} - {builder.COMPLETE})
        self.assertEqual(json.loads((stage / builder.COMPLETE).read_text()), receipt)
        manifest = json.loads((stage / builder.APPEX / 'Resources/manifest.json').read_text())
        self.assertEqual(manifest, PLAN['manifest'])
        for relative, info in receipt['files'].items():
            raw = (stage / relative).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), info['sha256'])
            self.assertEqual(len(raw), info['bytes'])
        for name in plan['assets']:
            self.assertEqual((stage / builder.APPEX / 'Resources' / name).read_bytes(), (Path(source) / 'extension' / name).read_bytes())
        self.assertFalse(any(p.name == 'MacOS' for p in stage.rglob('*')))

    def test_info_versions_identifiers_and_signing_inputs_are_linked(self):
        path, _ = builder.assemble(settings()[0], self.output, *settings()[1:])
        stage = Path(path)
        for relative, identifier, executable in [(builder.APP, 'ai.milvago.' + FIXTURES['edition'], 'milvago-safari-app'),
                                                   (builder.APPEX, 'ai.milvago.' + FIXTURES['edition'] + '.safari-extension', 'milvago-safari-extension')]:
            info = plistlib.loads((stage / relative / 'Info.plist').read_bytes())
            self.assertEqual(info['CFBundleIdentifier'], identifier)
            self.assertEqual(info['CFBundleExecutable'], executable)
            self.assertEqual(info['CFBundleShortVersionString'], '9.99.1')
            self.assertEqual(info['CFBundleVersion'], '9.99.1')
        entitlements = plistlib.loads((stage / 'Signing/safari-extension.entitlements').read_bytes())
        self.assertEqual(entitlements, {'com.apple.security.app-sandbox': True, 'com.apple.security.application-groups': ['AAAAAAAAAA.ai.milvago.' + FIXTURES['edition'] + '.browser']})
        self.assertEqual(plistlib.loads((stage / 'Signing/safari-app.entitlements').read_bytes()), builder.activation_entitlements(settings()[1]['team_id'],FIXTURES['edition']))
        for language in builder.LANGUAGES:
            self.assertEqual((stage / builder.APP / 'Resources' / (language + '.lproj/Localizable.strings')).read_bytes(),
                             (Path(settings()[0]) / 'packaging/macos/safari-app-resources' / (language + '.lproj/Localizable.strings')).read_bytes())

    def test_current_release_floor_and_source_relabeling_are_refused(self):
        self.refused('old-release')
        self.refused('mismatched-cargo')
        self.refused('mismatched-package')

    def test_source_edition_and_reservation_confusion_are_refused(self):
        self.refused(change=lambda f, p, r: r.update(edition='foreign'))
        self.refused(change=lambda f, p, r: r.update(release='9.99.2'))
        self.refused(change=lambda f, p, r: r.update(source_freeze_sha256='a' * 64))
        self.refused('wrong-edition')

    def test_images_unknown_fields_types_and_hashes_are_refused(self):
        for field in ['release', 'team_id', 'minimum_safari_version', 'source_freeze_sha256', 'manifest_sha256']:
            self.refused(change=lambda f, p, r, key=field: f.update({key: {'image': 'synthetic'}}))
        self.refused(change=lambda f, p, r: f.update(unknown=True))
        self.refused(change=lambda f, p, r: r.update(schema=True))
        self.refused(change=lambda f, p, r: r.update(resources_sha256='0' * 64))
        self.refused(change=lambda f, p, r: f['files'].update({'extension/brand.css': 'f' * 64}))

    def test_manifest_cannot_add_privileges_or_alter_identity(self):
        for mutation in [lambda p: p['manifest']['permissions'].append('webRequestBlocking'),
                         lambda p: p['manifest'].update(externally_connectable={'matches': ['<all_urls>']}),
                         lambda p: p['manifest']['background'].update(service_worker='foreign.js'),
                         lambda p: p['manifest']['content_scripts'][0].update(all_frames=0),
                         lambda p: p['manifest']['browser_specific_settings']['safari'].update(strict_min_version='99.0'),
                         lambda p: p['manifest'].update(version='9.99.2')]:
            plan = copy.deepcopy(PLAN)
            mutation(plan)
            source, freeze, plan, reservation = settings(plan=plan)
            with self.assertRaises(builder.Refused):
                builder.assemble(source, self.output, freeze, plan, reservation)
            self.assertEqual(list(Path(self.output).iterdir()), [])

    def test_asset_closure_traversal_case_aliases_and_missing_files_refused(self):
        for value in ['../outside.js', '/outside.js', 'Safari-entry.js', 'managed-schema.json']:
            self.refused(change=lambda f, p, r, value=value: p['assets'].append(value))
        self.refused(change=lambda f, p, r: p['assets'].pop())
        self.refused(change=lambda f, p, r: f['files'].update({'../outside': '0' * 64}))
        self.refused('missing-asset')

    def test_symbolic_parent_leaf_and_root_links_are_refused(self):
        for case in ['symlink-parent', 'symlink-leaf', 'symlink-root']:
            self.refused(case)

    def test_hardlinks_and_special_files_are_refused_without_blocking(self):
        self.refused('hardlink')
        self.refused('fifo')

    def test_duplicate_nested_plist_tokens_and_locales_are_refused(self):
        for case in ['duplicate-plist', 'extra-entitlement', 'leftover-token', 'bad-locale', 'duplicate-locale-key', 'duplicate-json']:
            self.refused(case)

    def test_source_must_be_a_readonly_snapshot(self):
        with self.assertRaises(builder.Refused):
            builder.assemble(self.output, self.output, *settings()[1:])
        self.assertEqual(list(Path(self.output).iterdir()), [])

    def test_mutated_descriptor_metadata_is_refused_before_publication(self):
        real = os.fstat
        reads = {}

        def changing(fd):
            info = real(fd)
            if stat.S_ISREG(info.st_mode):
                key = (info.st_dev, info.st_ino)
                reads[key] = reads.get(key, 0) + 1
                if reads[key] == 2:
                    values = {name: getattr(info, name) for name in ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')}
                    values['st_mtime_ns'] += 1
                    return types.SimpleNamespace(**values)
            return info
        with mock.patch.object(builder.os, 'fstat', side_effect=changing):
            self.refused()

    def test_nonprivate_or_symlink_output_parent_is_refused(self):
        os.chmod(self.output, 0o755)
        self.refused()
        os.chmod(self.output, 0o700)
        alias = Path(self.output) / 'alias'
        alias.symlink_to(self.output, target_is_directory=True)
        with self.assertRaises(OSError):
            builder.assemble(settings()[0], str(alias), *settings()[1:])

    def test_extended_allow_acl_refuses_output_before_writes(self):
        with mock.patch.object(builder.os, 'listxattr', return_value=['system.posix_acl_access']):
            self.refused()

    def test_exclusive_nonce_never_replaces_an_existing_child(self):
        with mock.patch.object(builder.secrets, 'token_hex', return_value='1' * 32):
            path, receipt = builder.assemble(settings()[0], self.output, *settings()[1:])
            before = (Path(path) / builder.COMPLETE).read_bytes()
            with self.assertRaises(FileExistsError):
                builder.assemble(settings()[0], self.output, *settings()[1:])
            self.assertEqual((Path(path) / builder.COMPLETE).read_bytes(), before)
            self.assertEqual(json.loads(before), receipt)

    def test_failed_write_has_no_completion_receipt(self):
        with mock.patch.object(builder.os, 'write', side_effect=OSError(errno.ENOSPC, 'synthetic output limit')):
            with self.assertRaises(OSError):
                builder.assemble(settings()[0], self.output, *settings()[1:])
        stages = list(Path(self.output).iterdir())
        self.assertEqual(len(stages), 1)
        self.assertFalse((stages[0] / builder.COMPLETE).exists())

    def receipt_fault(self, phase, persistent=False):
        original_open, original_write, original_sync = os.open, os.write, os.fsync
        receipt_fds, stage_identity, armed, written = set(), [], [False], [False]
        parent = os.stat(self.output)
        parent_identity = (parent.st_dev, parent.st_ino)

        def opening(path, flags, *args, **kwargs):
            fd = original_open(path, flags, *args, **kwargs)
            if type(path) is str and (path == builder.COMPLETE or path.startswith('.resource-receipt-')):
                receipt_fds.add(fd)
            if type(path) is str and path.startswith('safari-resources-') and flags & os.O_DIRECTORY:
                info = os.fstat(fd)
                stage_identity[:] = [info.st_dev, info.st_ino]
            return fd

        def writing(fd, data):
            if phase == 'write' and fd in receipt_fds:
                if written[0]:
                    raise OSError(errno.ENOSPC, 'synthetic receipt write failure')
                written[0] = True
                return original_write(fd, data[:11])
            return original_write(fd, data)

        def syncing(fd):
            info = os.fstat(fd)
            identity = (info.st_dev, info.st_ino)
            if phase == 'receipt' and fd in receipt_fds:
                raise OSError(errno.EIO, 'synthetic receipt sync failure')
            if phase == 'parent' and identity == parent_identity:
                raise OSError(errno.EIO, 'synthetic parent sync failure')
            if phase == 'stage' and list(identity) == stage_identity:
                try:
                    os.stat(builder.COMPLETE, dir_fd=fd, follow_symlinks=False)
                    armed[0] = True
                except FileNotFoundError:
                    pass
                if armed[0] and (persistent or any(p.name == builder.COMPLETE for p in Path(self.output).rglob('*'))):
                    raise OSError(errno.EIO, 'synthetic stage sync failure')
            return original_sync(fd)

        with mock.patch.object(builder.os, 'open', side_effect=opening), mock.patch.object(builder.os, 'write', side_effect=writing), mock.patch.object(builder.os, 'fsync', side_effect=syncing):
            with self.assertRaises((OSError, builder.Refused)) as error:
                builder.assemble(settings()[0], self.output, *settings()[1:])
        self.assertFalse(any(p.name == builder.COMPLETE for p in Path(self.output).rglob('*')))
        if persistent:
            self.assertTrue(getattr(error.exception, 'publication_uncertain', False))

    def test_receipt_short_write_never_publishes_marker(self):
        self.receipt_fault('write')

    def test_receipt_file_sync_failure_never_publishes_marker(self):
        self.receipt_fault('receipt')

    def test_receipt_stage_sync_failure_rolls_back_owned_marker(self):
        self.receipt_fault('stage')

    def test_parent_sync_failure_cannot_leave_completed_child(self):
        self.receipt_fault('parent')

    def test_failed_postpublication_rollback_is_explicitly_uncertain(self):
        self.receipt_fault('stage', persistent=True)

    def test_link_committed_before_interrupt_is_reconciled(self):
        original = os.link
        def interrupted(*args, **kwargs):
            original(*args, **kwargs)
            raise KeyboardInterrupt('synthetic interrupt after link')
        with mock.patch.object(builder.os, 'link', side_effect=interrupted):
            with self.assertRaises(BaseException) as error:
                builder.assemble(settings()[0], self.output, *settings()[1:])
        self.assertTrue(getattr(error.exception, 'publication_uncertain', False))
        self.assertFalse(any(p.name == builder.COMPLETE for p in Path(self.output).rglob('*')))

    def close_fault(self, phase):
        original_open, original_close = os.open, os.close
        selected, closed = set(), []
        parent_name = Path(self.output).name
        def opening(path, flags, *args, **kwargs):
            fd = original_open(path, flags, *args, **kwargs)
            if type(path) is str:
                if phase == 'receipt' and path.startswith('.resource-receipt-'):
                    selected.add(fd)
                if phase == 'stage' and path.startswith('safari-resources-') and flags & os.O_DIRECTORY:
                    selected.add(fd)
                if phase == 'parent' and path == parent_name and flags & os.O_DIRECTORY:
                    selected.add(fd)
            return fd
        def closing(fd):
            original_close(fd)
            if fd in selected:
                selected.remove(fd)
                closed.append(fd)
                raise OSError(errno.EIO, 'synthetic error after actual close')
        with mock.patch.object(builder.os, 'open', side_effect=opening), mock.patch.object(builder.os, 'close', side_effect=closing):
            with self.assertRaises((OSError, builder.Refused)) as error:
                builder.assemble(settings()[0], self.output, *settings()[1:])
        self.assertEqual(len(closed), 1)
        self.assertTrue(getattr(error.exception, 'publication_uncertain', False))
        self.assertIsNotNone(getattr(error.exception, 'stage_path', None))
        markers = list(Path(self.output).rglob(builder.COMPLETE))
        self.assertEqual(len(markers), 1)
        self.assertEqual(json.loads(markers[0].read_text())['kind'], 'safari-resources-only')
        captured, receipt = builder.verify_stage(settings()[0], error.exception.stage_path, *settings()[1:])
        self.assertEqual(set(captured), set(receipt['files']))
        self.assertEqual(receipt, json.loads(markers[0].read_text()))

    def test_receipt_close_error_after_commit_is_uncertain(self):
        self.close_fault('receipt')

    def test_stage_close_error_after_commit_is_uncertain(self):
        self.close_fault('stage')

    def test_parent_close_error_after_commit_is_uncertain(self):
        self.close_fault('parent')

    def test_receipt_initial_fstat_failure_closes_its_descriptor(self):
        original_open, original_close, original_stat = os.open, os.close, os.fstat
        selected, closed, raised = [], [], [False]
        def opening(path, flags, *args, **kwargs):
            fd = original_open(path, flags, *args, **kwargs)
            if type(path) is str and path.startswith('.resource-receipt-'):
                selected.append(fd)
            return fd
        def fstat(fd):
            if fd in selected and not raised[0]:
                raised[0] = True
                raise OSError(errno.EIO, 'synthetic initial receipt metadata failure')
            return original_stat(fd)
        def closing(fd):
            if fd in selected:
                closed.append(fd)
            return original_close(fd)
        try:
            with mock.patch.object(builder.os, 'open', side_effect=opening), mock.patch.object(builder.os, 'close', side_effect=closing), mock.patch.object(builder.os, 'fstat', side_effect=fstat):
                with self.assertRaises(OSError):
                    builder.assemble(settings()[0], self.output, *settings()[1:])
            self.assertEqual(closed, selected)
        finally:
            for fd in selected:
                if fd not in closed:
                    original_close(fd)
        self.assertFalse(any(p.name == builder.COMPLETE for p in Path(self.output).rglob('*')))

    def test_unexpected_output_file_cannot_be_published(self):
        original = builder.inventory

        def contaminated(fd):
            builder._write(fd, builder.APP + '/MacOS/foreign', b'not an executable')
            return original(fd)
        with mock.patch.object(builder, 'inventory', side_effect=contaminated):
            with self.assertRaises(builder.Refused):
                builder.assemble(settings()[0], self.output, *settings()[1:])
        self.assertTrue(list(Path(self.output).iterdir()))
        self.assertFalse(any(p.name == builder.COMPLETE for p in Path(self.output).rglob('*')))

    def test_json_bounds_duplicates_nonfinite_and_nested_images_refused(self):
        for raw in [b'{"schema":1,"schema":1}', b'{"x":{"x":1,"x":2}}', b'{"x":NaN}', b'[' * 40 + b'0' + b']' * 40, b' ' * 65537]:
            with self.assertRaises((builder.Refused, ValueError, RecursionError)):
                builder.json_data(raw)

    def test_cli_requires_isolated_mode_before_project_imports(self):
        result = subprocess.run([sys.executable, str(HERE / 'assemble-safari-resources.py'), '--help'], env={'PATH': '/usr/bin:/bin'}, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b'isolated mode', result.stdout)
        self.assertEqual(result.stderr, b'')

    def test_cli_assembles_only_with_matching_private_receipts(self):
        source, freeze, plan, reservation = settings()
        with tempfile.TemporaryDirectory(dir=os.environ['MILVAGO_RESOURCE_WORK']) as directory:
            for name, value in [('freeze', freeze), ('plan', plan), ('reservation', reservation)]:
                path = Path(directory) / (name + '.json')
                path.write_text(json.dumps(value, ensure_ascii=False))
                path.chmod(0o600)
            command = [sys.executable, '-I', '-B', str(HERE / 'assemble-safari-resources.py'), '--source', source, '--output-parent', self.output,
                       '--freeze', directory + '/freeze.json', '--plan', directory + '/plan.json', '--reservation', directory + '/reservation.json']
            result = subprocess.run(command, env={'PATH': '/usr/bin:/bin'}, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
            value = json.loads(result.stdout)
            self.assertEqual(value['status'], 'resources_assembled')
            self.assertFalse(value['installable'])
            self.assertTrue((Path(value['path']) / builder.COMPLETE).is_file())
            verify = command[:]
            index = verify.index('--output-parent')
            verify[index:index + 2] = ['--verify-stage', value['path']]
            verified = subprocess.run(verify, env={'PATH': '/usr/bin:/bin'}, capture_output=True, timeout=10)
            self.assertEqual(verified.returncode, 0, (verified.stdout, verified.stderr))
            verdict = json.loads(verified.stdout)
            self.assertEqual(verdict['status'], 'resources_verified')
            for key in ('installable', 'signed', 'native_verified', 'global_release_availability_verified'):
                self.assertIs(verdict[key], False)
            (Path(value['path']) / builder.APPEX / 'Resources/safari-entry.js').write_bytes(b'changed after lost acknowledgement')
            refused = subprocess.run(verify, env={'PATH': '/usr/bin:/bin'}, capture_output=True, timeout=10)
            self.assertEqual(refused.returncode, 2)
            self.assertEqual(json.loads(refused.stdout)['status'], 'refused')

    def assembled(self):
        return Path(builder.assemble(settings()[0], self.output, *settings()[1:])[0])

    def verify_refused(self, stage, values=None):
        with self.assertRaises((builder.Refused, OSError, ValueError, TypeError, KeyError)):
            builder.verify_stage(settings()[0], str(stage), *(settings()[1:] if values is None else values))

    def test_verification_returns_captured_bytes_without_reopening_stage(self):
        stage = self.assembled()
        captured, receipt = builder.verify_stage(settings()[0], str(stage), *settings()[1:])
        for relative, raw in captured.items():
            self.assertEqual(hashlib.sha256(raw).hexdigest(), receipt['files'][relative]['sha256'])
        shutil.rmtree(stage)
        self.assertEqual(captured[builder.APPEX + '/Resources/safari-entry.js'], (Path(settings()[0]) / 'extension/safari-entry.js').read_bytes())
        self.assertNotIn(builder.COMPLETE, captured)

    def test_verification_refuses_self_consistent_foreign_bytes_and_receipt(self):
        stage = self.assembled()
        relative = builder.APPEX + '/Resources/safari-entry.js'
        raw = b'foreign script with its own matching checksum'
        (stage / relative).write_bytes(raw)
        marker = stage / builder.COMPLETE
        receipt = json.loads(marker.read_text())
        receipt['files'][relative] = {'sha256': hashlib.sha256(raw).hexdigest(), 'bytes': len(raw)}
        marker.write_bytes(builder.canonical(receipt) + b'\n')
        self.verify_refused(stage)

    def test_verification_requires_exact_receipt_and_original_reservation(self):
        for change in [lambda r: r.update(installable=True), lambda r: r.update(signed=True),
                       lambda r: r.update(native_verified=True), lambda r: r.update(global_release_availability_verified=True),
                       lambda r: r.update(team_id='BBBBBBBBBB'), lambda r: r.update(extra={}),
                       lambda r: r.update(files={})]:
            stage = self.assembled()
            marker = stage / builder.COMPLETE
            receipt = json.loads(marker.read_text())
            change(receipt)
            marker.write_bytes(builder.canonical(receipt) + b'\n')
            self.verify_refused(stage)
        stage = self.assembled()
        freeze, plan, reservation = settings()[1:]
        reservation['reservation_id'] = '22222222-2222-4222-8222-222222222222'
        self.verify_refused(stage, (freeze, plan, reservation))
        (stage / builder.COMPLETE).unlink()
        self.verify_refused(stage)

    def test_verification_refuses_extra_files_empty_directories_and_case_aliases(self):
        for relative, directory in [('unlisted', False), (builder.APP + '/MacOS', True),
                                     (builder.APPEX + '/Resources/Safari-entry.js', False), ('.resource-receipt-leftover', False)]:
            stage = self.assembled()
            path = stage / relative
            if directory:
                path.mkdir(mode=0o700)
            else:
                path.write_bytes(b'foreign')
            self.verify_refused(stage)

    def test_verification_refuses_symlinks_hardlinks_and_special_files(self):
        for kind in ['symlink-file', 'symlink-directory', 'hardlink', 'fifo', 'symlink-receipt']:
            stage = self.assembled()
            path = stage / (builder.COMPLETE if kind == 'symlink-receipt' else builder.APPEX + '/Resources/safari-entry.js')
            if kind == 'symlink-directory':
                path = stage / builder.APP / 'Resources'
                target = stage / 'moved-resources'
                path.rename(target)
                path.symlink_to(target, target_is_directory=True)
            else:
                target = Path(self.output) / ('outside-' + kind)
                target.write_bytes(path.read_bytes())
                path.unlink()
                if kind.startswith('symlink'):
                    path.symlink_to(target)
                elif kind == 'hardlink':
                    os.link(target, path)
                else:
                    os.mkfifo(path)
            self.verify_refused(stage)

    def test_verification_refuses_untrusted_modes_owners_and_acls(self):
        for relative, mode in [('', 0o755), (builder.APP + '/Resources', 0o755),
                               (builder.APPEX + '/Resources/safari-entry.js', 0o666),
                               (builder.APPEX + '/Resources/safari-entry.js', 0o755), (builder.COMPLETE, 0o644)]:
            stage = self.assembled()
            (stage / relative).chmod(mode)
            self.verify_refused(stage)
        stage = self.assembled()
        original = os.fstat
        def foreign_owner(fd):
            info = original(fd)
            if stat.S_ISREG(info.st_mode):
                values = {name: getattr(info, name) for name in ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')}
                values['st_uid'] += 1
                return types.SimpleNamespace(**values)
            return info
        with mock.patch.object(builder.os, 'fstat', side_effect=foreign_owner):
            self.verify_refused(stage)
        with mock.patch.object(builder.os, 'listxattr', return_value=['system.posix_acl_access']):
            self.verify_refused(stage)

    def test_verification_requires_known_canonical_child_and_private_parent(self):
        stage = self.assembled()
        for path in [self.output, str(stage) + '/', str(stage) + '/../' + stage.name, str(stage).replace('safari-resources-', 'foreign-'), {'image': 'synthetic'}]:
            self.verify_refused(path)
        alias = Path(self.output) / ('safari-resources-' + FIXTURES['edition'] + '-9.99.1-' + 'f' * 32)
        alias.symlink_to(stage, target_is_directory=True)
        self.verify_refused(alias)
        Path(self.output).chmod(0o755)
        self.verify_refused(stage)

    def test_verification_refuses_named_replacement_after_descriptor_capture(self):
        stage = self.assembled()
        original = builder.read_file
        changed = [False]
        def replacing(root, relative, *args, **kwargs):
            raw = original(root, relative, *args, **kwargs)
            if relative == 'safari-entry.js' and not changed[0]:
                changed[0] = True
                path = stage / builder.APPEX / 'Resources/safari-entry.js'
                path.unlink()
                path.write_bytes(raw)
            return raw
        with mock.patch.object(builder, 'read_file', side_effect=replacing):
            self.verify_refused(stage)
        self.assertTrue(changed[0])

    def test_verification_failure_does_not_repair_or_remove_partial_stage(self):
        stage = self.assembled()
        (stage / builder.COMPLETE).unlink()
        before = {str(path.relative_to(stage)): path.read_bytes() for path in stage.rglob('*') if path.is_file()}
        self.verify_refused(stage)
        self.assertEqual(before, {str(path.relative_to(stage)): path.read_bytes() for path in stage.rglob('*') if path.is_file()})

    def test_actual_node_planner_refuses_images_extra_fields_and_oversize(self):
        base = json.loads((Path(settings()[0]) / 'extension/manifest.json').read_text())
        valid = {'base': base, 'options': {'version': '9.99.1', 'minimumSafariVersion': '26.0'}}
        invalid = [b'x' * 65537, json.dumps({'base': {'image': 'synthetic'}, 'options': valid['options']}).encode(),
                   json.dumps(dict(valid, unknown=True)).encode(), json.dumps({'base': base, 'options': dict(valid['options'], version={'image': 'synthetic'})}).encode()]
        for raw in invalid:
            result = subprocess.run(['node', str(HERE / 'plan-safari-resources.mjs')], input=raw, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b'')
            self.assertEqual(result.stderr, b'Invalid Safari resource plan\n')

    def test_darwin_acl_absence_deny_allow_and_error_contracts(self):
        class Function:
            def __init__(self, fn): self.fn = fn
            def __call__(self, *args): return self.fn(*args)

        def library(tags=(), error=errno.EINVAL, valid=True, free=True, absent=False):
            state = iter(tags)
            def get_fd(*_):
                if absent: ctypes.set_errno(errno.ENOENT); return None
                return 1
            def entry(_acl, _which, pointer):
                try:
                    self.tag = next(state)
                    pointer._obj.value = 1
                    return 0
                except StopIteration:
                    ctypes.set_errno(error)
                    return -1
            def tag(_entry, pointer): pointer._obj.value = self.tag; return 0
            return types.SimpleNamespace(acl_get_fd_np=Function(get_fd), acl_valid=Function(lambda _: 0 if valid else -1),
                acl_get_entry=Function(entry), acl_get_tag_type=Function(tag), acl_free=Function(lambda _: 0 if free else -1))
        for lib, want in [(library(), True), (library([2, 2]), True), (library([1]), False), (library(error=errno.EPERM), False),
                          (library(valid=False), False), (library(free=False), False), (library(absent=True), True), (library([2] * 170), False)]:
            with mock.patch.object(builder.sys, 'platform', 'darwin'), mock.patch.object(builder.ctypes, 'CDLL', return_value=lib):
                self.assertIs(builder.acl_safe(7), want)


if __name__ == '__main__':
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SafariResources)
    names = sorted(test.id().split('.')[-1] for test in suite)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print('SAFARI_RESOURCE_RESULTS:' + json.dumps({'names': names, 'run': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors), 'skipped': len(result.skipped)}))
    raise SystemExit(0 if result.wasSuccessful() else 1)
