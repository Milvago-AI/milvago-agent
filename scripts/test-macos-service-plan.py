#!/usr/bin/env python3
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import plistlib
import subprocess
import sys
import unittest

PATH = Path(__file__).with_name('macos-service-plan.py')
spec = importlib.util.spec_from_file_location('service_plan', PATH)
plan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plan)


class ServicePlanTests(unittest.TestCase):
    def value(self, **changes):
        return {'schema': 1, 'edition': 'community', 'release': '9.99.1',
                'team_id': 'AAAAAAAAAA', 'service_uid': 601, 'service_gid': 602, **changes}

    def raw(self, **changes):
        return json.dumps(self.value(**changes)).encode()

    def rendered(self, **changes):
        return plan.render(self.raw(**changes))

    def job(self, **changes):
        return plistlib.loads(self.rendered(**changes)['job']['xml'].encode())

    def test_community_fixed_identity(self):
        job = self.job()
        self.assertEqual(job['Label'], 'ai.milvago.community.agent')
        self.assertEqual((job['UserName'], job['GroupName']), ('root', 'wheel'))

    def test_commercial_fixed_identity(self):
        job = self.job(edition='commercial')
        self.assertEqual(job['Label'], 'ai.milvago.commercial.agent')
        self.assertEqual((job['UserName'], job['GroupName']), ('root', 'wheel'))

    def test_arguments_bind_the_fresh_service_role_and_numeric_ids(self):
        for edition, binary in [('community', 'milvago-browser-agent'), ('commercial', 'milvago-commercial-bridge')]:
            root = '/Library/Application Support/Milvago/' + edition
            self.assertEqual(self.job(edition=edition)['ProgramArguments'], [root + '/bin/' + binary, 'launch-macos-service', '601', '602'])

    def test_code_verifier_is_required_beside_the_agent(self):
        for edition, binary in [('community', 'milvago-browser-agent'), ('commercial', 'milvago-commercial-bridge')]:
            root = '/Library/Application Support/Milvago/' + edition + '/bin/'
            self.assertEqual(self.rendered(edition=edition)['required_signed_executables'],
                             [root + binary, root + 'milvago-code-verifier'])

    def test_all_mach_names_match_the_runtime(self):
        for edition in ('community', 'commercial'):
            stem = 'AAAAAAAAAA.ai.milvago.' + edition
            expected = {'ai.milvago.' + edition + '.review-rendezvous': True,
                        stem + '.flow-rendezvous': True, stem + '.flow-auth': True,
                        stem + '.browser.requests': True,
                        stem + '.installation-health': True}
            self.assertEqual(self.job(edition=edition)['MachServices'], expected)

    def test_socket_uses_launch_activate_socket_channel(self):
        for edition, channel in [('community', 'browser'), ('commercial', 'commercial')]:
            self.assertEqual(self.job(edition=edition)['Sockets'], {channel: {
                'SockType': 'stream', 'SockPassive': True,
                'SockPathName': '/Library/Application Support/Milvago/' + edition + '/service/agent/' + channel + '.sock',
                'SockPathOwner': 601, 'SockPathGroup': 602, 'SockPathMode': 438}})

    def test_no_global_limits_or_environment_injection(self):
        job = self.job()
        for key in ('HardResourceLimits', 'SoftResourceLimits', 'EnvironmentVariables', 'Program', 'RootDirectory', 'WorkingDirectory'):
            self.assertNotIn(key, job)
        self.assertEqual(job['Umask'], 63)

    def test_intentional_stop_is_not_an_automatic_retry(self):
        job = self.job()
        self.assertEqual(job['KeepAlive'], {'SuccessfulExit': False})
        self.assertEqual(job['ThrottleInterval'], 30)
        self.assertIs(job['RunAtLoad'], True)

    def test_standard_streams_are_fixed(self):
        job = self.job()
        for key in ('StandardInPath', 'StandardOutPath', 'StandardErrorPath'):
            self.assertEqual(job[key], '/dev/null')

    def test_maintenance_uses_root_and_the_fixed_edition_executable(self):
        for edition, binary in [('community', 'milvago-browser-agent'), ('commercial', 'milvago-commercial-bridge')]:
            value = self.rendered(edition=edition)['maintenance_job']
            job = plistlib.loads(value['xml'].encode())
            self.assertEqual(job['ProgramArguments'], ['/Library/Application Support/Milvago/' + edition + '/bin/' + binary, 'maintain-macos-tls'])
            self.assertEqual((job['UserName'], job['GroupName']), ('root', 'wheel'))
            self.assertEqual((value['uid'], value['gid'], value['mode']), (0, 0, 0o644))
            self.assertEqual(value['path'], '/Library/LaunchDaemons/' + job['Label'] + '.plist')

    def test_maintenance_is_periodic_without_shared_channels_or_global_limits(self):
        job = plistlib.loads(self.rendered()['maintenance_job']['xml'].encode())
        self.assertEqual((job['StartInterval'], job['ThrottleInterval']), (60, 60))
        self.assertIs(job['RunAtLoad'], True)
        for key in ('WatchPaths', 'KeepAlive', 'Sockets', 'MachServices', 'HardResourceLimits', 'SoftResourceLimits', 'EnvironmentVariables', 'Program', 'RootDirectory'):
            self.assertNotIn(key, job)
        for key in ('StandardInPath', 'StandardOutPath', 'StandardErrorPath'):
            self.assertEqual(job[key], '/dev/null')
        self.assertEqual(job['WorkingDirectory'], '/')

    def test_coordinator_is_an_independent_root_role_with_three_closed_mach_channels(self):
        for edition, binary in [('community', 'milvago-browser-agent'), ('commercial', 'milvago-commercial-bridge')]:
            value = self.rendered(edition=edition)['coordinator_job']
            job = plistlib.loads(value['xml'].encode())
            self.assertEqual(job['Label'], 'ai.milvago.' + edition + '.network-lifecycle')
            self.assertEqual(value['path'], '/Library/LaunchDaemons/' + job['Label'] + '.plist')
            self.assertEqual((value['uid'], value['gid'], value['mode']), (0, 0, 0o644))
            self.assertEqual((job['UserName'], job['GroupName'], job['Umask'], job['WorkingDirectory']), ('root', 'wheel', 63, '/'))
            self.assertEqual(job['ProgramArguments'], ['/Library/Application Support/Milvago/' + edition + '/bin/' + binary, 'coordinate-macos-network'])
            group = 'AAAAAAAAAA.ai.milvago.' + edition
            self.assertEqual(job['MachServices'], {group + '.network-lifecycle': True, group + '.network-readiness': True, group + '.host-discovery': True})
            self.assertEqual(job['KeepAlive'], {'SuccessfulExit': False})
            for key in ('Sockets', 'StartInterval', 'EnvironmentVariables', 'SoftResourceLimits', 'HardResourceLimits'):
                self.assertNotIn(key, job)

    def test_verify_refuses_missing_or_modified_coordinator_without_reinterpreting_legacy_jobs(self):
        original = self.rendered()
        for mutation in ('missing', 'owner', 'path', 'channels', 'arguments'):
            value = copy.deepcopy(original)
            if mutation == 'missing':
                del value['coordinator_job']
            elif mutation == 'owner':
                value['coordinator_job']['uid'] = 601
            elif mutation == 'path':
                value['coordinator_job']['path'] = '/tmp/foreign.plist'
            else:
                job = plistlib.loads(value['coordinator_job']['xml'].encode())
                if mutation == 'channels':
                    job['MachServices'] = {'foreign.network-readiness': True}
                else:
                    job['ProgramArguments'].append('foreign')
                value['coordinator_job']['xml'] = plistlib.dumps(job).decode()
            self.assertEqual(value['job'], original['job'])
            self.assertEqual(value['maintenance_job'], original['maintenance_job'])
            with self.assertRaises(ValueError):
                plan.verify(self.raw(), plan.canonical(value))

    def test_policy_inlet_is_root_owned_service_write_only_and_separately_prepared(self):
        value = self.rendered()
        self.assertEqual(value['tls_policy_inlet'], {'path': '/Library/Application Support/Milvago/community/tls-policy.request.json', 'uid': 0, 'gid': 602, 'mode': 0o620, 'limit': 2097152, 'creation': 'prepare-macos-tls-maintenance'})
        self.assertNotIn(value['tls_policy_inlet']['path'], [row['path'] for row in value['empty_files']])

    def test_plan_does_not_claim_installation_or_authentication(self):
        value = self.rendered()
        self.assertEqual(value['kind'], 'unverified_macos_service_plan')
        for key in ('installable', 'signatures_verified', 'account_os_verified', 'installed_state_verified'):
            self.assertIs(value[key], False)
        self.assertIn('reserved_release_and_frozen_signed_artifacts', value['external_requirements'])
        self.assertIn('genuine_enrolled_store_anchor_runtime_pins_and_tls_material', value['external_requirements'])

    def test_plist_has_root_only_write_permissions(self):
        value = self.rendered()['job']
        self.assertEqual((value['path'], value['uid'], value['gid'], value['mode']),
                         ('/Library/LaunchDaemons/ai.milvago.community.agent.plist', 0, 0, 0o644))
        self.assertTrue(value['xml'].startswith('<?xml version="1.0" encoding="UTF-8"?>'))

    def test_each_flow_slot_has_distinct_protected_parents(self):
        directories = {row['path']: row for row in self.rendered()['directories']}
        self.assertEqual(len(directories), 41)
        for index in range(16):
            root = '/Library/Application Support/Milvago/community/service/flow-service/slot-' + str(index)
            self.assertEqual(directories[root], {'path': root, 'uid': 0, 'gid': 0, 'mode': 0o755})
            self.assertEqual(directories[root + '/scratch'], {'path': root + '/scratch', 'uid': 601, 'gid': 602, 'mode': 0o700})

    def test_empty_leases_have_exact_owners_and_no_state_secret(self):
        values = self.rendered()['empty_files']
        self.assertEqual(len(values), 17)
        self.assertEqual(len({row['path'] for row in values}), 17)
        for row in values:
            self.assertEqual((row['uid'], row['gid'], row['mode'], row['bytes']), (601, 602, 0o600, 0))
            self.assertTrue(row['path'].endswith(('/service.lock', '/run/review.lock')))
        self.assertNotIn('state.key', plan.canonical(self.rendered()).decode())

    def test_state_store_is_private(self):
        document = self.rendered()
        self.assertFalse(any(row['path'].endswith('/state') for row in document['directories']))
        row = document['service_state_handoff']
        self.assertEqual((row['uid'], row['gid'], row['mode']), (601, 602, 0o700))
        self.assertEqual(row['creation'], 'exclusive_fresh_store_handoff')

    def test_root_registration_is_separate_from_the_service_store(self):
        directories = {row['path']: row for row in self.rendered()['directories']}
        for suffix in ('installation', 'installation/registration'):
            row = directories['/Library/Application Support/Milvago/community/' + suffix]
            self.assertEqual((row['uid'], row['gid'], row['mode']), (0, 0, 0o700))

    def test_editions_have_disjoint_atomic_service_resources(self):
        for edition in ('community', 'commercial'):
            self.assertEqual(self.rendered(edition=edition)['legacy_shared_paths_not_adopted'],
                             ['/Library/Application Support/Milvago/run/agent'])
            resources = self.rendered(edition=edition)['service_resources']
            self.assertEqual(resources['creation'], 'prepare-macos-service-layout')
            self.assertEqual(resources['publication'], 'single_exclusive_directory_rename')
            self.assertEqual(resources['path'], '/Library/Application Support/Milvago/' + edition + '/service')

    def test_no_review_socket_is_declared_to_launchd(self):
        self.assertNotIn('review.sock', json.dumps(self.job()))
        self.assertIn('per_user_review_layout_and_launch_agent', self.rendered()['external_requirements'])

    def test_input_hash_binds_version_account_and_team(self):
        initial = self.rendered()['input_sha256']
        self.assertEqual(initial, hashlib.sha256(plan.canonical(self.value())).hexdigest())
        for changes in ({'release': '9.99.2'}, {'service_uid': 603}, {'service_gid': 603}, {'team_id': 'BBBBBBBBBB'}, {'edition': 'commercial'}):
            self.assertNotEqual(initial, self.rendered(**changes)['input_sha256'])

    def test_render_is_deterministic_across_input_spacing(self):
        self.assertEqual(self.rendered(), plan.render(plan.canonical(self.value())))

    def test_verify_requires_complete_canonical_bytes(self):
        expected = plan.canonical(self.rendered())
        self.assertIsNone(plan.verify(self.raw(), expected))
        for invalid in (expected + b'\n', b'', b'{}', expected[:-1], bytearray(expected)):
            with self.assertRaises((ValueError, TypeError)):
                plan.verify(self.raw(), invalid)

    def test_verify_refuses_changed_plist_permissions_or_arguments(self):
        xml = self.rendered()['job']['xml']
        for key, value in [('mode', 0o666), ('uid', 601),
                           ('xml', xml.replace('launch-macos-service', 'service')),
                           ('xml', xml.replace('<string>601</string>', '<string>603</string>')),
                           ('xml', xml.replace('<string>602</string>', '<string>603</string>'))]:
            candidate = self.rendered(); candidate['job'][key] = value
            self.assertNotEqual(candidate, self.rendered())
            with self.assertRaises(ValueError):
                plan.verify(self.raw(), plan.canonical(candidate))

    def test_verify_refuses_changed_claims_or_layout(self):
        for mutate in (lambda v: v.update(installable=True), lambda v: v['directories'].pop(),
                       lambda v: v['empty_files'][0].update(mode=0o666), lambda v: v.update(extra=True)):
            value = self.rendered(); mutate(value)
            with self.assertRaises(ValueError):
                plan.verify(self.raw(), plan.canonical(value))

    def test_unknown_fields_cannot_supply_paths_or_accounts(self):
        for key in ('path', 'binary', 'account', 'environment', 'arguments'):
            with self.assertRaises(ValueError):
                plan.render(self.raw(**{key: '/tmp/foreign'}))

    def test_duplicate_keys_are_refused(self):
        for extra in (b'"schema":1,', b'"edition":"commercial",', b'"service_uid":0,'):
            with self.assertRaises(ValueError):
                plan.render(b'{' + extra + self.raw()[1:])

    def test_uid_rejects_root_boolean_float_string_and_overflow(self):
        for value in (0, -1, True, False, 601.0, '601', None, [], {}, 2**31, 2**64):
            with self.assertRaises(ValueError):
                plan.render(self.raw(service_uid=value))

    def test_gid_rejects_root_boolean_and_invalid_ranges(self):
        for value in (0, -1, True, 602.0, '602', None, 2**31):
            with self.assertRaises(ValueError):
                plan.render(self.raw(service_gid=value))

    def test_schema_and_edition_are_closed(self):
        for changes in ({'schema': True}, {'schema': 2}, {'edition': 'enterprise'}, {'edition': 'Community'}, {'edition': '../community'}, {'edition': []}):
            with self.assertRaises(ValueError):
                plan.render(self.raw(**changes))

    def test_release_is_canonical_and_bounded(self):
        for value in ('', '01.2.3', '1.2', '1.2.3.4', '1.2.3-beta', '1000000000.2.3', '65536.1.0', '1.65536.0', '1.0.65536', '1.2.3\n', '1/2/3', True, []):
            with self.assertRaises(ValueError):
                plan.render(self.raw(release=value))
        self.assertEqual(self.rendered(release='0.0.0')['release'], '0.0.0')
        self.assertEqual(self.rendered(release='65535.65535.65535')['release'], '65535.65535.65535')

    def test_team_refuses_markup_paths_unicode_and_wrong_types(self):
        for value in ('', 'aaaaaaaaaa', 'AAAAAAAAAAA', 'AAAA<AAAAA', '../AAAAAAA', 'ＡAAAAAAAAA', 'AAAAAAAAA\n', True, []):
            with self.assertRaises(ValueError):
                plan.render(self.raw(team_id=value))

    def test_malformed_deep_and_oversized_inputs_are_refused(self):
        for raw in (b'', b'null', b'[]', b'{', b'\xff', b' ' * 8193, b'[' * 1100 + b']' * 1100, b'{"schema":NaN}'):
            with self.assertRaises((ValueError, UnicodeError, RecursionError)):
                plan.render(raw)

    def test_cli_outputs_only_the_plan_and_refuses_invalid_input(self):
        good = subprocess.run([sys.executable, '-I', '-B', str(PATH)], input=self.raw(), capture_output=True)
        self.assertEqual(good.returncode, 0)
        self.assertEqual(good.stderr, b'')
        plan.verify(self.raw(), good.stdout)
        bad = subprocess.run([sys.executable, '-I', '-B', str(PATH)], input=b'X' * 8193, capture_output=True)
        self.assertEqual(bad.returncode, 2)
        self.assertEqual(bad.stdout, b'')
        self.assertEqual(bad.stderr, b'macOS service requirements refused\n')

    def test_returned_mutation_does_not_change_future_plans(self):
        first = self.rendered(); original = copy.deepcopy(first)
        first['directories'][0]['path'] = '/tmp/foreign'
        first['external_requirements'].clear()
        self.assertEqual(self.rendered(), original)


if __name__ == '__main__':
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ServicePlanTests)
    names = sorted(test._testMethodName for test in suite)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print('MACOS_SERVICE_PLAN_RESULTS:' + json.dumps({'run': result.testsRun, 'names': names,
          'failures': len(result.failures), 'errors': len(result.errors), 'skipped': len(result.skipped)}), file=sys.stderr, flush=True)
    raise SystemExit(not result.wasSuccessful())
