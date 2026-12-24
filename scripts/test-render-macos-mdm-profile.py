#!/usr/bin/env python3
"""Assert the actual emitted MDM authority and CLI refusal boundaries."""
import sys
if not sys.flags.isolated:
    raise SystemExit('Use isolated Python (-I) inside the qualification sandbox')
import importlib.util
from pathlib import Path
import plistlib
import subprocess
import unittest
import uuid

SCRIPT = Path(__file__).with_name('render-macos-mdm-profile.py')
spec = importlib.util.spec_from_file_location('mdm', SCRIPT)
mdm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mdm)
TEAM = 'ABCDEF1234'


class NetworkProfileTests(unittest.TestCase):
    def cli(self, *args):
        return subprocess.run([sys.executable, '-I', '-B', str(SCRIPT), *args],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=10, env={'PATH': '/usr/bin:/bin', 'HOME': '/scratch/home', 'TMPDIR': '/scratch/tmp'})

    def test_unattended_removal_requires_the_full_option(self):
        result = self.cli('--edition', 'commercial', '--team-id', TEAM, '--allow')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b'')

    def test_cli_emits_one_device_profile_for_only_the_selected_provider(self):
        for edition in ('community', 'commercial'):
            with self.subTest(edition=edition):
                result = self.cli('--edition', edition, '--team-id', TEAM)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, b'')
                profile = plistlib.loads(result.stdout)
                self.assertEqual(profile['PayloadType'], 'Configuration')
                self.assertEqual(profile['PayloadVersion'], 1)
                self.assertEqual(profile['PayloadScope'], 'System')
                self.assertIs(profile['PayloadRemovalDisallowed'], False)
                self.assertEqual(len(profile['PayloadContent']), 1)
                payload = profile['PayloadContent'][0]
                self.assertEqual(payload['PayloadType'], 'com.apple.system-extension-policy')
                self.assertEqual(payload['AllowedSystemExtensions'], {TEAM: ['ai.milvago.' + edition + '.network-proxy']})
                self.assertEqual(set(payload), {'PayloadType', 'PayloadVersion', 'PayloadIdentifier',
                                                'PayloadUUID', 'PayloadDisplayName', 'AllowedSystemExtensions'})

    def test_unattended_removal_is_opt_in_and_scoped_to_the_same_provider(self):
        for edition in ('community', 'commercial'):
            ordinary = mdm.network_profile(edition, TEAM)['PayloadContent'][0]
            self.assertNotIn('RemovableSystemExtensions', ordinary)
            result = self.cli('--edition', edition, '--team-id', TEAM, '--allow-unattended-removal')
            self.assertEqual(result.returncode, 0, result.stderr)
            payload = plistlib.loads(result.stdout)['PayloadContent'][0]
            self.assertEqual(payload['RemovableSystemExtensions'], payload['AllowedSystemExtensions'])
            self.assertEqual(set(payload) - set(ordinary), {'RemovableSystemExtensions'})

    def test_identity_is_stable_across_regeneration_and_removal_policy_changes(self):
        first = mdm.network_profile('community', TEAM)
        again = mdm.network_profile('community', TEAM, True)
        for before, after in ((first, again), (first['PayloadContent'][0], again['PayloadContent'][0])):
            self.assertEqual(before['PayloadUUID'], after['PayloadUUID'])
            self.assertEqual(before['PayloadIdentifier'], after['PayloadIdentifier'])
            self.assertEqual(uuid.UUID(before['PayloadUUID']).version, 5)

    def test_teams_editions_profile_and_payload_have_distinct_identities(self):
        identifiers, uuids = [], []
        for edition in ('community', 'commercial'):
            for team in (TEAM, '1234ABCDEF'):
                profile = mdm.network_profile(edition, team)
                for value in (profile, profile['PayloadContent'][0]):
                    identifiers.append(value['PayloadIdentifier'])
                    uuids.append(value['PayloadUUID'])
        self.assertEqual(len(set(identifiers)), 8)
        self.assertEqual(len(set(uuids)), 8)

    def test_team_ids_refuse_wildcards_injection_unicode_and_non_strings(self):
        for value in ('', '*', 'abcdef1234', 'ABCDEF123', 'ABCDEF12345', 'ABCDEF1234\n',
                      ' ABCDEF1234', 'ABCDEF1234 ', 'ＡBCDEF1234', 'ABCDE1234"', [], {}, None, True, b'ABCDEF1234'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                mdm.network_profile('community', value)

    def test_invalid_editions_and_non_boolean_removal_cannot_produce_a_profile(self):
        for edition in ('', '../community', 'COMMUNITY', 'community\n', '*', None, [], True):
            with self.subTest(edition=edition), self.assertRaises(ValueError):
                mdm.network_profile(edition, TEAM)
        for value in ('true', 1, 0, None, [], {}):
            with self.subTest(removal=value), self.assertRaises(ValueError):
                mdm.network_profile('community', TEAM, value)

    def test_invalid_cli_has_no_partial_profile_on_stdout(self):
        for args in ([], ['--edition', 'community', '--team-id', '*'],
                     ['--edition', 'community', '--team-id', TEAM, '--bundle-id', '*'],
                     ['--edition', 'other', '--team-id', TEAM]):
            with self.subTest(args=args):
                result = self.cli(*args)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b'')


if __name__ == '__main__':
    unittest.main(verbosity=2)
