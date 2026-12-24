#!/usr/bin/env python3
"""Verify MDM comparisons with synthetic profiles and a mocked Apple toolchain."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import plistlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).with_name('check-macos-mdm-targets.py')
spec = importlib.util.spec_from_file_location('targets', SCRIPT)
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)
TEAM = 'ABCDEF1234'
SERVICES = [{'enabled': True, 'domains': ['one.test']}, {'enabled': False, 'domains': ['two.test']}]


class ManagedTargets(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.args = argparse.Namespace(app=self.root / 'App.app', edition='community', team_id=TEAM,
                                       version='1.2.3', allow_unattended_removal=False,
                                       network_profile=self.root / 'network', safari_declaration=self.root / 'safari')
        self.network = checks.mdm.encode(checks.mdm.network_profile('community', TEAM))
        self.args.network_profile.write_bytes(self.network)
        self.args.safari_declaration.write_text(json.dumps(checks.safari.declaration('community', TEAM, SERVICES),
                                                          indent=2) + '\n')

    def test_exact_profiles_select_three_targets_without_claiming_delivery(self):
        with patch.object(checks, 'signed_bundle', return_value=['arm64']) as verify:
            result = checks.targets(self.args, SERVICES)
        self.assertFalse(result['mdm_delivery_verified'])
        self.assertEqual(verify.call_count, 3)
        self.assertEqual(set(result['signed_targets']), {'ai.milvago.community',
            'ai.milvago.community.safari-extension', 'ai.milvago.community.network-proxy'})

    def test_mixed_edition_or_changed_policy_never_reaches_signature_check(self):
        with patch.object(checks, 'signed_bundle') as verify:
            for profile in (checks.mdm.network_profile('commercial', TEAM),
                            checks.mdm.network_profile('community', TEAM, True),
                            checks.mdm.network_profile('community', '1234567890')):
                self.args.network_profile.write_bytes(checks.mdm.encode(profile))
                with self.assertRaises(ValueError):
                    checks.targets(self.args, SERVICES)
            self.args.network_profile.write_bytes(self.network)
            with self.assertRaises(ValueError):
                checks.targets(self.args, [])
            verify.assert_not_called()

    def test_profile_aliases_refused(self):
        file = self.args.network_profile
        saved = self.root / 'original'
        file.rename(saved)
        file.symlink_to(saved)
        with self.assertRaises(ValueError):
            checks.compare(file, self.network)
        file.unlink()
        import os
        os.link(saved, file)
        with self.assertRaises(ValueError):
            checks.compare(file, self.network)

    def test_unavailable_extension_architecture_refused(self):
        with patch.object(checks, 'signed_bundle', side_effect=[['arm64', 'x86_64'], ['arm64'], ['arm64', 'x86_64']]):
            with self.assertRaisesRegex(ValueError, 'architecture'):
                checks.targets(self.args, SERVICES)

    def test_both_signed_slices_and_boolean_types_are_checked(self):
        contents = self.args.app / 'Contents'
        (contents / 'MacOS').mkdir(parents=True)
        (contents / 'MacOS/image').write_bytes(b'fixture')
        identifier = 'ai.milvago.community'
        info = dict(CFBundleIdentifier=identifier, CFBundleExecutable='image',
                    CFBundleVersion='1.2.3', CFBundleShortVersionString='1.2.3')
        (contents / 'Info.plist').write_bytes(plistlib.dumps(info))
        expected = {'com.apple.security.app-sandbox': True}
        rights = plistlib.dumps(expected)
        args = (self.args.app, TEAM, '1.2.3', identifier, 'image', expected)
        with patch.object(checks, 'apple', side_effect=[b'', b'arm64 x86_64', rights, rights]) as apple:
            self.assertEqual(checks.signed_bundle(*args), ['arm64', 'x86_64'])
            self.assertIn('--all-architectures', apple.call_args_list[0].args)
            self.assertIn('-R=' + checks.requirement(TEAM, identifier), apple.call_args_list[0].args)
            self.assertIn('x86_64', apple.call_args_list[3].args)
        for value in [False, 1]:
            other = plistlib.dumps({'com.apple.security.app-sandbox': value})
            with patch.object(checks, 'apple', side_effect=[b'', b'arm64 x86_64', rights, other]):
                with self.assertRaisesRegex(ValueError, 'entitlements'):
                    checks.signed_bundle(*args)
        with patch.object(checks, 'apple', side_effect=subprocess.CalledProcessError(1, 'codesign')):
            with self.assertRaises(subprocess.CalledProcessError):
                checks.signed_bundle(*args)

    def test_profiles_and_earlier_bundles_must_survive_all_three_checks(self):
        real = checks.signed_bundle
        calls = []
        app = self.args.app / 'Contents'
        image = app / 'MacOS/milvago-safari-app'
        info = app / 'Info.plist'

        def verify(path, team, version, name, executable, rights, *tracking):
            contents = path / 'Contents'
            (contents / 'MacOS').mkdir(parents=True, exist_ok=True)
            (contents / 'MacOS' / executable).write_bytes(b'fixture')
            (contents / 'Info.plist').write_bytes(plistlib.dumps(dict(CFBundleIdentifier=name,
                CFBundleExecutable=executable, CFBundleVersion=version, CFBundleShortVersionString=version)))
            calls.append(name)
            if name.endswith('.network-proxy') and change:
                change()
            with patch.object(checks, 'apple', side_effect=[b'', b'arm64', plistlib.dumps(rights)]):
                return real(path, team, version, name, executable, rights, *tracking)

        with patch.object(checks, 'signed_bundle', verify):
            change = None
            self.assertEqual(len(checks.targets(self.args, SERVICES)['signed_targets']), 3)
            for path in (self.args.network_profile, self.args.safari_declaration, image, info):
                for replacement in (True, False):
                    original = path.read_bytes()
                    def change():
                        if replacement:
                            other = self.root / 'copy'
                            other.write_bytes(original)
                            other.replace(path)
                        else:
                            path.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
                    calls.clear()
                    with self.subTest(path=path.name, replacement=replacement):
                        with self.assertRaisesRegex(ValueError, 'changed'):
                            checks.targets(self.args, SERVICES)
                        self.assertEqual(len(calls), 3)
                    path.write_bytes(original)

    def test_metadata_must_survive_apple_checks(self):
        folder = self.args.app / 'Contents'
        (folder / 'MacOS').mkdir(parents=True)
        (folder / 'MacOS/image').write_bytes(b'fixture')
        info = folder / 'Info.plist'
        ident = 'ai.milvago.community'
        info.write_bytes(plistlib.dumps(dict(CFBundleIdentifier=ident, CFBundleExecutable='image',
                                            CFBundleVersion='1.2.3', CFBundleShortVersionString='1.2.3')))
        def verify(*args):
            if '--verify' in args:
                info.write_bytes(b'changed')
                return b''
            return b'arm64' if '-archs' in args else plistlib.dumps({})
        with patch.object(checks, 'apple', verify), self.assertRaisesRegex(ValueError, 'changed'):
            checks.signed_bundle(self.args.app, TEAM, '1.2.3', ident, 'image', {})

    def test_held_inputs_close_on_success_refusal_and_tool_error(self):
        for mode in ('success', 'refusal', 'tool'):
            streams = []
            def compare():
                with checks.stable_inputs() as hold:
                    for path in (self.args.network_profile, self.args.safari_declaration):
                        stream, _ = hold(path)
                        self.assertFalse(stream.closed)
                        streams.append(stream)
                    if mode == 'refusal':
                        self.args.network_profile.write_bytes(self.network + b' ')
                    if mode == 'tool':
                        raise subprocess.TimeoutExpired('fixture', 1)
            with self.subTest(mode=mode):
                if mode == 'success':
                    compare()
                else:
                    with self.assertRaises(ValueError if mode == 'refusal' else subprocess.TimeoutExpired):
                        compare()
                self.assertEqual(len(streams), 2)
                self.assertTrue(all(stream.closed for stream in streams))
                self.args.network_profile.write_bytes(self.network)

    def test_over_limit_input_declined(self):
        with self.assertRaises(ValueError):
            checks.safari.load_settings(io.BytesIO(b'{"config":{"services":[]}}' + b' ' * (4 * 1024 * 1024)))


if __name__ == '__main__':
    unittest.main()
