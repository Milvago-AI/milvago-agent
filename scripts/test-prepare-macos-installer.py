"""Synthetic package project checks; no native signature or Installer execution."""
import sys
if not sys.flags.isolated:
    raise SystemExit('Use isolated Python')
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import shutil
import stat
import struct
import tempfile
import unittest
from unittest import mock
import xml.etree.ElementTree as ET

spec = importlib.util.spec_from_file_location('installer_project', Path(__file__).with_name('prepare-macos-installer.py'))
assembly = importlib.util.module_from_spec(spec)
spec.loader.exec_module(assembly)


class InstallerProject(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=os.environ['INSTALLER_FIXTURE_WORK'])
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.edition = os.environ['INSTALLER_EDITION']
        self.release = '9.99.1'
        self.output = self.base / 'output'
        self.output.mkdir(mode=0o700)
        self.sources = [self.base / 'arm', self.base / 'intel']
        self.names = assembly.packet.layout(self.edition)
        for target, root in zip(assembly.TARGETS, self.sources):
            root.mkdir(mode=0o700)
            cpu = 0x100000c if target == assembly.TARGETS[0] else 0x1000007
            for index, name in enumerate(self.names):
                path = root / name
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                # mkdir(parents=True) may use the process umask for ancestors.
                for parent in path.parents:
                    if parent == root:
                        break
                    parent.chmod(0o700)
                data = ('fixture-%d' % index).encode()
                if index in assembly.EXECUTABLES:
                    data = b'\xcf\xfa\xed\xfe' + struct.pack('<I', cpu) + bytes(56)
                if index in assembly.PLISTS:
                    suffix = dict(zip(assembly.PLISTS, ('.review', '', '.safari-extension', '.network-proxy')))[index]
                    data = plistlib.dumps({'CFBundleIdentifier': 'ai.milvago.' + self.edition + suffix,
                        'CFBundleVersion': self.release, 'CFBundleShortVersionString': self.release,
                        'MilvagoSourceFreezeSHA256': '11' * 32})
                path.write_bytes(data)
                path.chmod(0o600)

    def prepare(self, **overrides):
        values = dict(arm=str(self.sources[0]), intel=str(self.sources[1]), edition=self.edition,
                      release=self.release, output_parent=str(self.output))
        values.update(overrides)
        return assembly.prepare(**values)

    def test_both_architectures_have_exact_payload_bytes_and_modes(self):
        path, recipe = self.prepare()
        expected = set()
        for source, target in zip(self.sources, assembly.TARGETS):
            root = Path(path) / 'Root' / 'Milvago Installer' / self.edition / self.release / target
            self.assertEqual({p.name for p in root.iterdir()}, {self.names[0], 'Payload'})
            self.assertEqual((root / self.names[0]).read_bytes(), (source / self.names[0]).read_bytes())
            self.assertEqual(stat.S_IMODE((root / self.names[0]).stat().st_mode), 0o755)
            payload = root / 'Payload'
            self.assertEqual(len(list(payload.rglob("*"))), 33 + len(self.names))
            for index, name in enumerate(self.names):
                relative = assembly.destination(index, name)
                expected.add(relative)
                self.assertEqual((payload / relative).read_bytes(), (source / name).read_bytes())
            self.assertEqual({str(p.relative_to(payload)) for p in payload.rglob('*') if p.is_file()}, expected)
            for entry in payload.rglob('*'):
                self.assertEqual(stat.S_IMODE(entry.stat().st_mode), 0o700 if entry.is_dir() else 0o600)
        for key in ('signature_verified', 'source_provenance_verified', 'installable', 'native_qualified'):
            self.assertIs(recipe[key], False)

    def test_distinct_stapled_tickets_are_required_and_bounded_before_output(self):
        app = 'Milvago ' + ('Community' if self.edition == 'community' else 'Enterprise') + '.app/Contents/CodeResources'
        self.assertEqual(self.names[6], 'Milvago Review.app/Contents/CodeResources')
        self.assertEqual(self.names[-1], app)
        for name in [self.names[6], self.names[-1]]:
            path = self.sources[0] / name; saved = path.read_bytes()
            for data in [None, b'', b'x' * (2 * 1024 * 1024 + 1)]:
                if data is None: path.unlink()
                else: path.write_bytes(data); path.chmod(0o600)
                with self.assertRaises((OSError, ValueError)): self.prepare()
                self.assertEqual(list(self.output.iterdir()), [])
                path.write_bytes(saved); path.chmod(0o600)

    def test_installer_recipe_preserves_private_bits_and_disables_bundle_relocation(self):
        path, recipe = self.prepare()
        self.assertEqual(plistlib.loads((Path(path) / 'Components.plist').read_bytes()), [])
        self.assertEqual(recipe['commands'][0][recipe['commands'][0].index('--ownership') + 1], 'recommended')
        command = recipe['commands'][0]
        self.assertEqual(command[command.index('--root') + 1], 'Root/Milvago Installer')
        self.assertEqual(command[command.index('--install-location') + 1], '/Library/Application Support/Milvago Installer')
        self.assertFalse(any('--sign' in command for command in recipe['commands']))
        tree = ET.fromstring((Path(path) / 'Distribution.xml').read_bytes())
        self.assertEqual(tree.find('domains').attrib, {'enable_anywhere': 'false', 'enable_currentUserHome': 'false', 'enable_localSystem': 'true'})
        self.assertEqual(tree.find('volume-check/allowed-os-versions/os-version').attrib, {'min': '15.0'})
        self.assertFalse((Path(path) / 'Scripts/postinstall').exists())
        self.assertEqual(stat.S_IMODE((Path(path) / 'Scripts/preinstall').stat().st_mode), 0o755)

    def test_packet_format_remains_interoperable(self):
        import uuid
        operation = '12345678-1234-4234-8234-123456789abc'
        with tempfile.TemporaryFile() as stream:
            assembly.packet.pack(str(self.sources[0]), self.edition, operation, stream.fileno())
            stream.seek(0)
            raw = stream.read()
        contents = [(self.sources[0] / name).read_bytes() for name in self.names]
        expected = struct.pack('>8s16sII', b'MLVRLS02', uuid.UUID(operation).bytes, len(contents), 0)
        expected += b''.join(struct.pack('>Q32s', len(data), hashlib.sha256(data).digest()) for data in contents)
        self.assertEqual(raw, expected + b''.join(contents))

    def test_update_reads_the_installed_payload_in_wire_order(self):
        project, _ = self.prepare()
        operation = '12345678-1234-4234-8234-123456789abc'
        for source, target in zip(self.sources, assembly.TARGETS):
            payload = Path(project) / 'Root/Milvago Installer' / self.edition / self.release / target / 'Payload'
            with tempfile.TemporaryFile() as flat, tempfile.TemporaryFile() as packaged:
                assembly.packet.pack(source, self.edition, operation, flat.fileno())
                assembly.packet.pack(payload, self.edition, operation, packaged.fileno(), installer_payload=True)
                flat.seek(0)
                packaged.seek(0)
                self.assertEqual(packaged.read(), flat.read())
            (payload / 'unexpected').touch()
            with tempfile.TemporaryFile() as out, self.assertRaises(ValueError):
                assembly.packet.pack(payload, self.edition, operation, out.fileno(), installer_payload=True)

    def test_packet_rejects_detached_directory_after_header(self):
        original = assembly.packet.write_all
        changed = False
        def replace(fd, data):
            nonlocal changed
            if not changed:
                changed = True
                source = self.sources[0] / 'Milvago Review.app'
                moved = self.base / 'detached'
                source.rename(moved)
                shutil.copytree(moved, source)
            original(fd, data)
        with tempfile.TemporaryFile() as stream, mock.patch.object(assembly.packet, 'write_all', replace):
            with self.assertRaises(ValueError):
                assembly.packet.pack(str(self.sources[0]), self.edition, '12345678-1234-4234-8234-123456789abc', stream.fileno())

    def test_foreign_inventory_rejected_before_output(self):
        (self.sources[0] / 'extra').write_bytes(b'foreign')
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_symlink_and_hardlink_inputs_rejected(self):
        path = self.sources[0] / self.names[0]
        data = path.read_bytes()
        path.unlink()
        path.symlink_to(self.sources[1] / self.names[0])
        with self.assertRaises((OSError, ValueError)):
            self.prepare()
        path.unlink()
        path.write_bytes(data)
        path.chmod(0o600)
        os.link(path, self.base / 'alias')
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_architecture_mismatch_rejected_before_output(self):
        with self.assertRaises(ValueError):
            self.prepare(intel=str(self.sources[0]))
        self.assertEqual(list(self.output.iterdir()), [])

    def test_cross_architecture_source_declarations_must_agree(self):
        for index in (2, assembly.SEAL + 1):
            path = self.sources[1] / self.names[index]
            value = plistlib.loads(path.read_bytes())
            value['MilvagoSourceFreezeSHA256'] = '22' * 32
            path.write_bytes(plistlib.dumps(value))
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_release_edition_and_structured_wrong_type_are_rejected(self):
        for change in ({'release': '../escape'}, {'edition': 'unknown'}, {'release': {'image': 'fixture'}}, {'release': '09.1.0'}, {'release': '65536.0.0'}, {'release': '9.99.2'}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.prepare(**change)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_preexisting_output_is_never_overwritten(self):
        path, _ = self.prepare()
        record = Path(path) / 'BUILD-UNSIGNED.json'
        original = (record.stat().st_ino, record.read_bytes())
        with self.assertRaises(FileExistsError):
            self.prepare()
        self.assertEqual((record.stat().st_ino, record.read_bytes()), original)

    def test_changed_source_during_copy_cannot_complete(self):
        original = assembly.packet.Candidate.copy
        changed = False
        def copy(candidate, index, fd):
            nonlocal changed
            original(candidate, index, fd)
            if not changed:
                changed = True
                (self.sources[0] / self.names[0]).write_bytes(b'changed')
        with mock.patch.object(assembly.packet.Candidate, 'copy', copy), self.assertRaises(ValueError):
            self.prepare()
        self.assertFalse(any(self.output.rglob('BUILD-UNSIGNED.json')))

    def test_replaced_output_cannot_be_declared_complete(self):
        original = assembly.create_file
        changed = False
        def create(root, relative, producer, mode=0o600):
            nonlocal changed
            identity = original(root, relative, producer, mode)
            if not changed:
                changed = True
                path = self.output / ('installer-project-' + self.edition + '-' + self.release) / relative
                data = path.read_bytes()
                path.unlink()
                path.write_bytes(data)
                path.chmod(mode)
            return identity
        with mock.patch.object(assembly, 'create_file', create), self.assertRaises(ValueError):
            self.prepare()

    def test_output_parent_must_be_private_and_not_symlinked(self):
        self.output.chmod(0o755)
        with self.assertRaises(ValueError):
            self.prepare()
        self.output.chmod(0o700)
        alias = self.base / 'output-alias'
        alias.symlink_to(self.output)
        with self.assertRaises((ValueError, OSError)):
            self.prepare(output_parent=str(alias))
        self.assertEqual(list(self.output.iterdir()), [])


if __name__ == '__main__':
    unittest.main(verbosity=2)
