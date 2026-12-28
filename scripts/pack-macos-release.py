#!/usr/bin/env python3
"""Stream a closed candidate tree. This tool grants no signing or install authority."""
import argparse
import hashlib
import os
from pathlib import Path
import stat
import struct
import sys
import uuid

MAGIC = b'MLVRLS02'
MAX_FILE = 128 * 1024 * 1024
MAX_TOTAL = 5 * MAX_FILE + 4 * 1024 * 1024 + 65536
LANGUAGES = ('en', 'fr', 'es', 'pt-BR')
ASSETS = (
    'manifest.json', 'safari-entry.js', 'safari-background.js', 'safari-transport.js',
    'safari-policy.js', 'safari-documents.js', 'safari-capture.js', 'restored-values.js',
    'restored-view.js', 'capture.js', 'safari-control.js', 'safari-control-background.js',
    'safari-page-guard.js', 'detection-runtime.js',
    'detection.js', 'detection-factory.js', 'broker.js', 'policy.js', 'model-access.js',
    'model-rules.js', 'adapters.js', 'safari-popup.html', 'safari-popup.js',
    'safari-popup-status.js', 'popup.css', 'brand.css', 'appearance.js', 'blocked.html',
    'blocked.js', 'milvago-symbol-256.png', 'milvago-logo-horizontal-inverse.svg',
    'milvago-logo-horizontal-mono-black.svg', 'Inter-latin.woff2', 'Inter-OFL.txt',
)
# Every position after the Safari resources follows from their number.
FILES = 32 + len(ASSETS)


def layout(edition):
    app = 'Milvago ' + ('Community' if edition == 'community' else 'Enterprise') + '.app/Contents/'
    safari = app + 'PlugIns/Milvago Safari.appex/Contents/'
    provider = app + 'Library/SystemExtensions/ai.milvago.' + edition + '.network-proxy.systemextension/Contents/'
    review = 'Milvago Review.app/Contents/'
    names = ['milvago-browser-agent' if edition == 'community' else 'milvago-commercial-bridge', 'milvago-code-verifier']
    names += [review + n for n in ('Info.plist', 'MacOS/milvago-macos-review', 'MacOS/milvago-code-verifier', '_CodeSignature/CodeResources', 'CodeResources')]
    names += [app + n for n in ('Info.plist', 'MacOS/milvago-safari-app', 'embedded.provisionprofile', '_CodeSignature/CodeResources')]
    names += [app + 'Resources/' + lang + '.lproj/' + name for lang in LANGUAGES for name in ('Localizable.strings', 'InfoPlist.strings')]
    names += [safari + 'Info.plist', safari + 'MacOS/milvago-safari-extension']
    names += [safari + 'Resources/' + name for name in ASSETS]
    names += [safari + '_CodeSignature/CodeResources', provider + 'Info.plist', provider + 'MacOS/milvago-network-proxy', provider + 'Resources/milvago-agent-pins.json']
    names += [provider + 'Resources/' + lang + '.lproj/InfoPlist.strings' for lang in LANGUAGES]
    names += [provider + 'embedded.provisionprofile', provider + '_CodeSignature/CodeResources']
    names += [app + 'CodeResources']
    if len(names) != FILES or len(set(names)) != FILES:
        raise ValueError('layout')
    return names


def installer_destination(index, name):
    if index < 2:
        return 'binary-source/' + name
    if index < 7:
        return 'review-source/' + name
    return 'application-source/' + name


def stamp(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid,
            value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def write_all(fd, data):
    view = memoryview(data)
    while view:
        size = os.write(fd, view)
        if size <= 0:
            raise ValueError('output')
        view = view[size:]


class Candidate:
    """Retained private candidate bytes; this is not a signing observation."""
    def __init__(self, source, edition, *, installer_payload=False):
        if edition not in ('community', 'commercial'):
            raise ValueError('edition')
        if not os.fspath(source):
            raise ValueError('empty source directory')
        self.source = source
        self.names = layout(edition)
        if installer_payload:
            self.names = [installer_destination(index, name) for index, name in enumerate(self.names)]
        self.descriptors = []
        self.directories = {}
        self.links = []
        self.files = []
        self.expected = {'': set()}
        for name in self.names:
            parts = name.split('/')
            for i, part in enumerate(parts):
                self.expected.setdefault('/'.join(parts[:i]), set()).add(part)
                if i + 1 < len(parts):
                    self.expected.setdefault('/'.join(parts[:i + 1]), set())

    def keep(self, fd):
        self.descriptors.append(fd)
        return fd

    def __enter__(self):
        try:
            current = self.keep(os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC))
            for component in Path(os.path.abspath(self.source)).parts[1:]:
                if component in ('', '.', '..'):
                    raise ValueError('source')
                child = self.keep(os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=current))
                self.links.append((current, component, child, stamp(os.fstat(child))[:5]))
                current = child
            self.directories[''] = current
            for path in sorted((p for p in self.expected if p), key=lambda p: (p.count('/'), p)):
                parent, _, name = path.rpartition('/')
                fd = self.keep(os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self.directories[parent]))
                self.directories[path] = fd
                self.links.append((self.directories[parent], name, fd, stamp(os.fstat(fd))[:5]))
            self.check_directories()
            total = 0
            for name in self.names:
                parent, _, leaf = name.rpartition('/')
                fd = self.keep(os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=self.directories[parent]))
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600 or not 0 < info.st_size <= MAX_FILE:
                    raise ValueError('file')
                total += info.st_size
                if total > MAX_TOTAL:
                    raise ValueError('size')
                digest = self.digest(fd, info.st_size)
                record = (fd, info, digest, self.directories[parent], leaf)
                self.check_file(record)
                self.files.append(record)
            self.check()
            return self
        except BaseException:
            self.close()
            raise

    @staticmethod
    def digest(fd, size):
        digest = hashlib.sha256()
        offset = 0
        while offset < size:
            chunk = os.pread(fd, min(65536, size - offset), offset)
            if not chunk:
                raise ValueError('short read')
            digest.update(chunk)
            offset += len(chunk)
        if os.pread(fd, 1, offset):
            raise ValueError('file changed')
        return digest.digest()

    @staticmethod
    def check_file(record):
        fd, info, _, parent, name = record
        if stamp(os.fstat(fd)) != stamp(info) or stamp(os.stat(name, dir_fd=parent, follow_symlinks=False)) != stamp(info):
            raise ValueError('file changed')

    def check_directories(self):
        for parent, name, fd, original in self.links:
            if stamp(os.fstat(fd))[:5] != original or stamp(os.stat(name, dir_fd=parent, follow_symlinks=False))[:5] != original:
                raise ValueError('source changed')
        for path, fd in self.directories.items():
            info = os.fstat(fd)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise ValueError('directory')
            seen = set()
            with os.scandir(fd) as entries:
                for entry in entries:
                    if entry.name not in self.expected[path] or entry.name in seen:
                        raise ValueError('inventory')
                    seen.add(entry.name)
            if seen != self.expected[path]:
                raise ValueError('inventory')

    def check(self):
        self.check_directories()
        for record in self.files:
            self.check_file(record)

    def copy(self, index, output):
        record = self.files[index]
        self.check_file(record)
        fd, info, expected_hash, _, _ = record
        digest = hashlib.sha256()
        offset = 0
        while offset < info.st_size:
            chunk = os.pread(fd, min(65536, info.st_size - offset), offset)
            if not chunk:
                raise ValueError('short read')
            digest.update(chunk)
            write_all(output, chunk)
            offset += len(chunk)
        if digest.digest() != expected_hash or os.pread(fd, 1, offset):
            raise ValueError('file changed')
        self.check_file(record)

    def close(self):
        failed = False
        for fd in reversed(self.descriptors):
            try:
                os.close(fd)
            except OSError:
                failed = True
        self.descriptors.clear()
        if failed:
            raise ValueError('close')

    def __exit__(self, kind, value, traceback):
        try:
            if kind is None:
                self.check()
        finally:
            self.close()


def pack(source, edition, operation, output, *, installer_payload=False):
    identifier = uuid.UUID(operation)
    if str(identifier) != operation or identifier.int in (0, (1 << 128) - 1) or os.isatty(output):
        raise ValueError('request')
    with Candidate(source, edition, installer_payload=installer_payload) as candidate:
        write_all(output, struct.pack('>8s16sII', MAGIC, identifier.bytes, FILES, 0) + b''.join(struct.pack('>Q32s', info.st_size, digest) for _, info, digest, _, _ in candidate.files))
        for index in range(FILES):
            candidate.copy(index, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument('--source', help='closed flat release tree')
    inputs.add_argument('--installer-payload', help='Payload directory of the installed candidate package')
    parser.add_argument('--edition', required=True, choices=('community', 'commercial'))
    parser.add_argument('--operation', required=True)
    args = parser.parse_args()
    if not sys.flags.isolated:
        parser.error('use isolated Python (-I)')
    try:
        packaged = args.installer_payload is not None
        pack(args.installer_payload if packaged else args.source, args.edition, args.operation,
             sys.stdout.fileno(), installer_payload=packaged)
        return 0
    except (OSError, ValueError):
        print('release transfer refused', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
