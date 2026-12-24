"""Inspect synthetic unsigned link fixtures; never validate an installed Agent."""
import sys
if not sys.flags.isolated:
    raise SystemExit('Use Python isolated mode (-I)')
import argparse
import json
import os
import re
import stat
import struct
import xml.etree.ElementTree as ET


def require(value):
    if not value:
        raise ValueError('invalid synthetic Agent metadata fixture')


def read_at(fd, size, offset):
    require(0 <= size <= 16384 and offset >= 0)
    data = os.pread(fd, size, offset)
    require(len(data) == size)
    return data


def section(path, cpu):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 32 <= before.st_size <= 128 * 1024 * 1024)
        magic, actual, _, kind, count, size, _, _ = struct.unpack('<8I', read_at(fd, 32, 0))
        require(magic == 0xfeedfacf and actual == cpu and kind == 2 and 1 <= count <= 256 and count * 8 <= size <= 16384 and size + 32 <= before.st_size)
        commands = read_at(fd, size, 32)
        cursor, sections = 0, []
        for _ in range(count):
            require(cursor + 8 <= size)
            command, length = struct.unpack_from('<2I', commands, cursor)
            require(8 <= length and length % 8 == 0 and cursor + length <= size and command != 0x1d)
            if command == 0x19:
                require(length >= 72)
                entries = struct.unpack_from('<I', commands, cursor + 64)[0]
                require(entries <= 128 and length == 72 + entries * 80)
                for index in range(entries):
                    start = cursor + 72 + index * 80
                    name, segment, address, length_bytes, offset = struct.unpack_from('<16s16sQQI', commands, start)
                    if name.rstrip(b'\0') == b'__info_plist':
                        require(segment.rstrip(b'\0') == b'__TEXT' and 0 < length_bytes <= 16384 and offset >= 32 + size and offset + length_bytes <= before.st_size)
                        sections.append(read_at(fd, length_bytes, offset))
            cursor += length
        require(cursor == size and len(sections) <= 1)
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        require(tuple(getattr(before, field) for field in fields) == tuple(getattr(os.fstat(fd), field) for field in fields))
        return sections[0] if sections else None
    finally:
        os.close(fd)


def plist(raw):
    require(b'<!DOCTYPE' not in raw.upper() and b'<!ENTITY' not in raw.upper())
    root = ET.fromstring(raw)
    require(root.tag == 'plist' and root.attrib == {'version': '1.0'} and len(root) == 1)
    node = root[0]
    require(node.tag == 'dict' and not node.attrib and len(node) == 16)
    values = {}
    for index in range(0, 16, 2):
        key, value = node[index:index + 2]
        require(key.tag == 'key' and not key.attrib and not len(key) and key.text and key.text not in values)
        require(value.tag == 'string' and not value.attrib and not len(value) and value.text)
        values[key.text] = value.text
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('primary', 'other', 'executable', 'edition', 'source', 'cpu'):
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--role', choices=('agent','code-verifier'), default='agent')
    args = parser.parse_args()
    require(args.edition in ('community', 'commercial') and args.cpu in ('arm64', 'x86_64'))
    require(args.source == 'absent' or re.fullmatch('[0-9a-f]{64}', args.source))
    require(args.role != 'code-verifier' or args.executable == 'milvago-code-verifier')
    cpu = 0x100000c if args.cpu == 'arm64' else 0x1000007
    primary = section(args.primary, cpu)
    require(section(args.other, cpu) is None)
    if args.source == 'absent':
        require(primary is None)
    else:
        require(primary is not None)
        require(plist(primary) == {'CFBundleIdentifier': 'ai.milvago.' + args.edition + '.' + args.role,
            'CFBundleExecutable': args.executable, 'CFBundleName': 'Milvago Code Verifier' if args.role == 'code-verifier' else 'Milvago Agent', 'CFBundlePackageType': 'TOOL',
            'CFBundleShortVersionString': '9.99.1', 'CFBundleVersion': '9.99.1', 'MilvagoEdition': args.edition,
            'MilvagoSourceFreezeSHA256': args.source})
    print('AGENT_INFO_FIXTURE:' + json.dumps({'edition': args.edition, 'role': args.role, 'cpu': args.cpu, 'source': args.source,
        'primary_section': primary is not None, 'other_section': False, 'signed': False, 'executed': False}))


if __name__ == '__main__':
    main()
