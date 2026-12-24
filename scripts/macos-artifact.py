"""Bounded unsigned Mach-O inspection, not signature or source attestation."""
import struct
import importlib.util
from pathlib import Path


def _inspect_executable(raw, target, expected_info, resources, observation_kind, with_info=False, entry_validator=None):
    require = resources.require
    require(type(raw) is bytes and 32 < len(raw) <= 128 * 1024 * 1024)
    require(target in ('aarch64-apple-darwin', 'x86_64-apple-darwin'))
    cpu = 0x100000c if target.startswith('aarch64') else 0x1000007
    magic, actual, _, kind, count, size, _, _ = struct.unpack_from('<8I', raw)
    require(magic == 0xfeedfacf and actual == cpu and kind == 2 and 1 <= count <= 256 and count * 8 <= size <= 65536 and size + 32 <= len(raw))
    cursor, info, main, platform, imports, dylinker = 32, [], [], 0, [], 0
    ranges, instructions = [], []
    supported = {0x19, 0x2, 0xb, 0xe, 0x1b, 0x32, 0x2a, 0x80000028, 0x26, 0x29,
                 0x80000022, 0x80000033, 0x80000034, 0xc, 0x80000018, 0x8000001f, 0x80000023, 0x2e}
    for _ in range(count):
        require(cursor + 8 <= 32 + size)
        command, length = struct.unpack_from('<2I', raw, cursor)
        require(length >= 8 and length % 8 == 0 and cursor + length <= 32 + size)
        require(command in supported)
        if command == 0x19:
            require(length >= 72)
            entries = struct.unpack_from('<I', raw, cursor + 64)[0]
            require(entries <= 128 and length == 72 + entries * 80)
            parent = raw[cursor + 8:cursor + 24]
            fileoff, filesize = struct.unpack_from('<2Q', raw, cursor + 40)
            protection = struct.unpack_from('<I', raw, cursor + 60)[0]
            require(fileoff + filesize <= len(raw))
            for index in range(entries):
                start = cursor + 72 + index * 80
                name, segment, _, amount, offset = struct.unpack_from('<16s16sQQI', raw, start)
                flags = struct.unpack_from('<I', raw, start + 64)[0]
                require(segment == parent)
                if amount and flags & 0xff not in (1, 0xc, 0x12):
                    require(32 + size <= offset and fileoff <= offset and offset + amount <= fileoff + filesize)
                    require(all(offset + amount <= begin or end <= offset for begin, end in ranges))
                    ranges.append((offset, offset + amount))
                    if parent == b'__TEXT' + b'\0' * 10 and name == b'__text' + b'\0' * 10 and protection & 4 and flags & 0x80000000:
                        instructions.append((offset, offset + amount))
                if name == b'__info_plist' + b'\0' * 4:
                    require(parent == b'__TEXT' + b'\0' * 10 and flags == 0 and 0 < amount <= 16384
                            and fileoff <= offset and offset + amount <= fileoff + filesize)
                    info.append(raw[offset:offset + amount])
        elif command == 0x80000028:
            require(length == 24)
            entry, _ = struct.unpack_from('<2Q', raw, cursor + 8)
            require(32 + size <= entry < len(raw))
            main.append(entry)
        elif command == 0x32:
            require(length >= 24)
            os_type, minimum, sdk, tools = struct.unpack_from('<4I', raw, cursor + 8)
            require(os_type == 1 and minimum == 0xf0000 and sdk == 0x1a0500 and length == 24 + tools * 8)
            platform += 1
        elif command in (0xc, 0x80000018, 0x8000001f, 0x80000023):
            require(length >= 24)
            offset = struct.unpack_from('<I', raw, cursor + 8)[0]
            require(24 <= offset < length)
            encoded = raw[cursor + offset:cursor + length]
            require(b'\0' in encoded)
            name = encoded.split(b'\0', 1)[0].decode('ascii')
            require(name.startswith(('/System/Library/Frameworks/', '/usr/lib/')) and all(part not in ('', '.', '..') for part in name.split('/')[1:]))
            imports.append(name)
        elif command == 0xe:
            require(length >= 16)
            offset = struct.unpack_from('<I', raw, cursor + 8)[0]
            require(12 <= offset < length and b'\0' in raw[cursor + offset:cursor + length])
            require(raw[cursor + offset:cursor + length].split(b'\0', 1)[0] == b'/usr/lib/dyld')
            dylinker += 1
        cursor += length
    require(cursor == 32 + size and len(info) == 1 and len(main) == 1 and platform == 1 and imports and dylinker == 1)
    if entry_validator is None:
        require(any(begin <= main[0] < end for begin, end in instructions))
    else:
        entry_validator(raw,target,main[0],require)
    resources.plist_data(info[0], {}, expected_info)
    facts = {'kind': observation_kind, 'target': target, 'bytes': len(raw), 'sha256': resources.sha(raw),
            'metadata': expected_info, 'signed': False, 'source_to_signed_artifact_verified': False}
    return (facts, info[0]) if with_info else facts


def inspect_agent(raw, target, expected_info, resources):
    return _inspect_executable(raw, target, expected_info, resources, 'unsigned-agent-macho')


def inspect_verifier(raw, target, expected_info, resources):
    resources.require(expected_info.get('CFBundleExecutable') == 'milvago-code-verifier'
        and expected_info.get('CFBundleName') == 'Milvago Code Verifier'
        and expected_info.get('CFBundlePackageType') == 'TOOL'
        and expected_info.get('CFBundleIdentifier') in ('ai.milvago.community.code-verifier', 'ai.milvago.commercial.code-verifier'))
    return _inspect_executable(raw, target, expected_info, resources, 'unsigned-code-verifier-macho')


def _review(raw, target, expected_info, resources):
    resources.require(expected_info.get('CFBundleExecutable') == 'milvago-macos-review'
        and expected_info.get('CFBundleName') == 'Milvago Review' and expected_info.get('CFBundlePackageType') == 'APPL'
        and expected_info.get('CFBundleIdentifier') in ('ai.milvago.community.review','ai.milvago.commercial.review'))
    return _inspect_executable(raw,target,expected_info,resources,'unsigned-review-macho',with_info=True)


def inspect_review(raw, target, expected_info, resources):
    return _review(raw,target,expected_info,resources)[0]


def review_bundle_info(raw, target, expected_info, resources):
    # The bundle carries the byte-exact embedded Info rather than a separately
    # serialized equivalent, so the two representations cannot drift.
    return _review(raw,target,expected_info,resources)[1]


def _provider(raw,target,expected_info,resources):
    resources.require(expected_info.get('CFBundleExecutable')=='milvago-network-proxy'
        and expected_info.get('CFBundleName')=='Milvago'and expected_info.get('CFBundlePackageType')=='SYSX'
        and expected_info.get('CFBundleIdentifier')in('ai.milvago.community.network-proxy','ai.milvago.commercial.network-proxy'))
    return _inspect_executable(raw,target,expected_info,resources,'unsigned-network-provider-macho',with_info=True)


def inspect_provider(raw,target,expected_info,resources):
    return _provider(raw,target,expected_info,resources)[0]


def provider_bundle_info(raw,target,expected_info,resources):
    return _provider(raw,target,expected_info,resources)[1]


def _application(raw,target,expected_info,resources):
    resources.require(expected_info.get('CFBundleExecutable')=='milvago-safari-app'
        and expected_info.get('CFBundleName')=='Milvago Browser'and expected_info.get('CFBundlePackageType')=='APPL'
        and expected_info.get('CFBundleIdentifier')in('ai.milvago.community','ai.milvago.commercial'))
    return _inspect_executable(raw,target,expected_info,resources,'unsigned-containing-app-macho',with_info=True)


def inspect_application(raw,target,expected_info,resources):
    return _application(raw,target,expected_info,resources)[0]


def application_bundle_info(raw,target,expected_info,resources):
    return _application(raw,target,expected_info,resources)[1]


def application_agent_pin_frame(edition,team,release,source,target,agent,resources):
    require=resources.require
    require(edition in ('community','commercial')and type(team)is str and len(team)==10
        and all('A'<=v<='Z'or'0'<=v<='9'for v in team))
    resources.version(release);resources.digest(source);require(source!='0'*64)
    require(len(release.encode('ascii'))<=23 and target in ('aarch64-apple-darwin','x86_64-apple-darwin')
        and type(agent)is str and len(agent)==40 and agent!='0'*40 and all(v in'0123456789abcdef'for v in agent))
    value=bytearray(128);value[:8]=b'MLVRPIN1';struct.pack_into('>III',value,8,1,0 if edition=='community'else 1,0x100000c if target.startswith('aarch64')else 0x1000007)
    value[24:34]=team.encode('ascii');value[36:36+len(release)]=release.encode('ascii');value[60:92]=bytes.fromhex(source);value[92:112]=bytes.fromhex(agent)
    return bytes(value)


def application_expected_pins(expected_info,team,target,source,pins,resources):
    require=resources.require;require(type(pins)is bytes and len(pins)==128)
    identifier=expected_info.get('CFBundleIdentifier');require(identifier in ('ai.milvago.community','ai.milvago.commercial'))
    edition=identifier.rsplit('.',1)[1];release=expected_info.get('CFBundleVersion')
    require(expected_info.get('CFBundleIdentifier')=='ai.milvago.'+str(edition)
        and release==expected_info.get('CFBundleShortVersionString'))
    expected=application_agent_pin_frame(edition,team,release,source,target,pins[92:112].hex(),resources)
    require(expected==pins);return expected


def inspect_application_pins(raw,target,expected_info,team,source,expected_pins,resources):
    application_expected_pins(expected_info,team,target,source,expected_pins,resources)
    facts=_application(raw,target,expected_info,resources)[0]
    require=resources.require;cursor=32;found=[]
    for _ in range(struct.unpack_from('<I',raw,16)[0]):
        command,length=struct.unpack_from('<II',raw,cursor)
        if command==0x19:
            parent=raw[cursor+8:cursor+24];maximum,initial=struct.unpack_from('<II',raw,cursor+56)
            address,vm_size,offset,size=struct.unpack_from('<QQQQ',raw,cursor+24)
            segment_flags=struct.unpack_from('<I',raw,cursor+68)[0]
            for index in range(struct.unpack_from('<I',raw,cursor+64)[0]):
                start=cursor+72+index*80
                if raw[start:start+16]!=b'__mlv_rpins'+b'\0'*5:continue
                section_address,amount,section_offset=struct.unpack_from('<QQI',raw,start+32)
                flags=struct.unpack_from('<I',raw,start+64)[0]
                require(parent==b'__TEXT'+b'\0'*10 and maximum==initial==5 and flags==0 and segment_flags==0 and amount==128)
                require(0<size<=vm_size and address+vm_size<1<<64 and offset+size<=len(raw)
                    and address<=section_address and section_address+amount<=address+vm_size)
                require(offset<=section_offset and section_offset+amount<=offset+size
                    and section_address-address==section_offset-offset and section_offset<=len(raw)and amount<=len(raw)-section_offset)
                found.append(raw[section_offset:section_offset+amount])
        cursor+=length
    require(found==[expected_pins])
    return {**facts,'compiled_root_agent_pins_sha256':resources.sha(found[0]),'root_agent_pin_authenticated':False,
        'needs_authenticated_root_agent_pin':True,'installable':False}


def _safari(raw,target,expected_info,resources):
    resources.require(expected_info.get('CFBundleExecutable')=='milvago-safari-extension'
        and expected_info.get('CFBundlePackageType')=='XPC!'
        and expected_info.get('CFBundleIdentifier')in('ai.milvago.community.safari-extension','ai.milvago.commercial.safari-extension')
        and expected_info.get('NSExtension')=={'NSExtensionPointIdentifier':'com.apple.Safari.web-extension','NSExtensionPrincipalClass':'MLVSafariRequestHandler'})
    spec=importlib.util.spec_from_file_location('safari_entry_profile',Path(__file__).with_name('macos-safari-artifact.py'))
    entry=importlib.util.module_from_spec(spec);spec.loader.exec_module(entry)
    return _inspect_executable(raw,target,expected_info,resources,'unsigned-safari-appex-macho',with_info=True,entry_validator=entry.inspect_entry)


def inspect_safari(raw,target,expected_info,resources):
    return _safari(raw,target,expected_info,resources)[0]


def safari_bundle_info(raw,target,expected_info,resources):
    return _safari(raw,target,expected_info,resources)[1]


def safari_expected_pins(expected_info,team,raw,resources):
    require=resources.require
    require(type(raw)is bytes and 0<len(raw)<=16384 and type(team)is str and len(team)==10
        and all('A'<=c<='Z'or'0'<=c<='9'for c in team))
    value=resources.json_data(raw,16384)
    resources.exact(value,('schema','edition','release','team_id','agent_cdhashes'))
    require(type(value['schema'])is int and value['schema']==1 and value['edition']in('community','commercial')
        and value['team_id']==team and value['release']==expected_info.get('CFBundleVersion')==expected_info.get('CFBundleShortVersionString')
        and expected_info.get('CFBundleIdentifier')=='ai.milvago.'+value['edition']+'.safari-extension')
    require(type(value['release'])is str)
    resources.version(value['release'])
    hashes=value['agent_cdhashes'];require(type(hashes)is list and 1<=len(hashes)<=4)
    require(all(type(h)is str and len(h)==40 and h!='0'*40 and all(c in'0123456789abcdef'for c in h)for h in hashes))
    require(hashes==sorted(set(hashes))and resources.canonical(value)==raw)
    return value


def inspect_safari_pins(raw,target,expected_info,team,expected_pins,resources):
    safari_expected_pins(expected_info,team,expected_pins,resources)
    facts=_safari(raw,target,expected_info,resources)[0]
    require=resources.require;cursor=32;found=[]
    for _ in range(struct.unpack_from('<I',raw,16)[0]):
        command,length=struct.unpack_from('<II',raw,cursor)
        if command==0x19:
            parent=raw[cursor+8:cursor+24];protection=struct.unpack_from('<I',raw,cursor+60)[0]
            segment_address,_,segment_offset,segment_bytes=struct.unpack_from('<QQQQ',raw,cursor+24)
            for index in range(struct.unpack_from('<I',raw,cursor+64)[0]):
                start=cursor+72+index*80
                if raw[start:start+16]!=b'__mlv_spins'+b'\0'*5:continue
                address,amount,offset=struct.unpack_from('<QQI',raw,start+32)
                flags=struct.unpack_from('<I',raw,start+64)[0]
                require(parent==b'__TEXT'+b'\0'*10 and protection==5 and flags==0 and 0<amount<=16384)
                require(segment_offset<=offset and offset+amount<=segment_offset+segment_bytes
                    and address-segment_address==offset-segment_offset)
                require(offset<=len(raw)and amount<=len(raw)-offset)
                found.append(raw[offset:offset+amount])
        cursor+=length
    require(len(found)==1 and found[0]==expected_pins)
    return {**facts,'compiled_agent_pins_sha256':resources.sha(found[0]),'agent_pins_authenticated':False,
        'needs_authenticated_agent_pins':True,'installable':False}
