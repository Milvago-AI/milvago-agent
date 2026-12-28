"""Execute only inside the bounded offline inspector-test sandbox."""
import copy
import json
import os
import subprocess
import sys

assert sys.flags.isolated and len(sys.argv) == 2 and sys.argv[1] in ('community', 'commercial')
assert os.geteuid() != 0
edition = sys.argv[1]
binary = 'milvago-browser-agent' if edition == 'community' else 'milvago-commercial-bridge'
provider_name = 'ai.milvago.' + edition + '.network-proxy.systemextension'
env = {'PATH': '/usr/bin:/bin', 'HOME': '/scratch/home', 'TMPDIR': '/scratch/tmp'}


def part(size, value):
    return {'bytes': size, 'sha256': f'{value:02x}' * 32}


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


pins = encode({'schema': 1, 'edition': edition, 'release': '9.99.1', 'team_id': 'AAAAAAAAAA',
               'agent': {'cdhashes': ['15' * 20, '16' * 20]}}).decode()
provider = {'artifact': '/signed/' + provider_name, 'executable': part(4096, 37),
            'info': part(128, 38), 'pins': part(len(pins), 39), 'agent_pins': pins,
            'provisioning_profile': part(128, 40), 'resource_seal': part(128, 41),
            'locales': [part(128, n) for n in range(42, 46)]}
provider['build_input'] = {key: copy.deepcopy(provider[key]) for key in ('info', 'pins', 'provisioning_profile', 'locales')}
provider['build_input'].update(artifact='/unsigned/' + provider_name, executable=part(2048, 117))
request = {'schema': 1, 'role': 'runtime-signing-request', 'edition': edition,
           'team_id': 'AAAAAAAAAA', 'release': '9.99.1', 'source_sha256': '11' * 32,
           'architecture': 'aarch64-apple-darwin', 'expires_at': '2099-12-31T23:59:59Z',
           'agents': [{'architecture': target, 'artifact': '/signed/' + arch + '/' + binary,
                       'executable': part(size, n), 'build_input': {
                           'artifact': '/unsigned/' + arch + '/' + binary, 'executable': part(2048, n + 80)}}
                      for target, arch, size, n in [('aarch64-apple-darwin', 'arm', 4096, 31),
                                                   ('x86_64-apple-darwin', 'intel', 8192, 32)]],
           'verifier': {'artifact': '/signed/milvago-code-verifier', 'executable': part(4096, 33),
                        'build_input': {'artifact': '/unsigned/milvago-code-verifier', 'executable': part(2048, 113)}},
           'review': {'artifact': '/signed/Milvago Review.app', 'review': part(8192, 34),
                      'verifier': part(4096, 33), 'info': part(128, 35), 'resource_seal': part(128, 36),
                      'build_input': {'artifact': '/unsigned/Milvago Review.app', 'review': part(4096, 114),
                                      'verifier': part(2048, 113), 'info': part(128, 35)}},
           'provider': provider}
raw = encode(request)
cases = [(raw, 'native_macos_required')]
intel = copy.deepcopy(request)
intel['architecture'] = 'x86_64-apple-darwin'
cases.append((encode(intel), 'native_macos_required'))
changes = [
    (('observations',), {'verified': True}), (('private_key',), 'runtime-request-private-marker'),
    (('schema',), True), (('team_id',), {'image': 'runtime-request-private-marker'}),
    (('verifier', 'build_input'), None), (('agents',), [request['agents'][0]]),
    (('agents', 1, 'architecture'), 'aarch64-apple-darwin'), (('agents', 0, 'binary'), binary),
    (('agents', 1, 'build_input', 'executable', 'bytes'), 8192),
    (('verifier', 'build_input', 'executable', 'bytes'), 4096),
    (('review', 'verifier', 'sha256'), '99' * 32),
    (('review', 'build_input', 'info', 'sha256'), '99' * 32),
    (('provider', 'build_input', 'provisioning_profile', 'sha256'), '99' * 32),
    (('provider', 'locales'), []), (('source_sha256',), 'FF' * 32),
    (('expires_at',), '2100-02-29T00:00:00Z'),
]
for path, replacement in changes:
    changed = copy.deepcopy(request)
    at = changed
    for key in path[:-1]:
        at = at[key]
    at[path[-1]] = replacement
    cases.append((encode(changed), 'invalid_expected_identity'))
cases.extend([(raw.replace(b'"schema":1', b'"schema":1,"schema":1', 1), 'invalid_expected_identity'),
              (b'\xff', 'invalid_expected_identity'), (b' ' * 16385, 'invalid_expected_identity'),
              (raw + b'x', 'invalid_expected_identity')])
assert len(cases) == 22

display = 'Community' if edition == 'community' else 'Enterprise'
app_provider = {key: copy.deepcopy(value) for key, value in provider.items() if key not in ('artifact', 'build_input')}
unsigned_provider = {key: copy.deepcopy(value) for key, value in provider['build_input'].items() if key != 'artifact'}
resources = [part(128, n) for n in (*range(54, 82), *range(94, 100))]
locales = [part(128, n) for n in range(86, 94)]
safari_pins = encode({'schema': 1, 'edition': edition, 'release': '9.99.1', 'team_id': 'AAAAAAAAAA',
                      'agent_cdhashes': ['15' * 20, '16' * 20]}).decode()
def root_frame(target, pin):
    frame = bytearray(128)
    frame[:8] = b'MLVRPIN1'
    for offset, value in [(8, 1), (12, 0 if edition == 'community' else 1),
                          (16, 0x100000c if target.startswith('aarch64') else 0x1000007)]:
        frame[offset:offset + 4] = value.to_bytes(4, 'big')
    frame[24:34] = b'AAAAAAAAAA'
    frame[36:42] = b'9.99.1'
    frame[60:92] = bytes.fromhex('11' * 32)
    frame[92:112] = bytes([pin]) * 20
    return frame.hex()


application = {'schema': 1, 'role': 'application-bundle', 'edition': edition, 'team_id': 'AAAAAAAAAA',
               'release': '9.99.1', 'source_sha256': '11' * 32, 'architectures': ['aarch64-apple-darwin'],
               'artifact': '/signed/Milvago ' + display + '.app', 'executable': part(32768, 82),
               'info': part(128, 83), 'provisioning_profile': part(128, 84), 'resource_seal': part(128, 85),
               'locales': locales, 'provider': app_provider, 'root_agent_pins': root_frame('aarch64', 21),
               'safari': {'executable': part(16384, 51), 'info': part(128, 52), 'resource_seal': part(128, 53),
                          'resources': resources, 'agent_pins': safari_pins},
               'build_input': {'artifact': '/unsigned/Milvago ' + display + '.app', 'executable': part(16384, 182),
                               'info': part(128, 83), 'provisioning_profile': part(128, 84), 'locales': locales,
                               'provider': unsigned_provider,
                               'safari': {'executable': part(8192, 151), 'info': part(128, 52), 'resources': resources}}}
complete = {'schema': 2, 'role': 'application-runtime-signing-request',
            'runtime': copy.deepcopy(request), 'application': application}
application_cases = [(encode(complete), 'native_macos_required')]
intel_complete = copy.deepcopy(complete)
intel_complete['runtime']['architecture'] = 'x86_64-apple-darwin'
intel_complete['application']['architectures'] = ['x86_64-apple-darwin']
intel_complete['application']['root_agent_pins'] = root_frame('x86_64', 22)
application_cases.append((encode(intel_complete), 'native_macos_required'))
for path, replacement, reason in [
    (('observations',), {'verified': True}, 'invalid_expected_identity'),
    (('schema',), True, 'invalid_expected_identity'),
    (('application', 'team_id'), 'BBBBBBBBBB', 'signed_metadata_refused'),
    (('application', 'build_input'), None, 'invalid_expected_identity'),
    (('application', 'executable', 'bytes'), {'image': 'runtime-request-private-marker'}, 'invalid_expected_identity'),
]:
    changed = copy.deepcopy(complete)
    at = changed
    for key in path[:-1]:
        at = at[key]
    at[path[-1]] = replacement
    if path == ('application', 'team_id'):
        f = bytearray.fromhex(changed['application']['root_agent_pins'])
        f[24:34] = b'BBBBBBBBBB'
        changed['application']['root_agent_pins'] = f.hex()
    application_cases.append((encode(changed), reason))
complete_raw = encode(complete)
assert len(complete_raw) <= 16384
application_cases.append((b'{"schema":2,' + complete_raw[1:], 'invalid_expected_identity'))
assert len(application_cases) == 8
for index, (data, reason) in enumerate(cases + application_cases):
    result = subprocess.run(['/scratch/target/debug/milvago-macos-artifact-identity'], input=data,
                            env=env, capture_output=True, timeout=5)
    assert result.returncode == 2 and not result.stderr and len(result.stdout) <= 1024
    assert b'runtime-request-private-marker' not in result.stdout
    assert json.loads(result.stdout) == {'status': 'needs_validation', 'reason': reason,
                                         'signing_authorized': False, 'source_provenance_verified': False,
                                         'installable': False}, index
print('RUNTIME_RELEASE_CLI_CHECK:' + json.dumps({'cases': len(cases), 'native_positive': False,
                                               'signing_authorized': False}))
print('APPLICATION_RUNTIME_RELEASE_CLI_CHECK:' + json.dumps({'cases': len(application_cases), 'native_positive': False,
                                                           'signing_authorized': False}))

# Exercise the real dispatcher and process boundary. Valid captures still
# cannot manufacture a positive native observation on Linux.
agent_pin = {'schema': 1, 'role': 'application-agent-pins', 'edition': edition,
             'team_id': 'AAAAAAAAAA', 'release': '9.99.1', 'source_sha256': '11' * 32,
             'architecture': 'aarch64-apple-darwin', 'native_freeze_sha256': '44' * 32,
             'reservation_sha256': '55' * 32, 'claim_sha256': '66' * 32,
             'agent': {'artifact': '/signed/' + binary, 'executable': part(16384, 0x22),
                       'build_input': {'artifact': '/unsigned/' + binary, 'executable': part(8192, 0x33)}}}
pin_cases = [(encode(agent_pin), 'native_macos_required')]
for path, replacement in [
    (('schema',), 2), (('agent',), None), (('agent', 'build_input'), None),
    (('agent', 'observed'), True), (('native_freeze_sha256',), '00' * 32),
    (('claim_sha256',), True), (('architecture',), 'all'),
    (('agent', 'artifact'), '/unsigned/' + binary),
    (('agent', 'artifact'), '/signed/unrelated.app/' + binary),
    (('agent', 'cdhash'), '07' * 20), (('section',), 'app-pin-private-marker'),
    (('agent', 'executable', 'bytes'), True),
    (('agent', 'build_input', 'executable', 'bytes'), 16384),
]:
    changed = copy.deepcopy(agent_pin)
    at = changed
    for field in path[:-1]: at = at[field]
    at[path[-1]] = replacement
    pin_cases.append((encode(changed), 'invalid_expected_identity'))
pin_cases.extend([(b'\x89PNG\r\n', 'invalid_expected_identity'),
                  (b'{"role":"application-agent-pins",' + encode(agent_pin)[1:], 'invalid_expected_identity')])
assert len(pin_cases) == 16
for data, reason in pin_cases:
    result = subprocess.run(['/scratch/target/debug/milvago-macos-artifact-identity'], input=data,
                            env=env, capture_output=True, timeout=5)
    assert result.returncode == 2 and not result.stderr and len(result.stdout) <= 1024
    assert b'app-pin-private-marker' not in result.stdout
    assert json.loads(result.stdout) == {'status': 'needs_validation', 'reason': reason,
                                         'signing_authorized': False, 'source_provenance_verified': False,
                                         'installable': False}
print('APPLICATION_AGENT_PIN_CLI_CHECK:' + json.dumps({'cases': len(pin_cases), 'native_positive': False}))
