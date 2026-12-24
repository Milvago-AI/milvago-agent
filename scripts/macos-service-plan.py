#!/usr/bin/env python3
"""Render unverified service requirements; never change the local installation."""
import hashlib
import json
import plistlib
import re
import sys

LIMIT = 8192
BASE = '/Library/Application Support/Milvago'
FIELDS = {'schema', 'edition', 'release', 'team_id', 'service_uid', 'service_gid'}


def require(value):
    if not value:
        raise ValueError('invalid macOS service plan')


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def inputs(raw):
    require(type(raw) is bytes and 0 < len(raw) <= LIMIT)
    value = json.loads(raw.decode('ascii'), object_pairs_hook=unique,
                       parse_constant=lambda _: require(False))
    require(type(value) is dict and set(value) == FIELDS)
    require(type(value['schema']) is int and value['schema'] == 1)
    require(type(value['edition']) is str and value['edition'] in ('community', 'commercial'))
    require(type(value['release']) is str and re.fullmatch(r'(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})', value['release']))
    require(all(int(part) <= 65535 for part in value['release'].split('.')))
    require(type(value['team_id']) is str and re.fullmatch(r'[A-Z0-9]{10}', value['team_id']))
    for key in ('service_uid', 'service_gid'):
        require(type(value[key]) is int and 0 < value[key] < 2**31)
    return value


def job(value):
    edition = value['edition']
    root = BASE + '/' + edition
    binary = 'milvago-browser-agent' if edition == 'community' else 'milvago-commercial-bridge'
    channel = 'browser' if edition == 'community' else 'commercial'
    group = value['team_id'] + '.ai.milvago.' + edition
    return {
        'Label': 'ai.milvago.' + edition + '.agent',
        'ProgramArguments': [root + '/bin/' + binary, 'launch-macos-service', str(value['service_uid']), str(value['service_gid'])],
        'UserName': 'root', 'GroupName': 'wheel', 'Umask': 63,
        'RunAtLoad': True, 'KeepAlive': {'SuccessfulExit': False},
        'ThrottleInterval': 30, 'ProcessType': 'Background',
        'StandardInPath': '/dev/null', 'StandardOutPath': '/dev/null',
        'StandardErrorPath': '/dev/null',
        'Sockets': {channel: {
            'SockType': 'stream', 'SockPassive': True,
            'SockPathName': root + '/service/agent/' + channel + '.sock',
            'SockPathOwner': value['service_uid'],
            'SockPathGroup': value['service_gid'], 'SockPathMode': 438,
        }},
        'MachServices': {
            'ai.milvago.' + edition + '.review-rendezvous': True,
            group + '.flow-rendezvous': True,
            group + '.flow-auth': True,
            group + '.browser.requests': True,
            group + '.installation-health': True,
        },
    }


def maintenance_job(value):
    edition = value['edition']; root = BASE + '/' + edition
    binary = 'milvago-browser-agent' if edition == 'community' else 'milvago-commercial-bridge'
    return {
        'Label': 'ai.milvago.' + edition + '.tls-maintenance',
        'ProgramArguments': [root + '/bin/' + binary, 'maintain-macos-tls'],
        'UserName': 'root', 'GroupName': 'wheel', 'Umask': 63,
        'WorkingDirectory': '/', 'RunAtLoad': True, 'StartInterval': 60,
        'ThrottleInterval': 60, 'ProcessType': 'Background',
        'StandardInPath': '/dev/null', 'StandardOutPath': '/dev/null',
        'StandardErrorPath': '/dev/null',
    }


def coordinator_job(value):
    edition = value['edition']
    group = value['team_id'] + '.ai.milvago.' + edition
    binary = 'milvago-browser-agent' if edition == 'community' else 'milvago-commercial-bridge'
    return {
        'Label': 'ai.milvago.' + edition + '.network-lifecycle',
        'ProgramArguments': [BASE + '/' + edition + '/bin/' + binary, 'coordinate-macos-network'],
        'UserName': 'root', 'GroupName': 'wheel', 'Umask': 63, 'WorkingDirectory': '/',
        'RunAtLoad': True, 'KeepAlive': {'SuccessfulExit': False},
        'ThrottleInterval': 30, 'ProcessType': 'Background',
        'StandardInPath': '/dev/null', 'StandardOutPath': '/dev/null', 'StandardErrorPath': '/dev/null',
        'MachServices': {group + '.network-lifecycle': True, group + '.network-readiness': True, group + '.host-discovery': True},
    }


def render(raw):
    value = inputs(raw)
    job_document = job(value)
    plist = plistlib.dumps(job_document, fmt=plistlib.FMT_XML, sort_keys=True)
    maintenance = plistlib.dumps(maintenance_job(value), fmt=plistlib.FMT_XML, sort_keys=True)
    edition = value['edition']; root = BASE + '/' + edition
    uid = value['service_uid']; gid = value['service_gid']
    directories = []
    empty_files = []

    def directory(path, owner, group, mode):
        directories.append({'path': path, 'uid': owner, 'gid': group, 'mode': mode})

    def empty(path):
        empty_files.append({'path': path, 'uid': uid, 'gid': gid, 'mode': 384, 'bytes': 0})

    for path in (BASE, root, root + '/bin', root + '/service', root + '/service/flow-service'):
        directory(path, 0, 0, 493)
    for path in (root + '/installation', root + '/installation/registration'):
        directory(path, 0, 0, 448)
    directory(root + '/service/run', uid, gid, 493)
    directory(root + '/service/agent', uid, gid, 493)
    empty(root + '/service/run/review.lock')
    for index in range(16):
        slot = root + '/service/flow-service/slot-' + str(index)
        directory(slot, 0, 0, 493)
        directory(slot + '/scratch', uid, gid, 448)
        empty(slot + '/service.lock')
    return {
        'schema': 1, 'kind': 'unverified_macos_service_plan',
        'edition': edition, 'release': value['release'],
        'input_sha256': hashlib.sha256(canonical(value)).hexdigest(),
        'installable': False, 'signatures_verified': False,
        'account_os_verified': False, 'installed_state_verified': False,
        'job': {'path': '/Library/LaunchDaemons/ai.milvago.' + edition + '.agent.plist',
                'uid': 0, 'gid': 0, 'mode': 420, 'xml': plist.decode('utf-8')},
        'coordinator_job': {'path': '/Library/LaunchDaemons/ai.milvago.' + edition + '.network-lifecycle.plist',
                            'uid': 0, 'gid': 0, 'mode': 420,
                            'xml': plistlib.dumps(coordinator_job(value), fmt=plistlib.FMT_XML, sort_keys=True).decode('utf-8')},
        'maintenance_job': {'path': '/Library/LaunchDaemons/ai.milvago.' + edition + '.tls-maintenance.plist',
                            'uid': 0, 'gid': 0, 'mode': 420, 'xml': maintenance.decode('utf-8')},
        'tls_policy_inlet': {'path': root + '/tls-policy.request.json', 'uid': 0,
                             'gid': gid, 'mode': 400, 'limit': 2097152,
                             'creation': 'prepare-macos-tls-maintenance'},
        'directories': directories, 'empty_files': empty_files,
        'service_state_handoff': {'path': root + '/state', 'uid': uid, 'gid': gid, 'mode': 448,
                                  'creation': 'exclusive_fresh_store_handoff'},
        'legacy_shared_paths_not_adopted': [BASE + '/run/agent'],
        'service_resources': {'path': root + '/service',
                              'creation': 'prepare-macos-service-layout',
                              'publication': 'single_exclusive_directory_rename'},
        'required_signed_executables': [job_document['ProgramArguments'][0],
                                        root + '/bin/milvago-code-verifier'],
        'external_requirements': [
            'reserved_release_and_frozen_signed_artifacts',
            'verified_os_account_name_uid_gid_and_noninteractive_login',
            'quiesced_consumers_and_durable_installation_journal',
            'genuine_enrolled_store_anchor_runtime_pins_and_tls_material',
            'root_private_provision_and_registration_before_anchor_publication',
            'service_state_created_only_by_journaled_handoff_not_empty_directory_preparation',
            'per_user_review_layout_and_launch_agent',
            'verified_installed_tree_before_loading_the_daemon',
        ],
    }


def verify(raw, candidate):
    expected = canonical(render(raw))
    require(type(candidate) is bytes and candidate == expected)


def main():
    raw = sys.stdin.buffer.read(LIMIT + 1)
    sys.stdout.buffer.write(canonical(render(raw)))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, TypeError, UnicodeError, RecursionError):
        print('macOS service requirements refused', file=sys.stderr)
        raise SystemExit(2)
