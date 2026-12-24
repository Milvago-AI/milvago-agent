#!/usr/bin/env python3
"""Emit a scoped, unsigned MDM profile; never install or activate anything."""
import sys
if not sys.flags.isolated:
    raise SystemExit('Use isolated Python (-I) inside the qualification sandbox')
import argparse
import plistlib
import re
import uuid


def team_id(value):
    if type(value) is not str or re.fullmatch('[A-Z0-9]{10}', value) is None:
        raise ValueError('expected a ten-character Apple Team ID')
    return value


def metadata(edition, team, kind, payload_type, title):
    team_id(team)
    if type(edition) is not str or edition not in ('community', 'commercial'):
        raise ValueError('unsupported edition')
    if type(kind) is not str or re.fullmatch('[a-z][a-z-]{0,63}', kind) is None:
        raise ValueError('unsupported profile role')
    identifier = 'ai.milvago.' + edition + '.mdm.' + team + '.' + kind
    return {
        'PayloadType': payload_type, 'PayloadVersion': 1,
        'PayloadIdentifier': identifier,
        'PayloadUUID': str(uuid.uuid5(uuid.NAMESPACE_URL, 'https://www.milvago.ai/mdm/v1/' + identifier)).upper(),
        'PayloadDisplayName': title,
    }


def configuration(edition, team, kind, title, payload):
    profile = metadata(edition, team, kind, 'Configuration', title)
    profile.update(PayloadContent=[payload], PayloadScope='System', PayloadRemovalDisallowed=False)
    return profile


def network_profile(edition, team, allow_unattended_removal=False):
    if type(allow_unattended_removal) is not bool:
        raise ValueError('removal approval must be explicit')
    payload = metadata(edition, team, 'network-extension-payload',
                       'com.apple.system-extension-policy', 'Milvago application network extension')
    allowed = {team: ['ai.milvago.' + edition + '.network-proxy']}
    payload['AllowedSystemExtensions'] = allowed
    if allow_unattended_removal:
        payload['RemovableSystemExtensions'] = {team: list(allowed[team])}
    # A team-wide allowance would also approve unrelated extensions signed by
    # this developer. The profile must select only this edition's provider.
    return configuration(edition, team, 'network-extension',
                         'Milvago ' + edition + ' application network extension', payload)


def encode(profile):
    return plistlib.dumps(profile, fmt=plistlib.FMT_XML, sort_keys=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--edition', choices=('community', 'commercial'), required=True)
    parser.add_argument('--team-id', type=team_id, required=True)
    parser.add_argument('--allow-unattended-removal', action='store_true',
                        help='allow the containing app to request removal of this exact extension without administrator approval')
    args = parser.parse_args()
    sys.stdout.buffer.write(encode(network_profile(args.edition, args.team_id, args.allow_unattended_removal)))


if __name__ == '__main__':
    main()
