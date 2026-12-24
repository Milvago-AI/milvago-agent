#!/usr/bin/env python3
"""Render a Safari management declaration from Milvago's effective service policy."""
import argparse
import json
import re
import sys
import uuid


def load_settings(stream):
    def unique(pairs):
        values = dict(pairs)
        if len(values) != len(pairs):
            raise ValueError("Duplicate setting")
        return values

    def invalid_number(_):
        raise ValueError("Invalid JSON number")

    try:
        # Never let a second copy of an authorization field silently win.
        raw = stream.read(4 * 1024 * 1024 + 1)
        if len(raw) > 4 * 1024 * 1024:
            raise ValueError("Settings too large")
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid_number)
        return data["config"]["services"]
    except (KeyError, TypeError, ValueError, RecursionError):
        raise ValueError("Expected unambiguous UTF-8 shadow settings up to 4 MiB") from None


def declaration(edition, team, services):
    if edition not in ("community", "commercial") or not re.fullmatch(r"[A-Z0-9]{10}", team):
        raise ValueError("Invalid signed extension identity")
    if not isinstance(services, list):
        raise ValueError("Expected the effective policy's services list")
    allowed = set()
    for service in services:
        if not isinstance(service, dict) or type(service.get("enabled")) is not bool:
            raise ValueError("Invalid service configuration")
        if not service["enabled"]:
            continue
        domains = service.get("domains")
        if not isinstance(domains, list) or not domains:
            raise ValueError("An enabled service must declare its domains")
        for domain in domains:
            if not isinstance(domain, str) or len(domain) > 253 or "." not in domain:
                raise ValueError("Expected an exact DNS name")
            if not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in domain.split(".")):
                raise ValueError("Invalid or wildcard domain in service policy")
            allowed.add(domain)
    bundle = f"ai.milvago.{edition}.safari-extension ({team})"
    payload = {"ManagedExtensions": {bundle: {
        "State": "AlwaysOn", "AllowedDomains": sorted(allowed), "DeniedDomains": ["*"],
    }}}
    ident = uuid.uuid5(uuid.NAMESPACE_URL, "https://www.milvago.ai/mdm/safari/" + bundle)
    return {"Type": "com.apple.configuration.safari.extensions.settings",
            "Identifier": str(ident), "ServerToken": str(uuid.uuid5(ident, json.dumps(payload, sort_keys=True))), "Payload": payload}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--edition", choices=["community", "commercial"], required=True)
    cli.add_argument("--team-id", required=True)
    args = cli.parse_args()
    try:
        result = declaration(args.edition, args.team_id, load_settings(sys.stdin.buffer))
    except (KeyError, TypeError, ValueError) as error:
        cli.exit(2, f"Cannot render Safari declaration: {error}\n")
    print(json.dumps(result, indent=2))
