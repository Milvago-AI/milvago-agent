# Read-only local service-account qualification

This tool observes the exact edition's local disabled account profile through
OpenDirectory. It never creates a record, changes authentication, sets a password,
reads password hashes, loads a service or authorizes installation. The actual
Agent Root commands use the same source implementation in Account::installed,
after their additional matching NSS user/group lookup.

Run target processing only in an authorized offline macOS verification sandbox
with an empty allowlisted environment, read-only source/tools, private scratch,
resource limits and an independent process watchdog. The tool supplies no sandbox.
No native positive has been qualified here. A direct host run is not a substitute
for the required isolated bench. Linux always refuses native observation.

The zero-argument CLI reads at most512 bytes of JSON containing only schema1,
service_uid and service_gid (positive31bit integers). The compile-time edition
selects _milvago_community, or _milvago_commercial with the commercial feature.
Node, names, paths, GUIDs and authentication claims cannot be provided in input.
Any failure exits2 with a generic needs_validation result without input values.

The backend creates a session with no proxy options and opens only /Local/Default.
It checks exact record types, names and node location, canonical UID/GID fields,
distinct nonreserved record GUIDs, /var/empty, /usr/bin/false and the sole exact
;DisabledUser; authentication-authority marker. The primary group must have no
explicit member/nested lists. Name, numeric ID and GUID queries each require
exactly one complete result; two results establish ambiguity. Attributes, types,
cardinality, ASCII lengths and embedded NUL are bounded and checked. Unexpected
returned attributes refuse; there is no search-node or partial-result fallback.

This is a point-in-time local profile observation. It does not prove creator
ownership, credential/hash absence, supplementary privilege groups, every
authentication mechanism or durable identity across separate observations.
The tool also does not observe NSS, which the consuming Root path checks
separately. It returns these limitations as false flags. No JSON report can
replace the future identity-bound account-creation journal or genuine installer.

The SDK describes DisabledUser as a disabled account. That description does not
establish safe creation-time authentication semantics or an account free of
credentials. The creation producer must establish those requirements and native
behavior before it performs any create operation; create-then-disable is not
assumed safe. Account/runtime production and the complete installation remain
unfinished. Cross-links and portable tests do not execute OpenDirectory.

Primary references: [ODNode](https://developer.apple.com/documentation/opendirectory/odnode),
[ODQuery](https://developer.apple.com/documentation/opendirectory/odquery),
and the pinned SDK26.5 CFOpenDirectory headers, including
CFOpenDirectoryConstants.h AuthenticationAuthority and CFODNode.h create behavior.
