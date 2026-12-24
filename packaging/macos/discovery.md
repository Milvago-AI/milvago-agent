# macOS installed-application metadata

The signed discovery policy's `configuration.host` opt-in controls this adapter
in both editions. It reads only `/Applications` and `/System/Applications`,
including at most three folder levels, and stops at each `.app` bundle. Other
users' homes, CLI/package managers, processes, sockets and conversation data are
outside this adapter. A missing source is not evidence of absence.

Every path component is opened relative to an owned directory descriptor with
no-follow flags. Only a regular, single-link `Contents/Info.plist` of 1–65536
bytes is read; identity, size and modification metadata are checked again after
reading. Directory enumeration stops at 4096 entries across both roots. A scan
attempts at most 32 bundles and advances a non-authorizing persisted cursor.

On the supported portable-proxy service, the fixed protected Apple executable
`/usr/bin/plutil` extracts only the string `CFBundleExecutable` from bounded
stdin. No detected application is executed, and no bundle path or metadata is a
command argument. The child uses explicit stdio, an empty allowlisted environment
and the existing service descriptor seal. Minimal builds report unavailable
instead of falling back to an unsealed child. Each parser gets at most 200 ms,
within the existing one-second installation budget; stdout is limited to 160
bytes. The owned child is killed and reaped on failure. Kernel filesystem calls
and kill/reap completion are not made preemptible by those userspace deadlines.

Valid executable names are projected, ASCII case folded, as `Installation` /
`Package` facts on the host entity. Existing signed catalogue rules decide
recognition. These are advisory bundle declarations: they never establish a
signer, code identity, current execution, an execution grant, network access or
permission to retain conversation text. Duplicate names are collapsed per pass.
Coverage remains partial, timeout, saturated or unavailable, never complete.

Validation uses real protected reads, traversal, cursor/projection/engine paths
and owned parser processes in the offline Linux sandbox. Extractor stand-ins do
not qualify Apple's parser, actual binary/XML plists, APFS, service privileges or
native delivery. macOS cross-compilation is a compile check only. Real macOS
qualification and the wider agent/proxy/browser/release plan remain incomplete.
