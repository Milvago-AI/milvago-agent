# Service descriptor initialization

The macOS application proxy initializes its child-process policy before starting
Safari IPC or other workers. Initialization requires one thread, the current
process ID, and equal nonroot real, effective and saved UIDs as observed through
`proc_pidinfo(PROC_PIDTASKALLINFO)`. A late or ambiguous first call is refused and
the failure is retained until the next process execution.

The policy lowers only its own `RLIMIT_NOFILE`: the hard limit becomes at most
16384 and the soft limit is capped to that value. Existing lower limits are
preserved; a soft or hard limit below 64 is refused. The policy rereads the limits
after changing them. Do not provision a system LaunchDaemon with
`SoftResourceLimits.NumberOfFiles` or `HardResourceLimits.NumberOfFiles`: those
launchd keys also change global kernel limits.

Lowering a hard limit does not close an inherited descriptor above it. The policy
therefore scans `/dev/fd` and refuses any descriptor outside the sealing range,
without closing it. Darwin's descriptor directory enumerates the file table
independently of the resource limit, but skips reserved entries; the single-thread
startup contract excludes a concurrent open begun under the previous limit.
The observations are not an atomic freeze of thread creation; initialization must
precede framework workqueues as well as application workers. The later spawn checks and final `FD_CLOEXEC`
pass are retained. Explicit child standard streams and Rust's exec-error pipe
remain intact. This policy does not seal inherited Mach rights.

Linux sandbox tests exercise limit planning, process-local reduction, inability
to restore the previous hard limit, inherited high descriptors, retained startup
failure, and the existing child sealing behavior. They do not execute Darwin's
process-observation API. Cross-compilation verifies both Apple architectures;
native qualification must additionally test launchd startup, saved identities,
single-thread refusal, actual descriptor enumeration and service restart on each
supported macOS version. No signed or installable Agent follows from these checks.

Primary references:

- [Apple XNU descriptor enumeration](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/miscfs/devfs/devfs_fdesc_support.c)
- [Apple public process information declarations](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/proc_info.h)
- [Apple resource-limit implementation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_resource.c)
- The SDK 26.5 `launchd.plist(5)` resource-limit notes, including the global
  `kern.maxfiles` and `kern.maxfilesperproc` effects of system daemon keys.
