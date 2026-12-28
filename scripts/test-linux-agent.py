"""Linux CI only. Run the Cargo suite in its required UID and FD contexts.

Without argument: the default build. With "proxy" or "hybrid": every active
library test of that build, so that a new test never needs a CI filter to be run.
The hybrid build contains the active tests of all the others.
With "isolated": the ignored tests of the proxy build, one process each, except
those listed in isolated-tests-pending.txt.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile


# One compiler at a time limits peak memory for the largest build.
BUILDS = {
    "proxy": ["--features=portable-proxy"],
    # Unoptimised cryptography makes these fixtures outlast the 30-second budgets they check.
    "isolated": ["--features=portable-proxy", "--config", 'profile.dev.package."*".opt-level=2'],
    "hybrid": ["--features=portable-proxy,hybrid-channel", "--jobs=1"],
}
CHILD = "child_process::confined::tests::"
SEAL = CHILD + "child_process_seal_"
UNTRUSTED = "protected_unix::tests::unix_protection_production_entry_rejects_relative_parent_and_untrusted_roots"
FIXTURE = CHILD + "child_process_inheritance_fixture"
# These read protected files as the service account does, and refuse root ownership of the caller.
PROXY_USER = (
    "proxy::policy::installed::",
    "proxy::tls_material::",
)
REQUIRED = {
    UNTRUSTED,
    CHILD + "child_limit_inherited_high_descriptor_is_not_closed_or_retried",
    CHILD + "child_limit_keeps_existing_lower_finite_limits",
    CHILD + "child_limit_reduction_is_process_local_and_irreversible",
    CHILD + "child_process_seal_closes_an_inheritable_descriptor_only_in_the_exec_child",
    CHILD + "child_process_seal_preserves_explicit_piped_standard_streams",
    CHILD + "child_process_seal_preserves_the_exec_error_pipe",
    CHILD + "child_process_seal_preserves_the_requested_process_group",
    CHILD + "child_process_seal_runs_after_an_earlier_callback_opens_a_descriptor",
}


def partition(names, ignored, prefixes=()):
    selected = {name for name in names if name.startswith(CHILD) or name == UNTRUSTED}
    for prefix in prefixes:
        found = {name for name in names - ignored if name.startswith(prefix)}
        if not found:
            raise RuntimeError(f"no unprivileged test matches {prefix}")
        selected |= found
    if selected & ignored != {FIXTURE}:
        raise RuntimeError("unexpected ignored child or protected path test")
    missing = REQUIRED - selected
    if missing:
        raise RuntimeError(f"missing unprivileged Linux checks {sorted(missing)}")
    return sorted(selected - {FIXTURE})


def check_passes(lines, group):
    observed = sorted(line for line in lines if line.startswith("test ") and " ... " in line)
    summaries = [line for line in lines if line.startswith("test result:")]
    expected = f"test result: ok. {len(group)} passed; 0 failed; 0 ignored;"
    if not group or len(summaries) != 1 or not summaries[0].startswith(expected):
        raise RuntimeError("missing or inconsistent test summary")
    if observed != ["test " + name + " ... ok" for name in group]:
        raise RuntimeError("unprivileged test results do not match the compiled inventory")


def unit_binary(cargo):
    result = subprocess.run(
        cargo + ["--lib", "--no-run", "--message-format=json-render-diagnostics"],
        check=True, stdout=subprocess.PIPE,
    )
    binaries = [item["executable"] for item in map(json.loads, result.stdout.splitlines())
                if item.get("reason") == "compiler-artifact" and item.get("executable")
                and "lib" in item["target"]["kind"] and item["profile"]["test"]]
    if len(binaries) != 1:
        raise RuntimeError("expected one library test executable")
    return binaries[0]


def inventory(invoke):
    def names(*options):
        return {line[:-6] for line in invoke("--list", "--format", "terse", *options)
                if line.endswith(": test")}
    return names(), names("--ignored")


def run_as_root(binary, group):
    # Read-only state tests must meet real owner mode bits, even in the root CI container.
    with tempfile.TemporaryDirectory(prefix="agent-ci-", dir=os.environ["TMPDIR"]) as work:
        proc = subprocess.run(
            ["/usr/bin/setpriv", "--bounding-set=-dac_override,-dac_read_search", "--",
             binary, "--format=pretty", "--exact", *group],
            env={**os.environ, "MILVAGO_IDENTITY_TEST_SCRATCH": work},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, timeout=900,
        )
    print(proc.stdout, flush=True)
    proc.check_returncode()
    check_passes(proc.stdout.splitlines(), group)


def pending(names):
    path = Path(__file__).with_name("isolated-tests-pending.txt")
    listed = [line for line in path.read_text().splitlines() if line and not line.startswith("#")]
    if len(set(listed)) != len(listed) or not set(listed) <= names:
        raise RuntimeError(f"duplicate or unknown pending tests {sorted(set(listed) - names)}")
    return set(listed)


def run_isolated(binary):
    # TMPDIR must be on a disk with stable file identities (not overlayfs or tmpfs), below
    # directories that the service account of the fixtures can cross.
    root = os.environ["TMPDIR"]
    names = {line[:-6] for line in subprocess.run(
        [binary, "--list", "--format", "terse", "--ignored"], check=True, stdout=subprocess.PIPE, text=True,
    ).stdout.splitlines() if line.endswith(": test")}
    group = sorted(names - pending(names))
    with tempfile.TemporaryDirectory(prefix="agent-ci-", dir=root) as work:
        # The disposable fixtures sync thousands of files: durability has no value here.
        shim = Path(work) / "nosync.so"
        subprocess.run(["cc", "-shared", "-fPIC", "-x", "c", "-o", shim, "-"], check=True, text=True,
                       input="int fsync(int f){return 0;} int fdatasync(int f){return 0;} void sync(void){}")
        for path in (Path(work), shim):
            path.chmod(0o755)

        # The fixtures refuse a directory that changes under them, or next to them. Each has its
        # own, and none is created or removed while they run.
        scratches = {name: Path(work) / str(index) for index, name in enumerate(group)}
        for scratch in scratches.values():
            scratch.mkdir()
            scratch.chmod(0o755)

        def one(name):
            scratch = scratches[name]
            capabilities = "+chown,+setuid,+setgid,+kill"
            if name.startswith("discovery_network::"):
                capabilities += ",+net_raw"
            try:
                proc = subprocess.run(
                    ["/usr/bin/setpriv", f"--bounding-set=-all,{capabilities}", "--inh-caps=-all", "--",
                     binary, "--exact", name, "--ignored", "--test-threads=1"],
                    env={**os.environ, "TMPDIR": str(scratch), "MILVAGO_IDENTITY_TEST_SCRATCH": str(scratch), "LD_PRELOAD": str(shim)},
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, errors="replace", timeout=300,
                )
            except subprocess.TimeoutExpired:
                return name, "timed out"
            passed = proc.returncode == 0 and "test result: ok. 1 passed; 0 failed" in proc.stdout
            return name, None if passed else proc.stdout

        with ThreadPoolExecutor(int(os.environ.get("RUST_TEST_THREADS", "2"))) as pool:
            failed = [(name, output) for name, output in pool.map(one, group) if output is not None]
    for name, output in failed:
        print(f"---- {name}\n{output}")
    print(f"{len(group) - len(failed)} isolated tests passed, {len(failed)} failed, {len(names) - len(group)} pending")
    if failed or not group:
        sys.exit("FAILED " + " ".join(name for name, _ in failed))


def run_as_user(binary, prefixes=()):
    # The checkout and Cargo directory can be private to the root build.
    # Only the disposable HOME below is writable by the test UID.
    with tempfile.TemporaryDirectory(prefix="agent-ci-", dir="/tmp") as work:
        root = Path(work)
        exe = root / "tests"
        shutil.copyfile(binary, exe)
        os.chown(exe, 0, 65534)
        exe.chmod(0o750)
        home = root / "home"
        home.mkdir(mode=0o700)
        os.chown(home, 65534, 65534)
        os.chown(root, 0, 65534)
        root.chmod(0o710)

        def invoke(*args, bounded=False):
            # Startup tests must inherit the original high limit and lower it
            # themselves. Pre-exec tests need the service limit already set.
            cmd = ["/usr/bin/prlimit", "--nofile=4096:4096", "--"] if bounded else []
            proc = subprocess.run(
                [*cmd, exe, *args], cwd=home, user=65534, group=65534, extra_groups=[],
                env={"PATH": "/usr/bin:/bin", "HOME": str(home), "TMPDIR": str(home)},
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, timeout=180,
            )
            if proc.returncode:
                print(proc.stdout, flush=True)
                proc.check_returncode()
            return proc.stdout.splitlines()

        names, ignored = inventory(invoke)
        active = partition(names, ignored, prefixes)
        for bounded in (False, True):
            group = sorted(name for name in active if name.startswith(SEAL) == bounded)
            if not group:
                raise RuntimeError("empty unprivileged test group")
            lines = invoke("--test-threads=1", "--format=pretty", "--exact", *group, bounded=bounded)
            print(*lines, sep="\n", flush=True)
            check_passes(lines, group)
        return active, sorted(names - ignored - set(active))


def main():
    build = sys.argv[1] if len(sys.argv) == 2 else None
    if sys.platform != "linux" or os.getuid() != 0 or os.geteuid() != 0 or (sys.argv[1:] and build not in BUILDS):
        sys.exit("Run only in the isolated Linux CI root job")
    cargo = ["cargo", "test", "--locked", *BUILDS.get(build, [])]
    binary = unit_binary(cargo)
    if build == "isolated":
        run_isolated(binary)
        return
    passed, rest = run_as_user(binary, PROXY_USER if build else ())
    if build:
        run_as_root(binary, rest)
        print(f"{len(passed)} unprivileged and {len(rest)} root tests passed, none left out")
        return
    # Keep ignored fixtures, integration tests, binaries and doctests in
    # Cargo. Only remove the exact cases already passed by the same build.
    subprocess.run(cargo + ["--", "--exact", *[arg for name in passed for arg in ("--skip", name)]],
                   check=True)


if __name__ == "__main__":
    main()
