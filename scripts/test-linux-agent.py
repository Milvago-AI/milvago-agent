"""Linux CI only. Run the default Cargo suite in its required UID and FD contexts."""
from pathlib import Path
import json
import os
import shutil
import subprocess
import sys
import tempfile


CARGO = ["cargo", "test", "--locked"]
CHILD = "child_process::confined::tests::"
SEAL = CHILD + "child_process_seal_"
UNTRUSTED = "protected_unix::tests::unix_protection_production_entry_rejects_relative_parent_and_untrusted_roots"
FIXTURE = CHILD + "child_process_inheritance_fixture"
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


def partition(names, ignored):
    selected = {name for name in names if name.startswith(CHILD) or name == UNTRUSTED}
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


def unit_binary():
    result = subprocess.run(
        CARGO + ["--lib", "--no-run", "--message-format=json-render-diagnostics"],
        check=True, stdout=subprocess.PIPE,
    )
    binaries = [item["executable"] for item in map(json.loads, result.stdout.splitlines())
                if item.get("reason") == "compiler-artifact" and item.get("executable")
                and "lib" in item["target"]["kind"] and item["profile"]["test"]]
    if len(binaries) != 1:
        raise RuntimeError("expected one library test executable")
    return binaries[0]


def run_as_user(binary):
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
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, timeout=90,
            )
            if proc.returncode:
                print(proc.stdout, flush=True)
                proc.check_returncode()
            return proc.stdout.splitlines()

        def inventory(*options):
            return {line[:-6] for line in invoke("--list", "--format", "terse", *options)
                    if line.endswith(": test")}

        active = partition(inventory(), inventory("--ignored"))
        for bounded in (False, True):
            group = sorted(name for name in active if name.startswith(SEAL) == bounded)
            if not group:
                raise RuntimeError("empty unprivileged test group")
            lines = invoke("--test-threads=1", "--format=pretty", "--exact", *group, bounded=bounded)
            print(*lines, sep="\n", flush=True)
            check_passes(lines, group)
        return active


def main():
    if sys.platform != "linux" or os.getuid() != 0 or os.geteuid() != 0 or len(sys.argv) != 1:
        sys.exit("Run only in the isolated Linux CI root job")
    # Keep ignored fixtures, integration tests, binaries and doctests in
    # Cargo. Only remove the exact cases already passed by the same build.
    passed = run_as_user(unit_binary())
    subprocess.run(CARGO + ["--", "--exact", *[arg for name in passed for arg in ("--skip", name)]],
                   check=True)


if __name__ == "__main__":
    main()
