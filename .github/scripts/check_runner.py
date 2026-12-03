"""Verify that the workflow and its Python process run on the requested CPU."""
import os
import platform
import subprocess
import sys


def main(expected):
    kernel = os.uname()
    native_name = {
        ("Linux", "x64"): "x86_64",
        ("Linux", "arm64"): "aarch64",
        ("Darwin", "x64"): "x86_64",
        ("Darwin", "arm64"): "arm64",
    }[kernel.sysname, expected]
    runner_arch = os.environ["RUNNER_ARCH"]
    python_arch = platform.machine()
    report = (
        f"{kernel.sysname} {kernel.release}, expected {expected}, "
        f"runner {runner_arch}, uname {kernel.machine}, "
        f"Python {platform.python_version()} {python_arch}"
    )
    print(report, flush=True)
    if runner_arch.lower() != expected or kernel.machine != native_name or python_arch != native_name:
        raise SystemExit("Runner, kernel or Python architecture differs from the requested CPU")
    if kernel.sysname == "Darwin":
        translated = subprocess.check_output(
            ["sysctl", "-in", "sysctl.proc_translated"], text=True
        ).strip()
        if translated not in ("", "0"):
            raise SystemExit("Python is running under translation")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
        print(report, file=summary)


if __name__ == "__main__":
    main(sys.argv[1])
