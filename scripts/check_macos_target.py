"""Reject macOS release binaries that require an OS newer than macOS 12."""

import re
import subprocess
import sys

MAXIMUM = (12, 0, 0)


def check_target(load_commands):
    # otool labels universal slices and prints a single unlabelled command
    # list for a thin binary.
    slices = re.split(r"(?m)^.* \(architecture [^()\r\n]+\):[ \t]*$", load_commands)
    if len(slices) == 1:
        return slice_targets(load_commands)
    return [target for commands in slices[1:] for target in slice_targets(commands)]


def slice_targets(load_commands):
    targets = []
    for block in re.split(r"(?m)^Load command \d+\s*$", load_commands)[1:]:
        command = re.search(r"(?m)^\s*cmd (\S+)\s*$", block)
        if not command:
            raise ValueError("missing Mach-O load command")
        if command[1] == "LC_BUILD_VERSION":
            platform = re.search(r"(?m)^\s*platform (\S+)\s*$", block)
            if not platform or platform[1] not in ("1", "MACOS"):
                raise ValueError("expected a macOS platform")
            field = "minos"
        elif command[1] == "LC_VERSION_MIN_MACOSX":
            field = "version"
        elif command[1].startswith("LC_VERSION_MIN_"):
            raise ValueError("expected a macOS deployment target")
        else:
            continue
        match = re.search(rf"(?m)^\s*{field} (\d+\.\d+(?:\.\d+)?)\s*$", block)
        if not match:
            raise ValueError("missing or malformed macOS deployment target")
        version = tuple(map(int, match[1].split(".")))
        version += (0,) * (3 - len(version))
        if version > MAXIMUM:
            raise ValueError(f"macOS {match[1]} exceeds supported minimum 12.0")
        targets.append(match[1])
    if not targets:
        raise ValueError("no macOS deployment target found")
    return targets


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: check_macos_target.py BINARY")
    try:
        result = subprocess.run(
            ["otool", "-arch", "all", "-l", sys.argv[1]],
            check=True, capture_output=True, text=True,
        )
        targets = check_target(result.stdout)
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        raise SystemExit(f"macOS release gate failed: {error}") from error
    print(f"macOS release gate passed: minos {', '.join(targets)} <= 12.0")


if __name__ == "__main__":
    main()
