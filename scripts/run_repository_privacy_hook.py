#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Check before and after an existing hook, preserving its arguments and stdin."""

import os
from pathlib import Path
import subprocess
import sys

from check_repository_privacy import MAX_COMMAND_BYTES, Reason
from hook_installation import HOOKS, decode_installation

# Allow escaping for two absolute paths while bounding corrupt local state.
MAX_STATE_BYTES = 128 * 1024


def previous_hooks(directory: Path) -> dict[str, str]:
    state = directory / "installation.json"
    if state.is_symlink() or not state.is_file():
        raise ValueError
    with state.open("rb") as source:
        data = source.read(MAX_STATE_BYTES + 1)
    if len(data) > MAX_STATE_BYTES:
        raise ValueError
    previous = decode_installation(data)
    for value in previous.values():
        path = Path(value)
        if not path.is_absolute() or path.resolve().parent == directory:
            raise ValueError
    return previous


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] not in HOOKS:
        return 1
    directory = Path(__file__).resolve().parent
    name = sys.argv[1]
    previous = previous_hooks(directory).get(name)
    data = sys.stdin.buffer.read(MAX_COMMAND_BYTES + 1) if name == "pre-push" else b""
    if len(data) > MAX_COMMAND_BYTES:
        return 1
    options = ["--pre-push"] if name == "pre-push" else ["--index"]
    checker = [sys.executable, str(directory / "check_repository_privacy.py"), *options]
    checked = subprocess.run(checker, input=data, check=False)
    if checked.returncode:
        return checked.returncode
    if previous is not None:
        # Recheck the target after the initial index check in case a hook
        # symlink now resolves back to the installed dispatcher.
        target = Path(previous)
        if not target.is_file() or not os.access(target, os.X_OK) or target.resolve().parent == directory:
            return 1
        result = subprocess.run([previous, *sys.argv[2:]], input=data, check=False)
        if result.returncode:
            return result.returncode
        # Formatting and policy hooks can stage additional files. Check their
        # final index too, rather than trusting the initial admission result.
        return subprocess.run(checker, input=data, check=False).returncode
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, TypeError):
        print(Reason.HOOK.value, file=sys.stderr)
        sys.exit(1)
