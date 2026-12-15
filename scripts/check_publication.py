#!/usr/bin/env python3
"""Reject internal planning material from a publication checkout."""

from pathlib import PurePosixPath
import re
import subprocess
import sys

INTERNAL_FILES = {
    "agents.md",
    "claude.md",
    ".github/copilot-instructions.md",
    "docs/development.md",
    "examples/docker-sandboxes.md",
}
INTERNAL_NAME = re.compile(
    r"(?i)^(?:plans?|notes?|reports?|roadmap|todo|progress|tracking)(?:[._-].*)?$"
)


def internal_path(path):
    normalized = path.lower()
    return (
        normalized in INTERNAL_FILES
        or normalized.startswith(".github/skills/")
        or any(part.lower() in {"agents.md", "claude.md"} for part in PurePosixPath(path).parts)
        or any(INTERNAL_NAME.fullmatch(part) for part in PurePosixPath(path).parts)
    )


def contains_internal_paths(args):
    with subprocess.Popen(["git", *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        pending = b""
        while chunk := process.stdout.read(8192):
            entries = (pending + chunk).split(b"\0")
            pending = entries.pop()
            if len(pending) > 4096:
                process.terminate()
                process.wait()
                sys.exit("Unable to inspect publication history")
            for entry in entries:
                try:
                    unsafe = len(entry) > 4096 or internal_path(entry.decode("utf-8"))
                except UnicodeDecodeError:
                    unsafe = True
                if unsafe:
                    process.terminate()
                    process.wait()
                    return True
        if pending or process.wait() != 0:
            sys.exit("Unable to inspect publication history")
    return False


def main():
    if contains_internal_paths(["ls-files", "-z"]) or contains_internal_paths([
        "log", "-m", "--root", "--format=", "--name-only", "--no-renames", "-z", "HEAD"
    ]):
        sys.exit("Publication history contains internal files")


if __name__ == "__main__":
    main()
