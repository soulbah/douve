#!/bin/sh
set -eu

version=
prefix=${HOME:?HOME is required}/.local
while [ "$#" -gt 0 ]; do
  case "$1" in
    --version) [ "$#" -ge 2 ] || { echo "Missing version" >&2; exit 1; }; version=$2; shift 2 ;;
    --prefix) [ "$#" -ge 2 ] || { echo "Missing prefix" >&2; exit 1; }; prefix=$2; shift 2 ;;
    *) echo "Usage: install.sh [--version vYYYY.MDD.N] [--prefix DIRECTORY]" >&2; exit 1 ;;
  esac
done
command -v gh >/dev/null || { echo "GitHub CLI is required" >&2; exit 1; }
command -v python3 >/dev/null || { echo "Python 3 is required" >&2; exit 1; }
case "$(uname -s)/$(uname -m)" in
  Darwin/arm64) target=darwin_arm64 ;;
  Linux/x86_64) target=linux_amd64 ;;
  Linux/aarch64|Linux/arm64) target=linux_arm64 ;;
  *) echo "Unsupported platform" >&2; exit 1 ;;
esac
repo=soulbah/douve
if [ -z "$version" ]; then
  if ! version=$(gh release view --repo "$repo" --json tagName --jq .tagName 2>/dev/null); then
    echo "Unable to determine the latest release" >&2
    exit 1
  fi
fi
python3 - "$version" <<'PY'
import datetime
import re
import sys
m = re.fullmatch(r"v([1-9]\d{3})\.(1[0-2]|[1-9])(0[1-9]|[12]\d|3[01])\.([1-9]\d*)", sys.argv[1])
if not m:
    sys.exit("Invalid release version")
try:
    datetime.date(*map(int, m.groups()[:3]))
except ValueError:
    sys.exit("Invalid release date")
PY
name="douve_${version#v}_${target}.tar.gz"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/douve-install.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
if ! gh release download "$version" --repo "$repo" --dir "$tmp" --pattern "$name" --pattern SHA256SUMS 2>/dev/null; then
  echo "Unable to download the release assets" >&2
  exit 1
fi
python3 - "$tmp" "$name" "$prefix" <<'PY'
import hashlib
import gzip
import os
from pathlib import Path
import re
import shutil
import sys
import tarfile
import tempfile

sys.excepthook = lambda *_: sys.stderr.write("Unable to verify or install the archive\n")
directory, name, prefix = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
archive, sums = directory / name, directory / "SHA256SUMS"
if sums.stat().st_size > 65536 or archive.stat().st_size > 128 * 1024 * 1024:
    sys.exit("Download exceeds size limit")
lines = sums.read_text(encoding="ascii").splitlines()
matches = [m.group(1).lower() for line in lines
           if (m := re.fullmatch(r"([0-9a-fA-F]{64})  " + re.escape(name), line))]
if len(matches) != 1:
    sys.exit("Missing or duplicate archive checksum")
with archive.open("rb") as source:
    digest = hashlib.file_digest(source, "sha256").hexdigest()
if digest != matches[0]:
    sys.exit("Archive checksum mismatch")

binary = directory / "douve"
expanded = directory / "archive.tar"
with gzip.open(archive, "rb") as source, expanded.open("xb") as destination:
    size = 0
    while chunk := source.read(1024 * 1024):
        size += len(chunk)
        if size > 256 * 1024 * 1024:
            sys.exit("Archive exceeds size limits")
        destination.write(chunk)
found = False
total = 0
with tarfile.open(expanded, "r:") as tar:
    for count, member in enumerate(tar, 1):
        total += member.size
        if count > 10000 or member.size > 128 * 1024 * 1024 or total > 256 * 1024 * 1024:
            sys.exit("Archive exceeds size limits")
        if member.name == "douve":
            if found or not member.isfile():
                sys.exit("Invalid binary entry")
            found = True
            with tar.extractfile(member) as source, binary.open("xb") as destination:
                shutil.copyfileobj(source, destination)
if not found:
    sys.exit("Archive does not contain douve")

bin_dir = prefix / "bin"
share_dir = prefix / "share" / "douve"
bin_dir.mkdir(parents=True, exist_ok=True)
share_dir.mkdir(parents=True, exist_ok=True)
for source, dest, mode in ((archive, share_dir / name, 0o644), (binary, bin_dir / "douve", 0o755)):
    fd, temp = tempfile.mkstemp(prefix=".douve-", dir=dest.parent)
    try:
        with os.fdopen(fd, "wb") as target, source.open("rb") as input_file:
            shutil.copyfileobj(input_file, target)
        os.chmod(temp, mode)
        os.replace(temp, dest)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
print("Douve installed successfully")
PY
