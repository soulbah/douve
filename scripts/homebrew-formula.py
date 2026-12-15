#!/usr/bin/env python3
"""Generate a Homebrew formula from existing release archives."""

import argparse
import hashlib
from pathlib import Path
import re
from urllib.parse import urlparse

parser = argparse.ArgumentParser()
parser.add_argument("--version", required=True)
parser.add_argument("--archives", required=True, type=Path)
parser.add_argument("--base-url", required=True)
parser.add_argument("--output", required=True, type=Path)
args = parser.parse_args()
if not re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", args.version):
    parser.error("version must be numeric MAJOR.MINOR.PATCH")
url = urlparse(args.base_url)
if url.scheme not in ("https", "file") or (url.scheme == "https" and not url.netloc):
    parser.error("base URL must be an HTTPS or local file URL")
if any(c in args.base_url for c in '"\\\n\r#'):
    parser.error("base URL contains unsupported characters")
base = args.base_url.rstrip("/")
targets = (("darwin", "arm64"), ("linux", "amd64"), ("linux", "arm64"))
files = {}
for os_, arch in targets:
    name = f"douve_{args.version}_{os_}_{arch}.tar.gz"
    files[(os_, arch)] = (name, hashlib.sha256((args.archives / name).read_bytes()).hexdigest())

def source(os_, arch):
    name, digest = files[(os_, arch)]
    return f'      url "{base}/{name}"\n      sha256 "{digest}"'

formula = f'''class Douve < Formula
  desc "MCP tool proxy"
  homepage "https://github.com/soulbah/douve"
  version "{args.version}"

  on_macos do
    on_arm do
{source("darwin", "arm64")}
    end
  end
  on_linux do
    on_intel do
{source("linux", "amd64")}
    end
    on_arm do
{source("linux", "arm64")}
    end
  end

  def install
    bin.install "douve"
    prefix.install "licenses"
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/douve --version")
  end
end
'''
with args.output.open("x", encoding="utf-8", newline="\n") as output:
    output.write(formula)
