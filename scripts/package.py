#!/usr/bin/env python3
"""Build deterministic, standalone Douve archives with dependency notices."""

import argparse
import gzip
import hashlib
import io
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parent.parent
TARGETS = (("darwin", "arm64"), ("linux", "amd64"), ("linux", "arm64"))


def command(*args, **kwargs):
    return subprocess.check_output(args, cwd=ROOT, text=True, **kwargs).strip()


def notices():
    modules = set()
    for os_, arch in TARGETS:
        env = dict(os.environ, CGO_ENABLED="0", GOOS=os_, GOARCH=arch)
        output = command(
            "go", "list", "-deps", "-f",
            "{{with .Module}}{{if .Version}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{end}}{{end}}",
            "./cmd/douve", env=env,
        )
        modules.update(output.splitlines())
    goroot = Path(command("go", "env", "GOROOT"))
    entries = {
        f"licenses/go1.27.5/{name}": (goroot / name).read_bytes()
        for name in ("LICENSE", "PATENTS")
    }
    for line in sorted(modules):
        if not line:
            continue
        name, version, directory = line.split("\t")
        files = sorted(
            p for p in Path(directory).iterdir()
            if p.is_file() and p.name.lower().startswith(("license", "copying", "notice"))
        )
        if not any(p.name.lower().startswith(("license", "copying")) for p in files):
            raise RuntimeError(f"missing license for {name} {version}")
        for path in files:
            entries[f"licenses/{name}@{version}/{path.name}"] = path.read_bytes()
    return entries


def add_file(archive, name, data, mode):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = mode
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    info.mtime = 0
    archive.addfile(info, io.BytesIO(data))


def documentation_files():
    return [
        ROOT / "LICENSE",
        ROOT / "README.md",
        ROOT / "SECURITY.md",
        *(ROOT / "docs" / name for name in (
            "distribution.md", "local-http.md", "privacy.md", "sanitizer.md", "upstream-http.md",
        )),
        ROOT / "examples" / "README.md",
        *(ROOT / "examples" / name for name in (
            "github-actions-dispatch.yaml", "github-actions-read-only.yaml", "grafana.yaml",
            "helm-diff.yaml", "kubernetes.yaml", "privacy.yaml",
        )),
    ]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True, help="numeric release version, e.g. 1.2.3")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)", args.version):
        parser.error("version must be numeric MAJOR.MINOR.PATCH")
    if command("go", "version").split()[2] != "go1.27.5":
        raise RuntimeError("packaging requires Go 1.27.5")
    os.environ.update(GOFLAGS="", GOWORK="off", GOEXPERIMENT="", GOAMD64="v1", GOARM64="v8.0")
    args.output.mkdir(parents=True, exist_ok=True)
    names = [f"douve_{args.version}_{os_}_{arch}.tar.gz" for os_, arch in TARGETS]
    if any((args.output / name).exists() for name in [*names, "install.sh", "SHA256SUMS"]):
        raise RuntimeError("output files already exist")
    command("go", "mod", "verify")
    license_files = notices()
    checksums = []
    with tempfile.TemporaryDirectory(prefix="douve-package-") as temp:
        for (os_, arch), name in zip(TARGETS, names):
            binary = Path(temp) / "douve"
            env = dict(os.environ, CGO_ENABLED="0", GOOS=os_, GOARCH=arch)
            subprocess.run(
                ["go", "build", "-trimpath", "-buildvcs=false", "-ldflags",
                 f"-s -w -X main.version={args.version}", "-o", str(binary), "./cmd/douve"],
                cwd=ROOT, env=env, check=True,
            )
            path = args.output / name
            with path.open("xb") as output:
                with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0) as compressed:
                    with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
                        add_file(archive, "douve", binary.read_bytes(), 0o755)
                        for doc in documentation_files():
                            add_file(archive, doc.relative_to(ROOT).as_posix(), doc.read_bytes(), 0o644)
                        for filename, data in license_files.items():
                            add_file(archive, filename, data, 0o644)
            checksums.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {name}\n")
    installer = (ROOT / "install.sh").read_bytes()
    with (args.output / "install.sh").open("xb") as output:
        output.write(installer)
    checksums.append(f"{hashlib.sha256(installer).hexdigest()}  install.sh\n")
    with (args.output / "SHA256SUMS").open("x", encoding="ascii", newline="\n") as output:
        output.writelines(checksums)


if __name__ == "__main__":
    main()
