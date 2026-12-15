import hashlib
import importlib.util
import io
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parent.parent


class DistributionTests(unittest.TestCase):
    def test_publication_rejects_internal_paths(self):
        spec = importlib.util.spec_from_file_location("check_publication", ROOT / "scripts/check_publication.py")
        check = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(check)
        for path in ("AGENTS.md", "docs/AGENTS.md", ".github/copilot-instructions.md", ".github/skills/example/SKILL.md",
                     "docs/development.md", "examples/docker-sandboxes.md", "docs/plans/feature.md"):
            self.assertTrue(check.internal_path(path), path)
        for path in ("README.md", "docs/distribution.md", ".github/workflows/ci.yml",
                     "scripts/preview-release.mjs", "internal/policy/config.go"):
            self.assertFalse(check.internal_path(path), path)

    def test_packaging_omits_internal_documentation(self):
        spec = importlib.util.spec_from_file_location("package", ROOT / "scripts/package.py")
        package = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(package)
        self.assertNotIn(ROOT / "docs/development.md", package.documentation_files())
        self.assertIn(ROOT / "LICENSE", package.documentation_files())

    def test_publication_rejects_removed_internal_history(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            env = dict(os.environ, GIT_AUTHOR_NAME="Example", GIT_COMMITTER_NAME="Example",
                       GIT_AUTHOR_EMAIL="example@example.invalid", GIT_COMMITTER_EMAIL="example@example.invalid")
            def git(*args):
                return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args],
                                      cwd=directory, env=env, check=True, capture_output=True)

            git("init", "-b", "main")
            (directory / "README.md").write_text("Example\n")
            git("add", "README.md")
            git("commit", "-m", "docs: initialize")
            command = [sys.executable, str(ROOT / "scripts/check_publication.py")]
            self.assertEqual(subprocess.run(command, cwd=directory, capture_output=True).returncode, 0)
            (directory / "AGENTS.md").write_text("Synthetic internal instruction\n")
            git("add", "AGENTS.md")
            git("commit", "-m", "docs: add instruction")
            (directory / "AGENTS.md").unlink()
            git("add", "-u")
            git("commit", "-m", "docs: remove instruction")
            self.assertNotEqual(subprocess.run(command, cwd=directory, capture_output=True).returncode, 0)

    def test_packaged_documentation_links_resolve(self):
        spec = importlib.util.spec_from_file_location("package", ROOT / "scripts/package.py")
        package = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(package)
        files = set(package.documentation_files())
        for path in files:
            if path.suffix != ".md":
                continue
            for link in re.findall(r"\]\(([^ )]+)(?:\s+[^)]*)?\)", path.read_text()):
                target = urlsplit(link)
                if not target.scheme and not target.netloc and target.path:
                    resolved = (path.parent / unquote(target.path)).resolve()
                    self.assertIn(resolved, files, f"{path.relative_to(ROOT)}: {link}")

    def installer_fixture(self, directory):
        curl = directory / "curl"
        curl.write_text("""#!/bin/sh
set -eu
output=
url=
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) shift; output=$1 ;;
    https://*) url=$1 ;;
  esac
  shift
done
case "$url" in
  */releases/latest) printf '%s' "${LATEST_URL:-https://github.com/soulbah/douve/releases/tag/v2026.1215.1}" ;;
  */install.sh) cat "$INSTALLER" ;;
  */releases/download/*)
    [ -n "$output" ] || exit 1
    cp "$FIXTURES/${url##*/}" "$output" ;;
  *) exit 1 ;;
esac
""")
        curl.chmod(0o755)
        uname = directory / "uname"
        uname.write_text("""#!/bin/sh
case "$1" in
  -s) printf '%s\\n' "$FAKE_SYSTEM" ;;
  -m) printf '%s\\n' "$FAKE_MACHINE" ;;
  *) exit 1 ;;
esac
""")
        uname.chmod(0o755)
        return dict(os.environ, PATH=f"{directory}{os.pathsep}{os.environ['PATH']}",
                    FIXTURES=str(directory), INSTALLER=str(ROOT / "install.sh"),
                    FAKE_SYSTEM="Linux", FAKE_MACHINE="x86_64")

    def fixture_archive(self, directory, target="linux_amd64", entries=None):
        archive = directory / f"douve_2026.1215.1_{target}.tar.gz"
        with tarfile.open(archive, "w:gz") as tar:
            for name, data in entries if entries is not None else [("douve", b"synthetic executable")]:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        (directory / "SHA256SUMS").write_text(
            f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
        return archive

    def test_installer_pipeline_and_platforms(self):
        for system, machine, target in (("Darwin", "arm64", "darwin_arm64"),
                                        ("Linux", "x86_64", "linux_amd64"),
                                        ("Linux", "aarch64", "linux_arm64")):
            with self.subTest(target=target), tempfile.TemporaryDirectory() as temp:
                directory = Path(temp)
                archive = self.fixture_archive(directory, target)
                env = self.installer_fixture(directory)
                env.update(FAKE_SYSTEM=system, FAKE_MACHINE=machine)
                prefix = directory / "prefix"
                producer = subprocess.Popen(
                    ["curl", "-fsSL", "https://soulbah.github.io/douve/install.sh"],
                    env=env, stdout=subprocess.PIPE)
                result = subprocess.run(["sh", "-s", "--", "--prefix", str(prefix)],
                                        env=env, stdin=producer.stdout, capture_output=True)
                producer.stdout.close()
                self.assertEqual(producer.wait(), 0)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((prefix / "bin/douve").read_bytes(), b"synthetic executable")
                self.assertEqual((prefix / "share/douve" / archive.name).read_bytes(), archive.read_bytes())

    def test_installer_failure_preserves_existing_binary(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            archive = self.fixture_archive(directory)
            env = self.installer_fixture(directory)
            prefix = directory / "prefix"
            command = ["sh", str(ROOT / "install.sh"), "--prefix", str(prefix),
                       "--version", "v2026.1215.1"]
            subprocess.run(command, env=env, check=True, capture_output=True)
            binary = prefix / "bin/douve"
            original = binary.read_bytes()
            archive.write_bytes(b"tampered")
            result = subprocess.run(command, env=env, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(binary.read_bytes(), original)
            self.assertNotIn(str(directory).encode(), result.stderr)

            for entries in ([], [("other", b"x")], [("douve", b"a"), ("douve", b"b")]):
                with self.subTest(entries=entries):
                    self.fixture_archive(directory, entries=entries)
                    self.assertNotEqual(subprocess.run(command, env=env, capture_output=True).returncode, 0)
                    self.assertEqual(binary.read_bytes(), original)

            archive = self.fixture_archive(directory)
            valid = (directory / "SHA256SUMS").read_text()
            for sums in ("", valid + valid, "not-a-hash  " + archive.name + "\n", valid.rstrip() + " extra\n"):
                with self.subTest(sums=sums):
                    (directory / "SHA256SUMS").write_text(sums)
                    self.assertNotEqual(subprocess.run(command, env=env, capture_output=True).returncode, 0)
                    self.assertEqual(binary.read_bytes(), original)
            (directory / "SHA256SUMS").unlink()
            self.assertNotEqual(subprocess.run(command, env=env, capture_output=True).returncode, 0)
            self.assertEqual(binary.read_bytes(), original)
            self.fixture_archive(directory)
            invalid_prefix = directory / "not-a-directory"
            invalid_prefix.write_text("fixture")
            failure = subprocess.run(
                ["sh", str(ROOT / "install.sh"), "--version", "v2026.1215.1",
                 "--prefix", str(invalid_prefix)], env=env, capture_output=True)
            self.assertNotEqual(failure.returncode, 0)
            self.assertNotIn(str(directory).encode(), failure.stderr)

            for link_type in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                with self.subTest(link_type=link_type):
                    with tarfile.open(archive, "w:gz") as tar:
                        target = tarfile.TarInfo("target")
                        target.size = 1
                        tar.addfile(target, io.BytesIO(b"x"))
                        link = tarfile.TarInfo("douve")
                        link.type, link.linkname = link_type, "target"
                        tar.addfile(link)
                    (directory / "SHA256SUMS").write_text(
                        f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
                    self.assertNotEqual(subprocess.run(command, env=env, capture_output=True).returncode, 0)
                    self.assertEqual(binary.read_bytes(), original)

    def test_installer_rejects_bad_versions_platforms_and_truncated_stream(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            self.fixture_archive(directory)
            env = self.installer_fixture(directory)
            prefix = directory / "prefix"
            command = ["sh", str(ROOT / "install.sh"), "--prefix", str(prefix)]
            for version in ("v2026.229.1", "v2026.431.1", "v2026.1200.1",
                            "v2026.1215.0", "v2026.01215.1", "../bad"):
                with self.subTest(version=version):
                    result = subprocess.run(command + ["--version", version], env=env, capture_output=True)
                    self.assertNotEqual(result.returncode, 0)
            result = subprocess.run(command, env=dict(env, FAKE_MACHINE="unsupported"), capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            result = subprocess.run(command, env=dict(env, LATEST_URL="https://example.invalid/tag/v2026.1215.1"),
                                    capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            script = (ROOT / "install.sh").read_bytes()
            for offset in (0, 1, len(script) // 2, script.rfind(b'main "$@"')):
                with self.subTest(offset=offset):
                    subprocess.run(["sh", "-s", "--", "--prefix", str(prefix)],
                                   input=script[:offset], env=env, capture_output=True)
                    self.assertFalse(prefix.exists())

    def test_rejects_invalid_package_version(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts/package.py"), "--version", "../bad",
             "--output", "/unused"], capture_output=True,
        )
        self.assertNotEqual(result.returncode, 0)

    @unittest.skipUnless(os.environ.get("DOUVE_TEST_ARCHIVES"), "real archives not supplied")
    def test_installs_real_packaged_archive(self):
        source = Path(os.environ["DOUVE_TEST_ARCHIVES"])
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            for path in source.iterdir():
                shutil.copyfile(path, directory / path.name)
            env = self.installer_fixture(directory)
            env.update(FAKE_SYSTEM=platform.system(), FAKE_MACHINE=platform.machine())
            prefix = directory / "prefix"
            command = ["sh", str(ROOT / "install.sh"), "--version", "v2026.1215.1", "--prefix", str(prefix)]
            subprocess.run(command, env=env, check=True, capture_output=True)
            binary = prefix / "bin/douve"
            self.assertEqual(subprocess.check_output([binary, "--version"], text=True).strip(), "douve 2026.1215.1")
            original = binary.read_bytes()
            for archive in directory.glob("douve_*.tar.gz"):
                archive.write_bytes(b"tampered")
            self.assertNotEqual(subprocess.run(command, env=env, capture_output=True).returncode, 0)
            self.assertEqual(binary.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
