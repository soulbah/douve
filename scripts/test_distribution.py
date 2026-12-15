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

    def test_installer_verifies_archive_before_replacing_binary(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            machine = platform.machine().lower()
            targets = {("Darwin", "arm64"): "darwin_arm64", ("Linux", "x86_64"): "linux_amd64",
                       ("Linux", "aarch64"): "linux_arm64", ("Linux", "arm64"): "linux_arm64"}
            target = targets[(platform.system(), machine)]
            archive = directory / f"douve_2026.1215.1_{target}.tar.gz"
            with tarfile.open(archive, "w:gz") as tar:
                data = b"synthetic executable"
                info = tarfile.TarInfo("douve")
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            sums = directory / "SHA256SUMS"
            sums.write_text(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
            gh = directory / "gh"
            gh.write_text("""#!/bin/sh
set -eu
if [ "$2" = view ]; then echo v2026.1215.1; exit; fi
while [ "$#" -gt 0 ]; do
  if [ "$1" = --dir ]; then shift; dest=$1; fi
  shift
done
cp "$FIXTURES"/SHA256SUMS "$FIXTURES"/douve_*.tar.gz "$dest"/
""")
            gh.chmod(0o755)
            env = dict(os.environ, PATH=f"{directory}{os.pathsep}{os.environ['PATH']}", FIXTURES=str(directory))
            prefix = directory / "prefix"
            command = ["sh", str(ROOT / "install.sh"), "--prefix", str(prefix)]
            subprocess.run(command, env=env, check=True, capture_output=True)
            binary = prefix / "bin/douve"
            self.assertEqual(binary.read_bytes(), data)
            self.assertTrue((prefix / "share/douve" / archive.name).exists())
            archive.write_bytes(b"tampered")
            result = subprocess.run(command + ["--version", "v2026.1215.1"], env=env, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(binary.read_bytes(), data)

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
            gh = directory / "gh"
            gh.write_text("""#!/bin/sh
set -eu
while [ "$#" -gt 0 ]; do
  if [ "$1" = --dir ]; then shift; dest=$1; fi
  shift
done
cp "$FIXTURES"/SHA256SUMS "$FIXTURES"/douve_*.tar.gz "$dest"/
""")
            gh.chmod(0o755)
            env = dict(os.environ, PATH=f"{directory}{os.pathsep}{os.environ['PATH']}", FIXTURES=str(directory))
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
