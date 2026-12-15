import hashlib
import importlib.util
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parent.parent


class DistributionTests(unittest.TestCase):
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

    def test_formula_hashes_and_rejects_overwrite(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            for target in ("darwin_arm64", "linux_amd64", "linux_arm64"):
                (directory / f"douve_1.2.3_{target}.tar.gz").write_bytes(target.encode())
            output = directory / "douve.rb"
            command = [sys.executable, str(ROOT / "scripts/homebrew-formula.py"),
                       "--version", "1.2.3", "--archives", str(directory),
                       "--base-url", "https://example.com/releases", "--output", str(output)]
            subprocess.run(command, check=True)
            formula = output.read_text()
            for target in ("darwin_arm64", "linux_amd64", "linux_arm64"):
                self.assertIn(hashlib.sha256(target.encode()).hexdigest(), formula)
                self.assertIn(f"https://example.com/releases/douve_1.2.3_{target}.tar.gz", formula)
            result = subprocess.run(command, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(formula, output.read_text())

    def test_rejects_invalid_package_version(self):
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts/package.py"), "--version", "../bad",
             "--output", "/unused"], capture_output=True,
        )
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
