# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the actual packager with small stand-ins for MSI and Git archive."""
import hashlib
import io
import json
from pathlib import Path
import posixpath
import re
import runpy
import shutil
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile


ROOT = Path(__file__).resolve().parents[1]


def git_output(command, **kwargs):
    if command[:2] == ["git", "rev-parse"]:
        return "1" * 40
    if command[:2] == ["git", "submodule"]:
        return ""
    if command[:2] != ["git", "archive"]:
        raise AssertionError(command)
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:") as archive:
        archive.add(kwargs["cwd"] / "VERSION", arcname="VERSION")
    return data.getvalue()


class PackageTests(unittest.TestCase):
    def test_custom_install_examples_select_features_covered_by_windows_tests(self):
        installer_tests = (ROOT / "automation/Test-Install.ps1").read_text(encoding="utf-8")
        for name in ("README.en.md", "docs/Usage.md"):
            text = (ROOT / name).read_text(encoding="utf-8")
            examples = re.findall(r'msiexec(?:\.exe)? /i [^\n]+?\.msi"? (.*?) /qn', text)
            self.assertTrue(examples, name)
            for example in examples:
                self.assertIn("ADDLOCAL=ShExt", example, name)
                self.assertIn(" " + example + '"', installer_tests, name)

    def test_bundle_matches_installer_bytes_and_contains_documentation_targets(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ("automation/Package.py", "VERSION", "COPYING", "README.md", "README.en.md",
                         "docs/Usage.md", "Algorithms/extended/README.md", "tests/ExtendedHashVectors.md",
                         "Setup/InstallerLicense.rtf"):
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, root / name)
            for name in ("bee2/bee2/AUTHORS.md", "bee2/bee2/LICENSE.txt", "extended/blake2/COPYING",
                         "extended/ascon/LICENSE", "extended/sphlib/LICENSE", "extended/kupyna/LICENSE",
                         "extended/skein/LICENSE"):
                path = root / "Algorithms" / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"license")
            (root / "docs/screenshots").mkdir()
            for image in (ROOT / "docs/screenshots").glob("*.png"):
                (root / "docs/screenshots" / image.name).touch()
            (root / "installers").mkdir()
            for scope in ("Machine", "User"):
                for arch in ("x64", "ARM64"):
                    (root / "installers" / f"OpenHashTab_{scope}_{arch}.msi").write_bytes(b"initial")

            # Simulate replacement immediately after reading an installer.
            read = Path.read_bytes
            def replace_after_read(path):
                data = read(path)
                if path.suffix == ".msi":
                    path.write_bytes(b"replacement")
                return data
            with patch("subprocess.check_output", git_output), patch.object(Path, "read_bytes", replace_after_read):
                runpy.run_path(str(root / "automation/Package.py"))

            with zipfile.ZipFile(next((root / "candidate").glob("*.zip"))) as bundle:
                installers = json.loads(bundle.read("BUILD.json"))["installers"]
                self.assertEqual(len(installers), 4)
                self.assertEqual(bundle.read("SHA256SUMS.txt").decode(),
                                 "".join(f"{digest}  {name}\n" for name, digest in installers.items()))
                for name, digest in installers.items():
                    self.assertEqual(hashlib.sha256(bundle.read(name)).hexdigest(), digest)
                for name in ("README.md", "README.en.md", "docs/Usage.md", "Algorithms/extended/README.md",
                             "tests/ExtendedHashVectors.md"):
                    for link in re.findall(r"\]\((?!https?://)([^)]+)\)", bundle.read(name).decode()):
                        path = link.split("#")[0]
                        if path:
                            target = posixpath.normpath(posixpath.join(posixpath.dirname(name), path))
                            self.assertIn(target, bundle.namelist(), name)


if __name__ == "__main__":
    unittest.main()
