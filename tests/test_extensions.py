# SPDX-License-Identifier: GPL-3.0-or-later
"""All registered sumfile names must select the same algorithm as the writer."""
from pathlib import Path
import re
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]


class ExtensionTests(unittest.TestCase):
    def test_catalog_matches_installer(self):
        source = (ROOT / "OpenHashTab/LegacyAlgorithms/LegacyHasher.cpp").read_text(encoding="utf-8-sig")
        lists = dict(re.findall(r"static const char\* const (\w+_exts)\[\] = \{(.+?)\};", source))
        algorithms = re.findall(r'\{"([^"]+)", \d+, (\w+_exts), ', source)
        self.assertEqual(len(algorithms), 61)
        extensions = {}
        for algorithm, key in algorithms:
            names = re.findall(r'"([^"]+)"', lists[key])
            self.assertTrue(names, algorithm)
            for name in names:
                self.assertNotIn(name.lower(), extensions)
                extensions[name.lower()] = algorithm

        # A compound .<algorithm>.sums filename uses the existing .sums association.
        registered = {"hash", "sums"} | {name.split(".")[-1] for name in extensions}
        package = ET.parse(ROOT / "Setup/Package.wxs")
        descriptions = {entry.find("{*}Extension").get("Id"): entry.get("Description")
                        for entry in package.iterfind(".//{*}ProgId")}
        self.assertEqual(set(descriptions), registered)
        aliases = {"SFV": "CRC32", "xxHash3": "XXH3-64", "xxHash128": "XXH3-128"}
        for name, description in descriptions.items():
            if name in ("sums", "hash"):
                continue
            label = description.removesuffix(" File").removesuffix(" Sum")
            label = aliases.get(label, label).replace("xxHash", "XXH")
            label = label.replace("KangarooTwelve", "K12").replace("ParallelHash", "PH")
            self.assertEqual(label.lower().replace("-", ""), extensions[name].lower().replace("-", ""), name)


if __name__ == "__main__":
    unittest.main()
