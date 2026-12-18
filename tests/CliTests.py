"""Exercise the shipped CLI as a separate Windows process, including its reports."""
import argparse
import csv
import hashlib
import io
import json
import os
import pathlib
import re
import signal
import shutil
import subprocess
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
EXE = None


class CommandLine(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="OpenHashTab-cli-")
        self.addCleanup(self.temporary.cleanup)
        self.root = pathlib.Path(self.temporary.name)

    def run_cli(self, *arguments, code=0):
        result = subprocess.run([str(EXE), *map(str, arguments)], cwd=self.root,
                                capture_output=True, encoding="utf-8", timeout=60)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        return result

    def test_every_algorithm_matches_an_existing_independent_fixture(self):
        catalog = self.run_cli("algorithms").stdout.splitlines()
        names = {line.split("\t")[0] for line in catalog}
        self.assertEqual(len(names), 61)
        fixtures = {}
        triples = r'\{\s*"([^"\n]+)",\s*"([^"\n]*)",\s*"([0-9a-fA-F]+)"\s*\}'
        for name, message, expected in re.findall(triples, (ROOT / "tests/CoreTests.cpp").read_text()):
            if name in names and message in ("", "abc", "123456789"):
                fixtures.setdefault(name, (message.encode(), expected.lower()))
        for filename in ("OfficialHashVectors.h", "ExtendedHashVectors.h"):
            source = (ROOT / "tests" / filename).read_text()
            source = re.sub(r'"\s*\n\s*"', '', source)  # Adjacent C++ string literals.
            for name, message, expected in re.findall(triples, source):
                if name in names and len(message) <= 512:
                    fixtures.setdefault(name, (bytes.fromhex(message), expected.lower()))
        self.assertEqual(names, fixtures.keys(), "CLI catalog must have independently sourced known answers")
        path = self.root / "файл с пробелами 📄.bin"
        for name in sorted(names):
            with self.subTest(algorithm=name):
                data, expected = fixtures[name]
                path.write_bytes(data)
                rows = json.loads(self.run_cli("hash", "--algorithm", name, path).stdout)["results"]
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["path"], str(path))
                self.assertEqual(rows[0]["algorithm"], name)
                self.assertEqual(rows[0]["status"], "computed")
                self.assertEqual(rows[0]["actual"], expected)

    def test_verify_and_comparison_exit_codes(self):
        (self.root / "one").write_bytes(b"abc")
        (self.root / "two").write_bytes(b"abcd")
        digest = hashlib.sha256(b"abc").hexdigest()
        checksum = self.root / "checks.sha256"
        checksum.write_text(digest.upper() + " *one\n", encoding="utf-8")
        result = json.loads(self.run_cli("verify", checksum).stdout)["results"][0]
        self.assertEqual(result["status"], "match")
        self.assertEqual(result["expected"], digest)
        self.assertEqual(result["actual"], digest)
        self.run_cli("compare", "one", "one")
        self.run_cli("compare", "one", "two", code=1)
        checksum.write_text("0" * 64 + " *one\n", encoding="utf-8")
        self.run_cli("verify", checksum, code=1)
        checksum.write_text(digest + " *missing\n", encoding="utf-8")
        result = json.loads(self.run_cli("verify", checksum, code=3).stdout)["results"][0]
        self.assertEqual(result["status"], "error")
        self.assertTrue(result["error"])
        self.assertEqual(result["actual"], "")

    def test_verify_relative_path_spellings(self):
        (self.root / "sub").mkdir()
        (self.root / "sub" / "file").write_bytes(b"abc")
        digest = hashlib.sha256(b"abc").hexdigest()
        checksum = self.root / "checks.sha256"
        names = ["sub/file", r".\sub\file", "./sub/file", r"sub/./file", r"sub/..\sub/file"]
        checksum.write_text("".join(f"{digest} *{name}\n" for name in names), encoding="utf-8")
        rows = json.loads(self.run_cli("verify", checksum, code=3).stdout)["results"]
        self.assertEqual([(r["path"], r["status"]) for r in rows],
                         list(zip(names, ["match", "match", "match", "match", "error"])))

    def test_verify_hash_prefixed_sfv_name_and_gnu_comment(self):
        for name in ("ordinary", "#cover.bin"):
            (self.root / name).write_bytes(b"abc")
        checksum = self.root / "checks.txt"
        for names in (["ordinary", "#cover.bin"], ["#cover.bin", "ordinary"], ["#cover.bin"]):
            with self.subTest(names=names):
                checksum.write_text("".join(f"{name} 352441c2\n" for name in names), encoding="utf-8")
                rows = json.loads(self.run_cli("verify", "--algorithm", "CRC32", checksum).stdout)["results"]
                self.assertEqual([(r["path"], r["status"]) for r in rows], [(name, "match") for name in names])
        checksum.write_text("# generated by build 12345678\n352441c2 *ordinary\n", encoding="utf-8")
        rows = json.loads(self.run_cli("verify", "--algorithm", "CRC32", checksum).stdout)["results"]
        self.assertEqual([(r["path"], r["status"]) for r in rows], [("ordinary", "match")])

    def test_csv_json_and_progress_are_separate(self):
        name = "=1+2,пример.bin"
        (self.root / name).write_bytes(b"abc")
        result = self.run_cli("hash", "--format", "csv", "--progress", name)
        rows = list(csv.DictReader(io.StringIO(result.stdout)))
        self.assertEqual(rows[0]["path"], "'" + name)
        self.assertEqual(rows[0]["path_exact"], "UTF-8:" + name)
        self.assertEqual(rows[0]["actual"], hashlib.sha256(b"abc").hexdigest())
        self.assertTrue(result.stderr.endswith("3/3 bytes\n"), result.stderr)
        data = json.loads(self.run_cli("hash", name).stdout)
        self.assertEqual(data["schema_version"], 1)
        self.assertEqual(data["results"][0]["path"], name)

    def test_multiple_algorithms_one_pass(self):
        for payload in (b"", b"x" * (1024 * 1024 + 3)):
            (self.root / "one").write_bytes(payload)
            result = self.run_cli("hash", "--progress", "--algorithms", "SHA-256,BLAKE3,sha-256", "one")
            rows = json.loads(result.stdout)["results"]
            single = json.loads(self.run_cli("hash", "--algorithm", "BLAKE3", "one").stdout)["results"][0]
            self.assertEqual([r["algorithm"] for r in rows], ["SHA-256", "BLAKE3"])
            self.assertEqual(rows[0]["actual"], hashlib.sha256(payload).hexdigest())
            self.assertEqual(rows[1], single)
            self.assertTrue(result.stderr.endswith(f"{len(payload)}/{len(payload)} bytes\n"))
        for args in (("--algorithms", "MD5,unknown"), ("--algorithms", "MD5,,SHA-1"),
                     ("--algorithms", "MD5,", "--progress"), ("--algorithms", "SHA-1", "--algorithm", "MD5"),
                     ("--algorithm", "MD5", "--algorithms", "SHA-1")):
            self.run_cli("hash", *args, "missing", code=2)
        self.run_cli("compare", "--algorithms", "MD5", "one", "one", code=2)

    def test_manifest_round_trip_and_exclusion(self):
        folder = self.root / "folder"
        sub = folder / "вложенная папка"
        sub.mkdir(parents=True)
        (sub / "12").write_bytes(b"abc")
        (folder / "empty").write_bytes(b"")
        checksum = folder / "checks.sha256"
        for _ in range(2):
            self.run_cli("manifest", "--output", checksum, folder)
            lines = checksum.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            self.assertIn(f"{hashlib.sha256(b'abc').hexdigest()} *вложенная папка/12", lines)
        moved = folder.rename(self.root / "moved")
        self.run_cli("verify", moved / checksum.name)
        (moved / "empty").write_bytes(b"x")
        self.run_cli("verify", moved / checksum.name, code=1)
        self.run_cli("manifest", "--algorithm", "BLAKE3", "--output", "all.blake3", moved)
        self.run_cli("verify", "--algorithm", "BLAKE3", "all.blake3")
        self.run_cli("verify", "--algorithm", "SHA-256", "all.blake3", code=3)

    def test_manifest_rejects_ambiguous_output_before_hashing(self):
        source = self.root / "input.txt"
        source.write_bytes(b"abc")
        previous = self.root / "checks.sha256"
        for suffix in (".", " ", ":other"):
            with self.subTest(suffix=suffix):
                previous.write_bytes(b"previous")
                result = self.run_cli("manifest", "--progress", "--output", previous.name + suffix, source, code=3)
                self.assertNotIn("3/3 bytes", result.stderr)
                self.assertEqual(previous.read_bytes(), b"previous")
                self.assertEqual(list(self.root.glob(".openhashtab-*.tmp")), [])

    def test_manifest_normalizes_relative_and_extended_paths(self):
        folder = self.root / "данные"
        folder.mkdir()
        (folder / "sample").write_bytes(b"abc")
        checksum = self.root / "checks.sha256"
        for output in (r"данные\..\checks.sha256", "\\\\?\\" + str(checksum)):
            self.run_cli("manifest", "--output", output, folder)
            self.run_cli("verify", output)
            self.assertEqual(checksum.read_text(encoding="utf-8").splitlines(),
                             [f"{hashlib.sha256(b'abc').hexdigest()} *данные/sample"])

    def test_manifest_distinguishes_case_from_file_identity(self):
        folder = self.root / "folder"
        folder.mkdir()
        (folder / "data").write_bytes(b"abc")
        original = folder / "S.sha256"
        original.write_bytes(b"previous")
        output = folder / "s.sha256"
        if output.exists():
            self.run_cli("manifest", "--output", output, folder)
            self.assertEqual(original.read_text(encoding="utf-8").splitlines(),
                             [f"{hashlib.sha256(b'abc').hexdigest()} *data"])
        else:
            self.run_cli("manifest", "--output", output, folder, code=3)
            self.assertFalse(output.exists())
            self.assertEqual(original.read_bytes(), b"previous")

    def test_invalid_manifest_preserves_previous_file(self):
        old = self.root / "old.sha256"
        old.write_bytes(b"old")
        (self.root / "empty").mkdir()
        for source in ("old.sha256", "missing", "empty"):
            self.run_cli("manifest", "--output", old, source, code=3)
            self.assertEqual(old.read_bytes(), b"old")
        self.run_cli("manifest", "--output", "empty/checks.sha256", old, code=3)
        self.assertFalse((self.root / "empty" / "checks.sha256").exists())
        self.run_cli("manifest", old, code=2)
        self.run_cli("manifest", "--output", old, old, old, code=2)
        self.run_cli("manifest", "--algorithms", "SHA-256", "--output", old, old, code=2)
        self.run_cli("hash", "--output", old, old, code=2)

    def test_lossless_paths(self):
        for name in ("=same", "'=same"):
            (self.root / name).write_bytes(b"abc")
        data = self.run_cli("hash", "--format", "csv", "=same", "'=same")
        rows = list(csv.DictReader(io.StringIO(data.stdout)))
        self.assertEqual(rows[0]["path"], rows[1]["path"])
        self.assertEqual([r["path_exact"] for r in rows], ["UTF-8:=same", ""])
        names = self.root / "names"
        names.mkdir()
        (names / "\ufffd.txt").write_bytes(b"abc")
        (names / "\ud800.txt").write_bytes(b"xyz")
        rows = json.loads(self.run_cli("hash", "names").stdout)["results"]
        self.assertEqual(len(rows), 2)
        self.assertEqual(len({r.get("path_exact") or r["path"] for r in rows}), 2)
        self.assertTrue(any("d800" in r.get("path_exact", "") for r in rows))
        self.run_cli("manifest", "--output", "bad.sha256", names, code=3)
        self.assertFalse((self.root / "bad.sha256").exists())

    def test_incomplete_installation_returns_an_operation_error(self):
        copy = shutil.copy2(EXE, self.root)
        result = subprocess.run([str(copy), "algorithms"], cwd=self.root, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 3)
        self.assertIn(b"DLL", result.stderr)

    def test_options_and_literal_paths(self):
        (self.root / "--algorithm").write_bytes(b"abc")
        self.run_cli("hash", "--", "--algorithm")
        self.run_cli("--help")
        self.run_cli("--version")
        for arguments in ((), ("bad",), ("hash",), ("hash", "--algorithm"),
                          ("hash", "--algorithm", "unknown", "file"),
                          ("hash", "--format", "xml", "file"), ("hash", "--bad", "file"),
                          ("compare", "one"), ("verify", "one", "two"), ("hash", "")):
            with self.subTest(arguments=arguments):
                self.run_cli(*arguments, code=2)
        self.run_cli("hash", "missing", code=3)

    def test_folder_missing_entries_and_empty_directories(self):
        left, right = self.root / "left", self.root / "right"
        (left / "empty").mkdir(parents=True)
        (right / "empty").mkdir(parents=True)
        (left / "only-left").write_bytes(b"a")
        (right / "only-right").write_bytes(b"b")
        rows = json.loads(self.run_cli("compare", left, right, code=1).stdout)["results"]
        by_path = {row["path"]: row for row in rows}
        self.assertEqual(by_path["empty/"]["status"], "match")
        self.assertEqual(by_path["only-left"]["status"], "missing_right")
        self.assertEqual(by_path["only-right"]["status"], "missing_left")

    def test_ctrl_break_publishes_cancelled_report(self):
        path = self.root / "large.bin"
        with path.open("wb") as stream:
            stream.seek(64 * 1024 * 1024 - 1)
            stream.write(b"\0")
        process = subprocess.Popen([str(EXE), "hash", "--algorithm", "Ascon-Hash256", "--progress", str(path)],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8",
                                   creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
        try:
            # The first progress record is emitted after the handler is installed.
            first = process.stderr.readline()
            self.assertRegex(first, r"\d+/\d+ bytes")
            process.send_signal(signal.CTRL_BREAK_EVENT)
            output, error = process.communicate(timeout=15)
            self.assertEqual(process.returncode, 4, output + error)
            row = json.loads(output)["results"][-1]
            self.assertEqual(row["status"], "cancelled")
            self.assertEqual(row["actual"], "")
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()

    def test_ctrl_break_during_report_finishes_json(self):
        (self.root / "one").write_bytes(b"abc")
        process = subprocess.Popen([str(EXE), "hash"] + ["one"] * 800, cwd=self.root, bufsize=0,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)
        try:
            first = process.stdout.read(1)
            self.assertEqual(first, b"{")
            process.send_signal(signal.CTRL_BREAK_EVENT)
            time.sleep(0.2)  # Allow the console handler to run while the pipe is full.
            output, error = process.communicate(timeout=15)
            self.assertEqual(process.returncode, 4, error)
            self.assertEqual(len(json.loads(first + output)["results"]), 800)
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=pathlib.Path, required=True)
    args, remaining = parser.parse_known_args()
    EXE = args.exe.resolve(strict=True)
    if os.name != "nt":
        parser.error("Run these integration tests on Windows.")
    unittest.main(argv=[__file__, *remaining], verbosity=2)
