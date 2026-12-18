import importlib.util
import copy
import hashlib
import pathlib
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("codeql_gate", pathlib.Path(__file__).resolve().parents[1] / "automation/Check-CodeQL.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class CodeQLResults(unittest.TestCase):
    def test_cli_file_operations_cannot_bypass_findings(self):
        rule = {"id": "cpp/path-injection", "defaultConfiguration": {"level": "warning"}}
        for version in ("2.27.2", "2.27.4", "2.27.7"):
            with self.subTest(version=version):
                driver = {"semanticVersion": version, "rules": [rule]}
                results = []
                for name, line in (("BatchOperations.cpp", 268), ("utl.cpp", 312),
                                   ("utl.cpp", 352), ("utl.cpp", 380)):
                    location = {"physicalLocation": {
                        "artifactLocation": {"uri": "OpenHashTab/OpenHashTab/" + name},
                        "region": {"startLine": line}}}
                    results.append({"ruleId": rule["id"], "locations": [location],
                                    "message": {"text": "fixture"}})
                self.assertEqual(gate.findings({"runs": [{"tool": {"driver": driver}, "results": results}]}), 4)

    def test_extension_rule_without_legacy_rule_index(self):
        sarif = {"runs": [{"tool": {"driver": {"name": "CodeQL"}, "extensions": [{"rules": [
            {"id": "cpp/example", "properties": {"security-severity": "9.8"}}]}]}, "results": [
            {"rule": {"id": "cpp/example", "index": 0, "toolComponent": {"index": 0}},
             "level": "error", "message": {"text": "fixture"}}]}]}
        self.assertEqual(gate.findings(sarif), 1)

    def test_driver_rule_uses_default_warning_level(self):
        sarif = {"runs": [{"tool": {"driver": {"rules": [{"id": "actions/example"}]}}, "results": [
            {"ruleId": "actions/example", "ruleIndex": 0, "message": {"text": "fixture"}}]}]}
        self.assertEqual(gate.findings(sarif), 1)

    def test_successful_analysis_without_findings(self):
        self.assertEqual(gate.findings({"runs": [{"tool": {"driver": {"rules": [{"id": "example"}]}}}]}), 0)

    def test_failed_empty_analysis_cannot_pass(self):
        for document in ({"runs": []}, {"runs": [{"tool": {"driver": {"rules": []}}}]}):
            with self.subTest(document=document), self.assertRaises(ValueError):
                gate.findings(document)

    def test_unresolved_rule_cannot_pass(self):
        with self.assertRaisesRegex(ValueError, "no matching rule"):
            gate.findings({"runs": [{"tool": {"driver": {"rules": [{"id": "example"}]}}, "results": [
                {"ruleId": "missing", "message": {"text": "fixture"}}]}]})

    def test_missing_file_cannot_pass(self):
        with tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError):
            gate.main(directory)

    def test_unsuccessful_invocation_cannot_pass(self):
        with self.assertRaisesRegex(ValueError, "unsuccessful"):
            gate.findings({"runs": [{"tool": {"driver": {"rules": [{"id": "example"}]}},
                                    "invocations": [{"executionSuccessful": False}]}]})

    def test_extraction_diagnostic_cannot_pass(self):
        for level, identifier in (("error", "extraction"), ("warning", "extraction"),
                                  ("note", "cpp/diagnostics/failed-extractor-invocations")):
            with self.subTest(level=level):
                self.assertEqual(gate.findings({"runs": [{"tool": {"driver": {"rules": [{"id": "example"}]}},
                    "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": [
                        {"level": level, "descriptor": {"id": identifier}}]}]}]}), 1)

    def test_numeric_exception_requires_exact_reviewed_context(self):
        source = b"unsigned long long x = 1ui64;\n"
        notification = {
            "descriptor": {"id": "cpp/diagnostics/extraction-warnings"},
            "message": {"text": "error: extra text after expected end of number"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": "known.c"}, "region": {"startLine": 7}}}],
        }
        reviewed = {"known.c": (hashlib.sha256(source).hexdigest(), {7})}
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(gate.NUMERIC_SUFFIX_DIAGNOSTICS, reviewed, clear=True):
            root = pathlib.Path(directory)
            path = root / "known.c"
            path.write_bytes(source)
            self.assertTrue(gate.reviewed_numeric_warning(notification, "2.27.2", root))
            for version in (None, "2.27.1", "2.27.3"):
                self.assertFalse(gate.reviewed_numeric_warning(notification, version, root))
            changed = []
            for level in ("error", "note"):
                item = copy.deepcopy(notification)
                item["level"] = level
                changed.append(item)
            item = copy.deepcopy(notification)
            item["descriptor"]["id"] = "cpp/diagnostics/failed-extractor-invocations"
            changed.append(item)
            item = copy.deepcopy(notification)
            item["message"]["text"] = "error: missing function body"
            changed.append(item)
            for uri in ("other.c", "../known.c"):
                item = copy.deepcopy(notification)
                item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = uri
                changed.append(item)
            item = copy.deepcopy(notification)
            item["locations"][0]["physicalLocation"]["region"]["startLine"] = 8
            changed.append(item)
            item = copy.deepcopy(notification)
            item["locations"] *= 2
            changed.append(item)
            for item in changed:
                with self.subTest(notification=item):
                    self.assertFalse(gate.reviewed_numeric_warning(item, "2.27.2", root))
            path.write_bytes(source.replace(b"\n", b"\r\n"))
            self.assertTrue(gate.reviewed_numeric_warning(notification, "2.27.2", root))
            path.write_bytes(source.replace(b"1ui64", b"2ui64"))
            self.assertFalse(gate.reviewed_numeric_warning(notification, "2.27.2", root))
            path.unlink()
            self.assertFalse(gate.reviewed_numeric_warning(notification, "2.27.2", root))

    def test_system_header_errors_cannot_pass(self):
        rows = [{'compilation': 'one', 'path': 'C:/SDK/oaidl.h', 'line': '588', 'severity': '4',
                 'message': "class 'tagVARIANT' has no member 'vt'"}]
        self.assertEqual(gate.diagnostic_findings(rows, '2.27.2', pathlib.Path('.')), 1)

    def test_database_summary_requires_reviewed_underlying_diagnostic(self):
        source = b'unsigned long long x = 1ui64;\n'
        summary = {'compilation': 'one', 'path': 'known.c', 'line': '0', 'severity': '4',
                   'message': 'There was an error during this compilation'}
        detail = dict(summary, line='7', message='extra text after expected end of number')
        reviewed = {'known.c': (hashlib.sha256(source).hexdigest(), {7})}
        with tempfile.TemporaryDirectory() as directory, mock.patch.dict(gate.NUMERIC_SUFFIX_DIAGNOSTICS, reviewed, clear=True):
            root = pathlib.Path(directory)
            (root / 'known.c').write_bytes(source)
            self.assertEqual(gate.diagnostic_findings([summary], '2.27.2', root), 1)
            self.assertEqual(gate.diagnostic_findings([summary, detail], '2.27.2', root), 0)
            self.assertEqual(gate.diagnostic_findings([summary, detail], '2.27.3', root), 1)
            self.assertEqual(gate.diagnostic_findings([summary, dict(detail, severity='5')], '2.27.2', root), 1)
            self.assertEqual(gate.diagnostic_findings([dict(summary, severity='5'), detail], '2.27.2', root), 1)
            self.assertEqual(gate.diagnostic_findings([summary, dict(detail, compilation='two')], '2.27.2', root), 1)
            with self.assertRaises(ValueError):
                gate.diagnostic_findings([dict(detail, severity='-1')], '2.27.2', root)
