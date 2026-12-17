#!/usr/bin/env python3
"""Reject findings, failed extraction and unreviewed execution diagnostics."""
import hashlib
import csv
import json
import pathlib
import sys


# CodeQL 2.27.2's Clang C frontend diagnoses the MSVC ui64 suffix but retains
# its correct uint64 value. Database queries verified all 96 SHA-512 constants,
# the three SIZE_MAX expressions, and Bee2's selected B_PER_S definition.
# Keep this exception limited to those immutable upstream source locations;
# it does not apply to security findings, extractor crashes, or another CLI.
NUMERIC_SUFFIX_DIAGNOSTICS = {
    "Algorithms/mbedtls/mbedtls/library/sha512.c": (
        "1f8f58d70e99a6c5af7b0b339f3941a9d287b4ec58b7db1e03e628314fba9c17",
        {*range(158, 166), *range(170, 178), *range(200, 240)}),
    "Algorithms/bee2/bee2/include/bee2/defs.h": (
        "0942c9acb6bf208d99582fbfc959215591c5878280a113ca9a199172448a072f",
        {397, 399, 401}),
    "Algorithms/bee2/bee2/src/core/mem.c": (
        "8042f6691d6fdf61f7a33fe49bc90502946679356ac887f2285e08c6d753cbcc",
        {556, 580, 583}),
}


# The CLI intentionally reads paths selected by its own caller, with that
# caller's OS permissions. These two read-only opens are not a path sandbox:
# one inspects a file-link target, the other opens the selected checksum file.
# Review only the exact argv-to-read flows, analyzer version and source bytes.
# Other sources, sinks, rule IDs and changed code must still fail admission.
CLI_READ_SOURCES = {
    "OpenHashTab/OpenHashTab/BatchOperations.cpp": "98fbeb9477f0074c21838c87227c80c6fd06d4cd9f56d0f95b124402d450470a",
    "OpenHashTab/CLI/Main.cpp": "86cebb99811f186ad2cb1fbc84d721b23a97b332ea0b64461e5532bc513507ec",
    "OpenHashTab/CLI/CMakeLists.txt": "1845cf0e20b92cc326eb490d2cd29ea6e1315a125595503d23bd3a1ac19b6b97",
}


CLI_FILE_PINS = {
    "2.27.2": CLI_READ_SOURCES,
    "2.27.4": {
        **CLI_READ_SOURCES,
        "OpenHashTab/OpenHashTab/BatchOperations.cpp": "0bd86a6444ccf98825bf5c7e44391b6e875db1d6ecaead78e1a9b78189225a59",
        "OpenHashTab/OpenHashTab/utl.cpp": "95e36e182c591e0d54fe528cd93ae4bec3dd6d14a392bae3c805e67c0022c1c6",
    },
    "2.27.7": {
        "OpenHashTab/CLI/Main.cpp": "44b56c9e0b575c3529827cf7c3ec14e51f2227f537609ecbe0852351ff3f922c",
        "OpenHashTab/CLI/CMakeLists.txt": "1845cf0e20b92cc326eb490d2cd29ea6e1315a125595503d23bd3a1ac19b6b97",
        "OpenHashTab/OpenHashTab/BatchOperations.cpp": "de03d710c53ae613353e80ef27e48bb9845348ab179ecf16093e5b56cabee410",
        "OpenHashTab/OpenHashTab/BatchOperations.h": "fff70ef152d32341052c198c063c17e9eed2fae5ee561b3ce4e144195cef15fc",
        "OpenHashTab/OpenHashTab/utl.cpp": "7584eca7ea72306c5c1475a85117a26ec86215d63d2b37ee28ee5b4cfc11e7d8",
        "OpenHashTab/OpenHashTab/utl.h": "3affc3e1e47cdec8cffa573b050eaf5da8d306fee5e900ec5113dccb3f54021b",
    },
}
# Hash the full ordered list of SARIF (URI, startLine) pairs. Each operation had
# two distinct routes in 2.27.4, including one through the MSVC string library.
CLI_READ_ROUTES_2274 = {
    51: {
        "6f1dbe25da5985daf6a5c00b135b87e93268a1a488c2581c3110d179a83c195d",
        "82d7f3ef80cdff633d619883e8225d8edf555e25cef629f5b5ab5a0b98a0d1be",
    },
    258: {
        "d9555e3ca1323f281d1bb88259e40208345fd62efee7e8164d8c79dad9c3bd16",
        "5029b7aead8bf16f21521ea3beb3d48f867f9ab12c510000d23a1a5ae29f61b6",
    },
}


# Local CLI, 2.27.7. Only the caller selects the input and --output. No
# filename from a checksum record is used to choose the output. BatchOperations
# reads link metadata (52), the old output identity (268) and the list (437).
# SaveMemoryAsFile examines the link (312) and opens its own GUID-named sibling
# for atomic publication (352, 380). Require exact source bytes and every step,
# including the standard-library frames, for each of these six operations.
CLI_FILE_ROUTES_2277 = {
    ("OpenHashTab/OpenHashTab/BatchOperations.cpp", 52): {
        "139ee8140e34132aab3ae2f9ff0b472705dbcf985e9d5fcc1cb4361b0d45aed0",
        "b2995a2821692cdebe9b0fb73b2b05dda9353deb4eacc37fa551aef9b2d09e3a",
    },
    ("OpenHashTab/OpenHashTab/BatchOperations.cpp", 268): {
        "87e2a992d93bdfa38c36611024d8fc2be09fc913a49beb8921116ffeea233c57",
        "d2e01bd5f84a06ccc8a8bf9768355e309e0ff4339d23e646fe743b079b521900",
    },
    ("OpenHashTab/OpenHashTab/BatchOperations.cpp", 437): {
        "87b08bd74719ca8c912b9aa30f18911e0184c8b9cc7583010dead56b71f9612a",
        "c0866d49f22c9e9a1981704ba8a717d061c8c8185a0258f5715e2c8f193fed09",
    },
    ("OpenHashTab/OpenHashTab/utl.cpp", 312): {
        "55c44bd29ea32f5086ec4ef66300934fdb3c9db48c531cfd6d4693d7b2582119",
        "c425d0dc2d9858893fd12efe472dcca5d64879ab58b32d70b3ee0b47b381c94b",
    },
    ("OpenHashTab/OpenHashTab/utl.cpp", 352): {
        "8da77ab0d67bab851f41d02b7a94c0b484540a4ca7ce69ec3b04376a6d08b2eb",
        "da650a90b752644f2eaa5f5079d758c13fb9f9c6c58792da18cd5b00b965f424",
    },
    ("OpenHashTab/OpenHashTab/utl.cpp", 380): {
        "15b72d978622d8e244e17be86cc2296e48e73f4e46bf2c12b0de0ea9895747e4",
        "3af0fa6cfd244a80def08dd41d9b5fbba8217d8c4117ff8ea81edffb1f053e08",
    },
}


def physical_point(location):
    physical = location.get("physicalLocation", {})
    return physical.get("artifactLocation", {}).get("uri"), physical.get("region", {}).get("startLine")


def reviewed_cli_file(result, version, root):
    identifier = result.get("ruleId", result.get("rule", {}).get("id"))
    if version not in CLI_FILE_PINS or identifier != "cpp/path-injection" or result.get("level", "warning") != "warning":
        return False
    locations = result.get("locations", [])
    if len(locations) != 1:
        return False
    sink = physical_point(locations[0])
    if version == "2.27.7":
        if sink not in CLI_FILE_ROUTES_2277:
            return False
        signatures = CLI_FILE_ROUTES_2277[sink]
        source_line = 85
    else:
        if sink[0] != "OpenHashTab/OpenHashTab/BatchOperations.cpp" or sink[1] not in (51, 258):
            return False
        signatures = CLI_READ_ROUTES_2274[sink[1]] if version == "2.27.4" else None
        source_line = 61
    flows = result.get("codeFlows", [])
    if not flows:
        return False
    for flow in flows:
        threads = flow.get("threadFlows", [])
        if not threads:
            return False
        for thread in threads:
            steps = thread.get("locations", [])
            if not steps:
                return False
            route = [physical_point(step.get("location", {})) for step in steps]
            if route[0] != ("OpenHashTab/CLI/Main.cpp", source_line) or route[-1] != sink:
                return False
            if signatures is not None:
                signature = hashlib.sha256(json.dumps(route, separators=(",", ":")).encode()).hexdigest()
                if signature not in signatures:
                    return False
    return all((root / path).is_file() and
               hashlib.sha256((root / path).read_bytes().replace(b"\r\n", b"\n")).hexdigest() == digest
               for path, digest in CLI_FILE_PINS[version].items())


def reviewed_numeric_warning(notification, version, root):
    if (version != "2.27.2" or notification.get("level", "warning") != "warning" or
            notification.get("descriptor", {}).get("id") != "cpp/diagnostics/extraction-warnings"):
        return False
    locations = notification.get("locations", [])
    if len(locations) != 1:
        return False
    location = locations[0].get("physicalLocation", {})
    path = location.get("artifactLocation", {}).get("uri")
    if path not in NUMERIC_SUFFIX_DIAGNOSTICS:
        return False
    digest, lines = NUMERIC_SUFFIX_DIAGNOSTICS[path]
    if (location.get("region", {}).get("startLine") not in lines or
            "error: extra text after expected end of number" not in notification.get("message", {}).get("text", "")):
        return False
    source = root / path
    return (source.is_file() and
            hashlib.sha256(source.read_bytes().replace(b"\r\n", b"\n")).hexdigest() == digest)


def findings(document):
    runs = document.get("runs", [])
    if not runs:
        raise ValueError("SARIF contains no analysis runs")
    failures = 0
    for run in runs:
        reviewed = 0
        components = [run["tool"]["driver"], *run["tool"].get("extensions", [])]
        rules = {rule["id"]: rule for component in components for rule in component.get("rules", [])}
        if not rules:
            raise ValueError("SARIF contains no analyzed rules")
        for invocation in run.get("invocations", []):
            if invocation.get("executionSuccessful") is False:
                raise ValueError("SARIF reports an unsuccessful analysis invocation")
            for notification in invocation.get("toolExecutionNotifications", []):
                identifier = notification.get("descriptor", {}).get("id", "unknown")
                level = notification.get("level", "warning")
                if reviewed_numeric_warning(notification, run["tool"]["driver"].get("semanticVersion"),
                                            pathlib.Path(__file__).resolve().parents[1]):
                    reviewed += 1
                    continue
                if level in ("warning", "error") or identifier == "cpp/diagnostics/failed-extractor-invocations":
                    # Do not print diagnostic snippets: third-party headers may
                    # contain credentials unrelated to the extraction failure.
                    print(f"CodeQL execution diagnostic: {identifier} ({level})")
                    failures += 1
        if reviewed:
            print(f"CodeQL: {reviewed} reviewed ui64 extraction diagnostics; pinned source values verified.")
        for result in run.get("results", []):
            identifier = result.get("ruleId", result.get("rule", {}).get("id"))
            if identifier not in rules:
                raise ValueError(f"SARIF result has no matching rule: {identifier}")
            rule = rules[identifier]
            level = result.get("level", rule.get("defaultConfiguration", {}).get("level", "warning"))
            if level == "warning" and reviewed_cli_file(result, run["tool"]["driver"].get("semanticVersion"),
                                                       pathlib.Path(__file__).resolve().parents[1]):
                print("CodeQL: reviewed local file selection, pinned CLI sources and route verified.")
                continue
            severity = rule.get("properties", {}).get("security-severity", "not assigned")
            print(f"{identifier}: {level}; security severity {severity}; {result['message']['text']}")
            failures += level in ("warning", "error")
    return failures


def diagnostic_findings(rows, version, root):
    failures = 0
    reviewed = 0
    summaries = set()
    detailed = set()
    for row in rows:
        severity, line = int(row['severity']), int(row['line'])
        if severity not in (3, 4, 5) or line < 0:
            raise ValueError('Invalid database diagnostic')
        if severity == 4 and row['message'] == 'There was an error during this compilation':
            summaries.add(row['compilation'])
            continue
        detailed.add(row['compilation'])
        notification = {
            'level': 'warning',
            'descriptor': {'id': 'cpp/diagnostics/extraction-warnings'},
            'message': {'text': 'error: ' + row['message']},
            'locations': [{'physicalLocation': {
                'artifactLocation': {'uri': row['path']}, 'region': {'startLine': line}}}],
        }
        if severity < 5 and reviewed_numeric_warning(notification, version, root):
            reviewed += 1
        else:
            # Print locations, not source snippets or diagnostic contents.
            print(f"CodeQL database diagnostic: {row['path']}:{line} (severity {severity})")
            failures += 1
    for compilation in sorted(summaries - detailed):
        print(f'CodeQL database diagnostic: {compilation} failed without detailed diagnostics')
        failures += 1
    print(f'CodeQL database diagnostics: {reviewed} reviewed; {failures} blocking.')
    return failures


def main(directory, diagnostics=None):
    files = list(pathlib.Path(directory).glob("*.sarif"))
    if not files:
        raise ValueError("CodeQL did not produce an analysis result")
    documents = [json.loads(path.read_text(encoding="utf-8-sig")) for path in files]
    failures = sum(findings(document) for document in documents)
    if diagnostics:
        versions = {run['tool']['driver'].get('semanticVersion') for document in documents for run in document['runs']}
        if len(versions) != 1:
            raise ValueError('Expected one analyzer version for database diagnostics')
        with pathlib.Path(diagnostics).open(encoding='utf-8-sig', newline='') as stream:
            rows = csv.DictReader(stream)
            if rows.fieldnames != ['compilation', 'path', 'line', 'severity', 'message']:
                raise ValueError('Invalid database diagnostic columns')
            failures += diagnostic_findings(rows, versions.pop(), pathlib.Path(__file__).resolve().parents[1])
    print(f"CodeQL: {len(files)} analyses; {failures} blocking findings/diagnostics.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
