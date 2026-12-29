#!/usr/bin/env python3
# SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
# (c) 2026 norxs Technology LLC. All rights reserved.
"""Writes the result of a test run in the in-toto format "test result", version 0.1.

The release workflow signs this file for the source archive. Everybody can then check which tests
have passed on which processor.
Format: https://github.com/in-toto/attestation/blob/main/spec/predicates/test-result.md

Usage: in_toto_result.py RESULTS OUTPUT [NAME=VALUE ...]

RESULTS is the JUnit XML file of CTest or pytest. The pairs are added to the description of the
machine, for example "compiler=g++ 13.3.0"; a pair without a value is left out. The program runs in
GitHub Actions and reads the variables of the workflow.

Exit code 0: every test has run and passed. 1: at least one has not, or there is none. The file is
written either way.
"""

from __future__ import annotations

import json
import os
import pathlib
import platform
import sys
import xml.etree.ElementTree as ET


def read_results(path: pathlib.Path) -> tuple[list[str], list[str], list[str]]:
    """Return the names of the tests that have passed, that did not run, and that have failed."""
    passed: list[str] = []
    not_run: list[str] = []
    failed: list[str] = []
    for case in ET.parse(path).iter("testcase"):
        name, group = case.get("name", ""), case.get("classname", "")
        title = name if group in ("", name) else f"{group}.{name}"
        if case.find("failure") is not None or case.find("error") is not None:
            failed.append(title)
        elif case.find("skipped") is not None or case.get("status", "run") != "run":
            not_run.append(title)
        else:
            passed.append(title)
    return passed, not_run, failed


def main() -> int:
    """Read the results of the tests and write the statement about them."""
    if len(sys.argv) < 3 or not all("=" in pair for pair in sys.argv[3:]):
        sys.exit(__doc__)
    passed, not_run, failed = read_results(pathlib.Path(sys.argv[1]))
    complete = bool(passed) and not not_run and not failed
    project = f"{os.environ['GITHUB_SERVER_URL']}/{os.environ['GITHUB_REPOSITORY']}"
    machine = {
        "os": platform.freedesktop_os_release()["PRETTY_NAME"],
        "cpu": platform.machine(),
        **dict(pair.split("=", 1) for pair in sys.argv[3:] if not pair.endswith("=")),
    }
    statement = {
        "result": "PASSED" if complete else "FAILED",
        "configuration": [
            {
                "name": os.environ["GITHUB_WORKFLOW_REF"].partition("@")[0],
                "uri": f"git+{project}@{os.environ['GITHUB_REF']}",
                "digest": {"gitCommit": os.environ["GITHUB_SHA"]},
                "annotations": machine,
            }
        ],
        "url": f"{project}/actions/runs/{os.environ['GITHUB_RUN_ID']}",
        "passedTests": passed,
        "warnedTests": not_run,
        "failedTests": failed,
    }
    pathlib.Path(sys.argv[2]).write_text(json.dumps(statement, indent=2) + "\n", encoding="utf-8")
    print(
        f"{machine['os']}, {machine['cpu']}: "
        f"{len(passed)} passed, {len(not_run)} not run, {len(failed)} failed"
    )
    return 0 if complete else 1


if __name__ == "__main__":
    sys.exit(main())
