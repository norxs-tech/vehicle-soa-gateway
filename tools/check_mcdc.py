#!/usr/bin/env python3
"""Measure MC/DC of the unit tests with Clang 18 and compare it with the coverage record.

    python3 tools/check_mcdc.py [build directory]

Builds the tests with -fcoverage-mcdc, runs them and reads the result of llvm-cov. In a decision
with several conditions, each condition has to be shown to decide the outcome alone. A decision
with one condition has to have been true and false. The exceptions are the rows of the table in
docs/coverage-record.md.

Exit code 0: complete except for the listed decisions. 1: something is open that is not listed,
or a listed decision is complete now. 2: the build or a test has failed.

SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
Copyright (c) 2026 norxs Technology LLC. All rights reserved.
"""
import json
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
RECORD = ROOT / 'docs' / 'coverage-record.md'
OPTIONS = ['-DBUILD_TESTS=ON']
PROGRAMS = ['soa_gateway_tests', 'safety_arbitrator_tests']
SCOPE = r'(?:src|include)/'

FLAGS = '-O0 -g -fprofile-instr-generate -fcoverage-mapping -fcoverage-mcdc'


def run(command, **options):
    """Runs a command. Prints its output and stops the program if it fails."""
    result = subprocess.run([str(part) for part in command], capture_output=True, text=True, **options)
    if result.returncode != 0:
        print(result.stdout[-3000:], result.stderr[-3000:], sep='\n')
        sys.exit(2)
    return result.stdout


def text_of(lines, area):
    """Source text of an area (line, column, last line, column after the end), in one line."""
    first, start, last, end = area
    if first == last:
        return ' '.join(lines[first - 1][start - 1:end - 1].split())
    parts = [lines[first - 1][start - 1:], *lines[first:last - 1], lines[last - 1][:end - 1]]
    return ' '.join(' '.join(parts).split())


def measure(build):
    """Builds and runs the tests. Returns the decisions: (file, line, text, conditions, open ones)."""
    run(['cmake', '-S', ROOT, '-B', build, '-G', 'Ninja', '-DCMAKE_BUILD_TYPE=Debug', *OPTIONS,
         '-DCMAKE_C_COMPILER=clang-18', '-DCMAKE_CXX_COMPILER=clang++-18',
         f'-DCMAKE_C_FLAGS={FLAGS}', f'-DCMAKE_CXX_FLAGS={FLAGS}'])
    messages = run(['cmake', '--build', build, '--clean-first'])
    # Clang 18 measures decisions with up to six conditions and gives a warning for longer ones.
    skipped = re.findall(rf'{re.escape(str(ROOT))}/{SCOPE}\S+ warning: unsupported MC/DC.*', messages)
    if skipped:
        print('Decisions that cannot be measured:', *skipped, sep='\n')
        sys.exit(2)
    programs = [next(build.rglob(name)) for name in PROGRAMS]
    for old in build.glob('mcdc-*.profraw'):
        old.unlink()
    for program in programs:
        profile = build / f'mcdc-{program.name}.profraw'
        run([program], cwd=build, env={**os.environ, 'LLVM_PROFILE_FILE': str(profile)})
    data = build / 'mcdc.profdata'
    run(['llvm-profdata-18', 'merge', '-sparse', *sorted(build.glob('mcdc-*.profraw')), '-o', data])
    objects = [part for program in programs[1:] for part in ('-object', program)]
    report = json.loads(run(['llvm-cov-18', 'export', '-instr-profile', data, programs[0], *objects]))

    decisions = []
    for entry in report['data'][0]['files']:
        path = pathlib.Path(entry['filename']).resolve()
        name = path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else ''
        if not re.match(SCOPE, name):
            continue
        lines = path.read_text(encoding='utf-8').splitlines()
        several = {}
        for *area, _, kind, conditions in entry.get('mcdc_records', []):
            shown = several.setdefault(tuple(area), [False] * len(conditions))
            several[tuple(area)] = [a or b for a, b in zip(shown, conditions)]
        single = {}
        for first, start, last, end, yes, no, *_ in entry['branches']:
            inside = any((a[0], a[1]) <= (first, start) and (last, end) <= (a[2], a[3]) for a in several)
            area = (first, start, last, end)
            if (not inside) and text_of(lines, area) != 'true':  # while (true) is no decision
                seen = single.get(area, (False, False))
                single[area] = (seen[0] or yes > 0, seen[1] or no > 0)
        decisions += [(name, a[0], text_of(lines, a), len(s), s.count(False)) for a, s in several.items()]
        decisions += [(name, a[0], text_of(lines, a), 1, int(s != (True, True))) for a, s in single.items()]
    return sorted(decisions)


def listed():
    """Decisions of the table in the coverage record: file and source text."""
    text = RECORD.read_text(encoding='utf-8') if RECORD.exists() else ''
    return re.findall(r'^\| `([^`]+)` \| `([^`]+)` \|', text, re.MULTILINE)


def main():
    build = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / 'build' / 'mcdc').resolve()
    decisions = measure(build)
    exceptions = listed()
    findings = 0

    print(f"{'file':40}{'several conditions':>20}{'one condition':>16}")
    totals = [0, 0, 0, 0]
    for name in sorted({file for file, *_ in decisions}):
        several = [(count, missing) for file, _, _, count, missing in decisions if file == name and count > 1]
        single = [missing for file, _, _, count, missing in decisions if file == name and count == 1]
        row = [sum(c - m for c, m in several), sum(c for c, _ in several), single.count(0), len(single)]
        totals = [a + b for a, b in zip(totals, row)]
        print(f"{name:40}{f'{row[0]}/{row[1]}':>20}{f'{row[2]}/{row[3]}':>16}")
    print(f"{'total':40}{f'{totals[0]}/{totals[1]}':>20}{f'{totals[2]}/{totals[3]}':>16}")

    for name, line, text, count, missing in decisions:
        if missing > 0:
            if (name, text) in exceptions:
                exceptions.remove((name, text))
            else:
                findings += 1
                print(f'open: {name}:{line}: {missing} of {count} condition(s): {text}')
    for name, text in exceptions:
        findings += 1
        print(f'listed in {RECORD.name}, but not open: {name}: {text}')
    print(f'{findings} finding(s)')
    return 1 if findings else 0


if __name__ == '__main__':
    sys.exit(main())
