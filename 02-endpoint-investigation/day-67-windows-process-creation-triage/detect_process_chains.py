#!/usr/bin/env python3
"""Day 67: safe, training-only Windows 4688 parent-child triage.

The inputs must be normalized, synthetic, non-sensitive JSONL. The program never
collects, exports, or evaluates Windows commands. It reports names only.
"""
from __future__ import annotations

import argparse
import json
import ntpath
from collections import Counter
from datetime import datetime
from pathlib import Path

OFFICE = frozenset({'winword.exe', 'excel.exe', 'powerpnt.exe', 'outlook.exe'})
SCRIPTING = frozenset({'powershell.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe'})
FIELDS = frozenset({'EventID', 'TimeCreated', 'NewProcessName', 'CreatorProcessName'})


def process_name(path: str) -> str:
    if not isinstance(path, str):
        raise ValueError('Process name must be a string')
    # Windows basename, including on a non-Windows Python host.
    return ntpath.basename(path.strip().strip('"').replace('/', '\\')).lower()


def validate(event: dict, line: int) -> dict:
    if not isinstance(event, dict) or set(event) != FIELDS:
        raise ValueError(f'line {line}: unexpected fields or missing required fields')
    if type(event['EventID']) is not int or event['EventID'] != 4688:
        raise ValueError(f'line {line}: expected EventID 4688')
    stamp = event['TimeCreated']
    if not isinstance(stamp, str):
        raise ValueError(f'line {line}: invalid timestamp')
    try:
        t = datetime.fromisoformat(stamp.replace('Z', '+00:00'))
    except ValueError as err:
        raise ValueError(f'line {line}: invalid timestamp') from err
    if not t.tzinfo or t.utcoffset() is None:
        raise ValueError(f'line {line}: timestamp must have timezone')
    parent, child = event['CreatorProcessName'], event['NewProcessName']
    if not isinstance(parent, str) or not isinstance(child, str):
        raise ValueError(f'line {line}: process names must be strings')
    if len(parent) > 260 or len(child) > 260 or not child.strip():
        raise ValueError(f'line {line}: invalid process fields')
    return {
        'parent': process_name(parent),
        'child': process_name(child),
        'timestamp': t.isoformat(),
    }


def read_events(path: Path) -> list[dict]:
    result = []
    with path.open('r', encoding='utf-8') as f:
        for i, line in enumerate(f, 1):
            if line.strip():
                try:
                    event = json.loads(line)
                except json.JSONDecodeError as err:
                    raise ValueError(f'line {i}: invalid JSON') from err
                result.append(validate(event, i))
    return result


def analyze(events: list[dict]) -> dict:
    findings = []
    missing_parent = 0
    for number, event in enumerate(events, 1):
        parent, child = event['parent'], event['child']
        if not parent:
            missing_parent += 1
            continue
        if parent in OFFICE and child in SCRIPTING:
            findings.append({
                'sample_record': number, 'parent': parent, 'child': child,
                'classification': 'review_required_not_confirmed_attack',
            })
    pairs = Counter((f['parent'], f['child']) for f in findings)
    return {
        'events_analyzed': len(events),
        'flagged_events': len(findings),
        'events_missing_parent_name': missing_parent,
        'unique_flagged_pairs': len(pairs),
        'flagged_pairs': [
            {'parent': p, 'child': c, 'events': n}
            for (p, c), n in sorted(pairs.items())
        ],
        'findings': findings,
        'scope': 'synthetic_4688_events_only_no_compromise_assessment',
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('jsonl', type=Path)
    args = parser.parse_args()
    print(json.dumps(analyze(read_events(args.jsonl)), indent=2))


if __name__ == '__main__':
    main()
