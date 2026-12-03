#!/usr/bin/env python3
"""Day 70: classify *synthetic* Windows 4688 parent-child process pairs.

This intentionally accepts only normalized, privacy-safe fields. No real
Windows collection is performed by this Python file.
"""
from __future__ import annotations

import argparse
import json
import ntpath
from collections import Counter
from datetime import datetime
from pathlib import Path

REQUIRED = {"EventID", "TimeCreated", "ParentProcessName", "NewProcessName"}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
SCRIPTING = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
SHELL = {"powershell.exe", "pwsh.exe"}
CATEGORIES = (
    "office_to_scripting_review",
    "shell_to_notepad_training",
    "other_relationship",
    "missing_process_information",
)


def basename(value: str) -> str:
    """Interpret Windows paths correctly even on a Linux Python test host."""
    if not isinstance(value, str):
        raise ValueError("process field must be a string")
    stripped = value.strip().strip('"').replace("/", "\\")
    return ntpath.basename(stripped).lower()


def normalize(record: dict, line_number: int) -> dict:
    if not isinstance(record, dict) or set(record) != REQUIRED:
        raise ValueError(f"line {line_number}: unexpected or missing fields")
    if type(record["EventID"]) is not int or record["EventID"] != 4688:
        raise ValueError(f"line {line_number}: EventID must equal 4688")
    stamp = record["TimeCreated"]
    if not isinstance(stamp, str):
        raise ValueError(f"line {line_number}: timestamp must be text")
    try:
        when = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"line {line_number}: invalid ISO timestamp") from exc
    if when.tzinfo is None or when.utcoffset() is None:
        raise ValueError(f"line {line_number}: timestamp must contain timezone")
    parent = basename(record["ParentProcessName"])
    child = basename(record["NewProcessName"])
    if not child:
        # Can occur in malformed/partial exports, not enough evidence.
        return {"parent": parent, "child": "", "category": "missing_process_information"}
    if not parent:
        kind = "missing_process_information"
    elif parent in OFFICE and child in SCRIPTING:
        kind = "office_to_scripting_review"
    elif parent in SHELL and child == "notepad.exe":
        kind = "shell_to_notepad_training"
    else:
        kind = "other_relationship"
    return {"parent": parent, "child": child, "category": kind}


def load(path: Path) -> list[dict]:
    result = []
    with path.open(encoding="utf-8") as src:
        for index, line in enumerate(src, 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"line {index}: invalid JSON") from exc
            result.append(normalize(event, index))
    return result


def summarize(events: list[dict]) -> dict:
    counts = Counter(event["category"] for event in events)
    # Category counts only - no raw paths, names, command lines, SIDs or user data.
    return {"events_analyzed": len(events),
            "category_counts": {name: counts[name] for name in CATEGORIES},
            "note": "Training-only classification. Review flags are not confirmed incidents."}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", type=Path)
    args = parser.parse_args()
    print(json.dumps(summarize(load(args.sample)), indent=2))


if __name__ == "__main__":
    main()
