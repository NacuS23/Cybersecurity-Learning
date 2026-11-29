#!/usr/bin/env python3
"""Training-only analysis of aggregate matched Windows 4624/4672 logons.

Input is a JSON snapshot of counts by coarse built-in SID category and logon type.
Never ingest or publish raw Windows Security log events or real account identifiers.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

CATEGORIES = {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "OTHER / UNCLASSIFIED", "MISSING SID"}
FIELDS = {"category", "logon_type", "matched_events"}


def read_snapshot(path: Path) -> list[dict]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise ValueError("Snapshot must be a JSON array of aggregate rows")
    result = []
    keys = set()
    for index, row in enumerate(raw, 1):
        if not isinstance(row, dict) or set(row) != FIELDS:
            raise ValueError(f"Row {index} must contain only category, logon_type, matched_events")
        cat, typ, events = row["category"], row["logon_type"], row["matched_events"]
        if cat not in CATEGORIES:
            raise ValueError(f"Row {index}: category must be a coarse supported label")
        if type(typ) is not int or typ not in range(0, 14):
            raise ValueError(f"Row {index}: logon_type must be a valid integer")
        if type(events) is not int or events < 0:
            raise ValueError(f"Row {index}: matched_events must be nonnegative integer")
        pair = (cat, typ)
        if pair in keys:
            raise ValueError(f"Row {index}: duplicate category/type pair")
        keys.add(pair)
        if events:
            result.append({"category": cat, "logon_type": typ, "matched_events": events})
    return result


def summarize(baseline: list[dict], current: list[dict]) -> dict:
    def as_map(rows: list[dict]) -> dict:
        return {(r["category"], r["logon_type"]): r["matched_events"] for r in rows}

    old, new = as_map(baseline), as_map(current)
    changes, review = [], []
    for cat, typ in sorted(set(old) | set(new)):
        before, after = old.get((cat, typ), 0), new.get((cat, typ), 0)
        if before != after:
            changes.append({"category": cat, "logon_type": typ,
                            "baseline_events": before, "current_events": after,
                            "change": after - before})
        if not after:
            continue
        reasons = []
        if cat in ("OTHER / UNCLASSIFIED", "MISSING SID"):
            reasons.append("IDENTITY_CONTEXT_NEEDED")
        if typ == 10:
            reasons.append("REMOTE_INTERACTIVE_PRIVILEGED_LOGON")
        if before == 0:
            reasons.append("NEW_CATEGORY_LOGON_TYPE_COMBINATION")
        if reasons:
            review.append({"category": cat, "logon_type": typ,
                           "matched_events": after, "baseline_events": before,
                           "review_reasons": reasons,
                           "verdict": "INVESTIGATE_CONTEXT_NOT_CONFIRMED_ATTACK"})
    return {
        "baseline_total_matched_events": sum(old.values()),
        "current_total_matched_events": sum(new.values()),
        "changed_groups": changes,
        "groups_for_contextual_review": review,
        "number_of_review_groups": len(review),
        "status": "TRAINING_AGGREGATES_ONLY__NOT_A_COMPROMISE_VERDICT",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("current", type=Path)
    args = parser.parse_args()
    print(json.dumps(summarize(read_snapshot(args.baseline), read_snapshot(args.current)), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
