"""Day 65 training-only correlation model: fictional normalized Windows logon events.

This is NOT Windows PowerShell and does NOT read actual Windows logs.
It mirrors the intended aggregate-only matching rules for local unit testing.
"""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


def category(sid: str) -> str:
    return {
        "S-1-5-18": "SYSTEM",
        "S-1-5-19": "LOCAL SERVICE",
        "S-1-5-20": "NETWORK SERVICE",
        "": "MISSING SID",
    }.get(sid, "OTHER / UNCLASSIFIED")


def instant(value: str) -> datetime:
    time = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if time.tzinfo is None:
        raise ValueError("Timestamps must have timezones")
    return time.astimezone(timezone.utc)


def correlate(events: list[dict], max_seconds: int = 60) -> dict:
    if max_seconds < 1:
        raise ValueError("max_seconds must be positive")
    success, privileged = [], []
    for event in events:
        if not isinstance(event, dict) or event.get("EventID") not in (4624, 4672):
            raise ValueError("Expected only normalized EventID 4624/4672 objects")
        if event["EventID"] == 4624:
            success.append(event)
        else:
            privileged.append(event)
    matched = Counter()
    outcome = Counter()
    for item in privileged:
        sid = item.get("SubjectUserSid", "")
        id_ = item.get("SubjectLogonId", "")
        host = item.get("Computer", "")
        if not sid or not id_ or not host:
            outcome["missing_identifiers"] += 1
            continue
        at = instant(item["TimeCreated"])
        nearby = [
            log for log in success
            if log.get("Computer") == host
            and log.get("TargetLogonId") == id_
            and abs((instant(log["TimeCreated"]) - at).total_seconds()) <= max_seconds
        ]
        if not nearby:
            outcome["no_nearby_4624"] += 1
            continue
        valid = [log for log in nearby if log.get("TargetUserSid") == sid]
        if not valid:
            outcome["sid_mismatch"] += 1
            continue
        if len(valid) > 1:
            outcome["ambiguous_multiple_4624"] += 1
            continue
        logon_type = str(valid[0].get("LogonType") or "UNKNOWN")
        matched[(category(sid), logon_type)] += 1
        outcome["matched_4672"] += 1
    return {
        "4624_records": len(success),
        "4672_records": len(privileged),
        "matched_4672": outcome["matched_4672"],
        "ambiguous_multiple_4624": outcome["ambiguous_multiple_4624"],
        "sid_mismatch": outcome["sid_mismatch"],
        "no_nearby_4624": outcome["no_nearby_4624"],
        "missing_identifiers": outcome["missing_identifiers"],
        "categories_by_logon_type": [
            {"category": cat, "logon_type": log_type, "matched_events": count}
            for (cat, log_type), count in sorted(matched.items())
        ]
    }


def main() -> None:
    data_path = Path(__file__).parent / "sample_events.json"
    report = correlate(json.loads(data_path.read_text(encoding="utf8")))
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
