# Day 67 — Windows Process Creation Triage (Event 4688)

**Date:** 29 November 2026  
**Time:** ~10–15 minutes as a worked junior SOC exercise  
**Evidence:** Executed local Python tests on **fictional Event 4688 records**, plus a **prepared but unexecuted** read-only Windows PowerShell telemetry check.  
**Environment boundaries:** This lab did **not** access the user's Windows PC, run a SIEM, detect an actual attack, or test process-auditing configuration on a live machine.

## SOC question

Windows Security **Event 4688** is generated when a new process is created, provided the relevant *Audit Process Creation* policy is enabled. Its `NewProcessName` identifies the created executable, and on supported event versions `ParentProcessName` / *Creator Process Name* identifies its creator. This lab asks: **Which Office-application child processes are worth reviewing?**

Potentially unusual examples include:

- `winword.exe` → `powershell.exe` or `pwsh.exe`
- `excel.exe` → `cmd.exe`
- `outlook.exe` → `wscript.exe`
- `powerpnt.exe` → `mshta.exe`

Such pairs may merit investigation after an email attachment or document opens, but **process relationships alone do not establish malicious execution**. Administrators, add-ins, macros and legitimate software can create similar patterns. Investigate signed binaries, user intent, process tree, timestamps, security alerts and other corroboration **privately** before reaching a verdict.

### Microsoft field-name note

Windows 4688 XML commonly stores the field shown as **Creator Process Name** in `ParentProcessName`, while the event's display text uses the Creator Process Name label. Event versions differ and parent names are not guaranteed to exist. This exercise normalizes the parent into a **training-specific field called `CreatorProcessName`**; do not assume that is a literal XML field name on all Windows versions.

## Reproducible files

| File | Purpose | Execution status |
| --- | --- | --- |
| [`detect_process_chains.py`](detect_process_chains.py) | Python detector that matches Office parent names with scripting child names; handles Windows paths, absent parent and unexpected fields | **Executed locally** |
| [`synthetic_4688.jsonl`](synthetic_4688.jsonl) | 13 wholly fictional normalized 4688 events; no raw command lines or user identifiers | **Test input** |
| [`test_detector.py`](test_detector.py) | 15 automated checks for detector behavior, negative controls, privacy constraints, path handling, malformed input | **15/15 passed** |
| [`evidence/test_results.txt`](evidence/test_results.txt) | Actual Python unittest output from the local exercise | **Saved from execution** |
| [`evidence/detection_results.json`](evidence/detection_results.json) | Actual detection summary from the fictional dataset | **Saved from execution** |
| [`check_4688_readiness.ps1`](check_4688_readiness.ps1) | Read-only bounded query that prints only 4688 telemetry counts, not paths, names, commands or identifiers | **Prepared only; Windows execution pending** |

## Reproduce the synthetic investigation

From this folder with Python 3:

```bash
python -m unittest -v test_detector
python detect_process_chains.py synthetic_4688.jsonl
```

**Observed during local execution:** all **15 Python unit tests passed**, and the detector returned:

| Measure | Observed |
| --- | ---: |
| Fictional 4688 process events | **13** |
| Flagged Office → scripting child records | **5** |
| Distinct flagged parent–child pairs | **5** |
| Missing parent-process name | **1** |
| Other records not flagged | **7** |

The five fictional signals were `winword.exe → powershell.exe`, `excel.exe → cmd.exe`, `outlook.exe → wscript.exe`, `powerpnt.exe → mshta.exe`, and `winword.exe → pwsh.exe`.

The lab intentionally **does not** flag `explorer.exe → powershell.exe` simply because PowerShell ran. Likewise, the `winword.exe → notepad.exe` example is not flagged. These are **negative controls**, not claims those combinations are always safe.

## Why this is not a real detection alert

The Python program reads only a supplied **fictional and strictly normalized JSONL** file. It refuses unexpected fields, so full command lines and raw account or device identifiers cannot silently be accepted by this example schema. It prints case sequence numbers, normalized executable **basenames**, counts and the review classification.

**Important limitations:**

1. A basename is easy to spoof (an unexpected executable can be named `powershell.exe`), and the detector does not validate file paths, Authenticode signatures or hashes.
2. Parent process names may be absent on some 4688 event versions. An event with missing parent information remains unclassified, not automatically benign.
3. A matching pair is a **lead to investigate**, not confirmation of compromise or proof a document executed a malicious macro.
4. Process command lines can expose passwords or other private data if auditing is enabled. This lab does not collect or publish them.
5. Event 4688 depends on auditing configuration and log retention. The absence of entries does not imply the computer is secure.
6. No live event data from the user's Windows PC was acquired for Day 67.

## Optional private Windows readiness check

To see whether your **own authorised computer** currently records 4688 process events, run the included PowerShell check in a local Windows PowerShell prompt with appropriate access:

```powershell
.\check_4688_readiness.ps1 -Hours 24 -MaxEvents 1000
```

It prints only the number of available 4688 events and how many have a parent and new-process field. No raw events, accounts, command lines or process paths are output. **This optional Windows command has not been executed or verified on the learner's PC.**

## Worked SOC interpretation

**Evidence (fictional):** Five unusual Office-to-scripting process combinations among 13 synthetic 4688 events; one event lacks parent context.

**Triage:** Mark those five examples as **investigate / needs context**. Do not call the other eight events proven safe (one lacks enough parent context). A reviewer would then examine surrounding events privately, confirm the executable's identity and understand why the application launched it.

**Disposition:** **No confirmed security incident**. This is a detector-development and evidence-interpretation exercise, not an incident response performed on a production endpoint.

## Learning outcomes

- Understand Windows Security Event 4688 and **parent → child** process relationships.
- Distinguish unusual execution chains from confirmed malicious activity.
- Avoid process-name-only certainty and include negative controls.
- Use a strict privacy-safe event schema and no command-line collection.
- Run unit tests and document executable results honestly.

**Day 67 worked lab complete. Real Windows process-creation telemetry collection is pending.**  
Next meaningful lab: inspect a **privacy-safe 4688 readiness summary** from an authorised Windows system, then privately review any unexpected process tree without publicly uploading raw events.

## Official references

- [Microsoft Learn — Event 4688: A new process has been created](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688)
- [Microsoft Learn — Audit Process Creation](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-process-creation)
- [Microsoft Learn — Command-line process auditing](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing)

[Back to SOC portfolio](../../README.md)
