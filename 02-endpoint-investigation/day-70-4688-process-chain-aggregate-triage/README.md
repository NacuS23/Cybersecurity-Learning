# Day 70 — Privacy-Safe Windows Event 4688 Process Chain Triage

**Date:** 3 December 2026  
**Type:** Reproducible, worked junior SOC exercise (10–15 minutes)  
**Execution evidence:** **18 Python unit tests passed** on fictional normalized records; Python classified a 20-event fictional sample. The Windows PowerShell collector was **prepared, not executed** on the learner's PC.  
**Security/privacy:** No real process names, full paths, user data, SIDs, IP addresses, raw event XML, command lines or credentials uploaded.

## Starting point: real Windows context from Day 69

In [Day 69](../day-69-real-windows-process-creation-verified/README.md), the learner personally enabled `Process Creation` Success auditing and verified real Security **Event 4688** collection:
- One bounded sample returned **8** events, all with parent and child process names.
- A later, separate benign Notepad check returned **19** events, **2** Notepad matches, **19** with parent-process data.

These genuine observed counts show that usable process telemetry exists. **They do not tell us the actual parent–child pairs**. The user did not submit Day 70's new PowerShell output, so today's numerical classification is **synthetic only**.

## Investigation objective

Learn how to distinguish Windows 4688 process pairs that deserve examination from ordinary or incomplete activity, while avoiding publication of sensitive endpoint data.

Windows Security Event **4688** records process creation when configured. The XML field `NewProcessName` identifies the created process and `ParentProcessName` identifies its creator on applicable versions. The event's display text calls the latter *Creator Process Name*. Microsoft's [official 4688 documentation](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688) describes both fields.

## Classification strategy

| Category | Rule | SOC interpretation |
| --- | --- | --- |
| `office_to_scripting_review` | Office application (`winword`, `excel`, `powerpnt`, `outlook`) launches PowerShell, cmd, wscript/cscript or mshta | **Review the circumstances**; not automatic malicious activity |
| `shell_to_notepad_training` | `powershell` or `pwsh` launches Notepad | Expected in a controlled training example, but context still matters |
| `other_relationship` | Other pairs | Not flagged by this narrow rule, **not necessarily safe** |
| `missing_process_information` | Missing parent or child process name | Cannot classify confidently |

The rules are deliberately narrow to demonstrate false positives, incomplete telemetry and explicit scope. Legitimate tools can launch scripting engines; malware can use other chains or spoof executable names.

## Reproducible lab files

| File | What it does | Execution |
| --- | --- | --- |
| [`triage.py`](triage.py) | Normalizes Windows paths, validates synthetic JSONL, classifies parent→child pairs and prints counts only | **Executed locally** |
| [`sample/synthetic_4688.jsonl`](sample/synthetic_4688.jsonl) | 20 fictional, identifier-free normalized Event 4688 records | **Used in tests** |
| [`tests/test_triage.py`](tests/test_triage.py) | 18 tests for positives, negatives, Windows paths, privacy schema, malformed inputs and incomplete data | **18/18 passed** |
| [`evidence/test_results.txt`](evidence/test_results.txt) | Captured unittest output | **Actual local execution** |
| [`evidence/classification.json`](evidence/classification.json) | Captured summary of fictional sample | **Actual local execution** |
| [`classify_local_4688.ps1`](classify_local_4688.ps1) | Read-only Windows 4688 query, parsing named XML fields, grouping into the four categories without exposing raw data | **Not executed on user's Windows PC** |

Run on Python 3 from this directory:

```bash
python -m unittest discover -s tests -v
python triage.py sample/synthetic_4688.jsonl
```

## Genuine local test results (fictional input)

The Python unit test command returned **18 tests, OK**. The Python analysis returned:

```json
{
  "events_analyzed": 20,
  "category_counts": {
    "office_to_scripting_review": 5,
    "shell_to_notepad_training": 3,
    "other_relationship": 10,
    "missing_process_information": 2
  },
  "note": "Training-only classification. Review flags are not confirmed incidents."
}
```

**Five fictional events** matched potentially unusual Office→scripting relationships; **three** matched the controlled PowerShell→Notepad pattern; **ten** fell outside the narrow rules; **two** lacked process information. The numbers add to **20**.

This is a lab output, **not** a security scan or actual event distribution from the learner's computer. The Python input schema deliberately rejects raw `CommandLine`, `UserSid` and additional event fields.

## Optional real Windows investigation

The learner already has Event 4688 Success auditing enabled, as verified in Day 69. On an **owned or otherwise authorised** Windows computer, they can run the new PowerShell script in Windows PowerShell with Security-log read permissions:

```powershell
.\classify_local_4688.ps1 -Hours 24 -MaxEvents 2000
```

This script **reads events only**; it does not enable audit settings or start processes. It prints total event count and category frequencies and suppresses all process paths, usernames, command lines and SIDs. Its logic implements the same classification rules as the Python practice using the actual XML `ParentProcessName` and `NewProcessName` fields.

**Important:** The PowerShell script was not executed by ChatGPT on Windows and has not been validated with the user's actual records. The user can share the aggregate category table if they want to continue. Do not publish event XML, real paths, names or complete command lines.

The script intentionally reports a catch-all missing-information category for unparsable events, and a failed `Get-WinEvent` retrieval is treated as an incomplete query rather than evidence of no activity.

## SOC interpretation

- **Observed real evidence:** Successful process-creation audit collection from Day 69 only.
- **Observed simulated evidence:** The code identifies five Office→scripting sample events as **review required** and three controlled PowerShell→Notepad events as expected *for that example*.
- **Risk assessment:** **No real suspicious process chain established**, no compromise confirmed. The sample analysis cannot be generalized to the user's real PC.
- **Potential next steps:** Review authorised, privacy-safe aggregate output from Windows, then investigate unexpected parent–child events privately using timing, program signer, user intent and corroborating alerts. The planned Wazuh SIEM lab has not been deployed.

## Learning outcomes

- [x] Understand actual XML parent/child field names for Security Event 4688.
- [x] Build and execute a normalized process relationship classifier.
- [x] Perform positive and negative tests rather than treating every command shell as an alert.
- [x] Preserve unknown/missing context instead of guessing.
- [x] Prepare a privacy-safe read-only Windows classification step.
- [ ] Run Day 70 classifier on actual Windows aggregate data and validate its results.
- [ ] Correlate noteworthy real events with private context or SIEM ingestion.

**Day 70 worked lesson completed. Actual Windows category breakdown pending, not fabricated.**

## Official references

- [Microsoft Learn — Event 4688](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688)
- [Microsoft Learn — Audit Process Creation](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-process-creation)
- [Microsoft Learn — Command-line process auditing privacy](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/command-line-process-auditing)

[Return to SOC portfolio](../../README.md)
