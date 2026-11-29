# Day 65 — Privileged Windows Logon Account Correlation

**Date:** 28 November 2026  
**Learning time:** 10–15 minutes  
**Evidence status:** **Synthetic correlation model run and 12 Python unit tests passed locally; Windows PowerShell collector NOT run on the learner's PC.**  
**Data sensitivity:** Sample contains entirely fictional account SIDs, hosts, and logon identifiers. Do not upload raw Windows Security events to a public repository.

## Why this lesson matters

Day 63 counted 12 actual Windows Event **4672** records and their privilege types. Day 64 demonstrated that matching privilege totals cannot tell us which account received them. The next logical SOC question is:

**Can a privileged 4672 event be linked to a successful 4624 logon, and was that session from SYSTEM, LOCAL SERVICE, NETWORK SERVICE, or another account?**

The new evidence *does not* resolve that question for the learner's real computer because no additional Windows output was supplied. Instead, this lesson provides a read-only Windows command for that next step, and a testable synthetic model demonstrating safe matching rules.

### Fields to understand

For Event **4672**, Microsoft documents:
- `SubjectLogonId` — the logon session associated with the privilege assignment.
- `SubjectUserSid` — the SID associated with the event's subject.

For Event **4624**, Microsoft documents:
- `TargetLogonId` — the newly created logon session identifier.
- `TargetUserSid` — the SID for the new logon.
- `LogonType` — the type of session (e.g. 5 for Service, 2 for Interactive).

Logon IDs are relevant **on the same computer** and should be combined with timing and account context. The three familiar built-in SIDs are `S-1-5-18` (SYSTEM), `S-1-5-19` (LOCAL SERVICE), and `S-1-5-20` (NETWORK SERVICE). Other SIDs are **unclassified**, not necessarily malicious.

## Files

| File | Purpose | Execution status |
| --- | --- | --- |
| [`correlate_privileged_categories.ps1`](correlate_privileged_categories.ps1) | Read-only query for local Windows Security 4624/4672 events, matching by host, Logon ID, SID and ±60 seconds; prints only aggregate category/logon-type counts | **Prepared, not executed on Windows** |
| [`correlation_model.py`](correlation_model.py) | Python equivalent of the intended matching logic on fictional normalized event objects | **Locally executed** |
| [`test_correlation.py`](test_correlation.py) | Twelve positive/negative checks including mismatches and ambiguous matches | **12 passed locally** |
| [`sample_events.json`](sample_events.json) | Fourteen fictional event records | **Used in local tests** |
| [`evidence/test-results.txt`](evidence/test-results.txt) | Unit test output | **Saved from local Python run** |
| [`evidence/model-result.json`](evidence/model-result.json) | Aggregate results for the fictional data | **Saved from local model run** |

## Observed results from synthetic unit tests

The isolated Python environment ran:

```powershell
python -m unittest -v test_correlation
python correlation_model.py
```

**12 of 12 tests passed**, with no failures. The training input consists of **7 fictional 4624** and **7 fictional 4672** events (14 in total).

| Correlation outcome | Event 4672 records | Explanation |
| --- | ---: | --- |
| Single verified 4624 match | **3** | Same host, Logon ID, account SID, within 60 seconds |
| SID mismatch | **1** | Matching host/Logon ID/time but different account SID |
| No nearby 4624 | **2** | One missing match; one event lies beyond the 60-second limit |
| Ambiguous: multiple nearby 4624 matches | **1** | The code does not arbitrarily pick a duplicated candidate |
| Missing identifiers | **0** | Separate negative test verifies this case |
| **Total 4672 events** | **7** | Outcomes sum correctly |

The **three verified synthetic matches** were:
- **SYSTEM**, Service (LogonType 5): one matched 4672 event.
- **LOCAL SERVICE**, Service (LogonType 5): one matched 4672 event.
- **OTHER / UNCLASSIFIED**, Interactive (LogonType 2): one matched 4672 event.

**Important:** `OTHER / UNCLASSIFIED` does **not** mean an attacker. A normal administrator or service account can have a non-built-in SID. These are matched **events**, not necessarily distinct sessions; the sample deliberately includes an ambiguous duplicate.

### Why SID verification helps

Consider a 4672 event with Logon ID `0x400` assigned to one SID. The synthetic 4624 event with the same ID belongs to **a different SID**. Counting it as a valid match would attribute the privilege assignment to the wrong account.

A careful SOC analyst marks this case **unverified**, investigates context, and does not quietly join the two events.

## How to run the genuine Windows check

On a Windows computer you own or are authorised to inspect:

1. Download or clone the repository.
2. Open **Windows PowerShell as Administrator** if needed to read the Security log.
3. In the Day 65 folder run:

   ```powershell
   .\correlate_privileged_categories.ps1 -Hours 24 -MaxEvents 3000
   ```

4. Review the **aggregate-only** output. It lists the 4624/4672 record counts, verified single matches, ambiguous events, SID mismatches, missing nearby events and account category/logon type totals. The script does **not** print raw SIDs, names, hosts, IPs or session identifiers.

**Do not** share raw event XML or complete Security event exports. If you wish to continue the investigation with an assistant, share only the category/count table.

A result can differ from Days 62–63 because each command operates on a **new rolling 24-hour window** with a bounded `MaxEvents` sample. Matching failure or a missing Event 4672 group does not prove the computer is safe or unsafe.

### Technical caution

The Windows script is prepared against Microsoft's published field definitions but has **not been runtime-tested in Windows PowerShell** during this lesson. The Python model's passing tests establish the conceptual logic on fictional inputs, not PowerShell compatibility or real-world account attribution. Recheck a small private sample in Event Viewer if you execute the script.

## SOC case assessment

**Earlier real endpoint evidence:** Day 63 showed 12 privilege-assignment events, nine privilege names present in all 12 and three additional privilege names present in nine events. **Those identities remain unknown**.

**New result:** On a fictional dataset, account-category attribution produced three unique verified correlations, while four events were intentionally not treated as verified. This is a useful safeguard against an overly broad detection rule.

**Disposition:** No real account category or suspicious real session can be concluded from this Day 65 synthetic test. No remediation is justified on this evidence alone.

## Completion checklist

- [x] Verify Microsoft's Event 4624 and 4672 correlation fields.
- [x] Build an aggregate-only Windows investigation script.
- [x] Construct both positive and negative fictional test cases.
- [x] Execute Python matching model and all 12 unit tests locally.
- [x] Commit source, fixture, observed test outputs and clearly labelled case notes.
- [ ] Execute Windows script on an authorised computer and check its aggregate output.
- [ ] Correlate noteworthy real account categories with private context; do not publish identifiers.
- [ ] Progress to actual SIEM ingestion and rule execution when a lab is available.

**Final label: Day 65 worked lab complete; real privileged-account classification pending.** This project was AI-assisted and is not represented as an independently completed professional incident response.

## Authoritative references

- [Microsoft: Security Event 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
- [Microsoft: Security Event 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [Microsoft: Well-known security identifiers](https://learn.microsoft.com/en-us/windows/win32/secauthz/well-known-sids)

[Back to main SOC portfolio](../../README.md)
