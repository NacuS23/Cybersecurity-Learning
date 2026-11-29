# Day 66 — Baseline Triage of Privileged Windows Logons

**Date:** 29 November 2026  
**Learning time:** 10–15 minutes  
**Evidence:** Two **fictional, aggregate-only** Windows 4624/4672 logon summaries. The Python analysis and **14 of 14 unit tests were actually executed locally**.  
**Real Windows status:** No new user-PC query or live log ingestion occurred; the user’s actual account categories remain unknown.

## SOC question

Days 61–63 recorded real Windows Security logon counts. Days 64–65 built synthetic tests to understand account categories and correlate Events **4624** and **4672**. Today we ask a different, practical SOC question:

> If yesterday’s and today’s *aggregate* privileged-logon counts are both 12, could something meaningful still have changed?

**Yes.** An identical event total can hide new combinations of account category and logon type. Analysts compare a baseline with current activity and document new patterns **for review**, not as confirmed compromise.

Microsoft defines Event 4624’s **LogonType 5** as Service, **2** as Interactive and **10** as RemoteInteractive (e.g., Remote Desktop). Event 4672 reports sensitive privileges assigned to a logon, not necessarily used or abused.

## Files

| File | Purpose | Status |
| --- | --- | --- |
| [`triage.py`](triage.py) | Compare two summaries and emit only aggregate changes plus context-review reasons | Python **executed** on fictional data |
| [`snapshots/baseline.json`](snapshots/baseline.json) | Synthetic baseline category/logon-type counts | Fictional |
| [`snapshots/current.json`](snapshots/current.json) | Synthetic later category/logon-type counts | Fictional |
| [`tests/test_triage.py`](tests/test_triage.py) | Fourteen unit tests, including negative cases and privacy schema checks | **All 14 passed** |
| [`evidence/unit_tests.txt`](evidence/unit_tests.txt) | Output captured from the real local test run | **Observed** |
| [`evidence/report.json`](evidence/report.json) | Actual JSON response from the local Python command | **Observed** |

## 1. The two fictional snapshots

Both datasets contain only **category, logon type and matched event count**. They have **no real SIDs, usernames, logon IDs, hosts or IP addresses**.

| Account category / Logon type | Fictional baseline | Fictional later sample |
| --- | ---: | ---: |
| SYSTEM / Service (5) | 7 | 6 |
| LOCAL SERVICE / Service (5) | 3 | 3 |
| NETWORK SERVICE / Service (5) | 2 | 1 |
| OTHER / UNCLASSIFIED / Interactive (2) | 0 | 1 |
| OTHER / UNCLASSIFIED / RemoteInteractive (10) | 0 | 1 |
| **Total** | **12** | **12** |

The overall event total remains **12**, but two new category/logon-type combinations appear in the second sample. Their identities were *deliberately not provided*, so neither can be attributed to an attacker or a legitimate user.

## 2. Commands actually run

From this directory in a Python 3 environment (standard library; no paid tools):

```bash
python -m unittest discover -s tests -v
python triage.py snapshots/baseline.json snapshots/current.json
```

**Observed result:** 14 tests passed, zero failures. The program reported baseline total **12**, current total **12**, **four changed groups** and **two groups requiring contextual review**.

The two review leads were:

| Current group | Matching events | Why review? |
| --- | ---: | --- |
| OTHER / UNCLASSIFIED, LogonType 2 | 1 | Account category unknown; category/type combination absent from example baseline |
| OTHER / UNCLASSIFIED, LogonType 10 | 1 | Account category unknown; remote interactive logon; combination absent from example baseline |

**No confirmed attack.** “OTHER” can be a valid administrator, user or service account. RemoteInteractive can be authorised Remote Desktop activity. The program deliberately uses `INVESTIGATE_CONTEXT_NOT_CONFIRMED_ATTACK` and never outputs a “compromised” verdict.

## 3. Detection quality and false positives

The unit tests verify that:

- Normal, already-observed SYSTEM/Service logons are not flagged merely because their count changes slightly.
- A new unknown account-category combination is referred for additional investigation; this is **not** a malware conclusion.
- RemoteInteractive events receive contextual review, not automatic escalation to confirmed intrusion.
- Missing SID categories remain unverified; invalid formats, negative counts, duplicate group keys and extra sensitive fields are rejected.
- Keeping the total event count constant does **not** mean the mix of categories has stayed constant.
- An OTHER category already present in the baseline still deserves context, but should not be mislabelled “new”.

This is a **teaching heuristic**, not a production alert rule. Real deployments need approved admin accounts, known Remote Desktop users, baselines for comparable windows, and additional log/EDR context.

## 4. Optional real-world Windows follow-up

The [Day 65 read-only PowerShell helper](../day-65-privileged-logon-account-correlation/correlate_privileged_categories.ps1) is already prepared and prints privacy-safe matched Event 4672 categories with their associated 4624 logon types. It **has not been executed on the learner’s computer**.

To reproduce locally on a Windows PC you own or can administer, from the Day 65 folder:

```powershell
.\correlate_privileged_categories.ps1 -Hours 24 -MaxEvents 3000
```

Only share the aggregate category/count output, not SIDs, usernames, raw events or logon IDs.

**Do not paste real output into the fictional JSON snapshots without checking that it represents comparable time windows and the same sampling method.** A sliding 24-hour window and `-MaxEvents` cap can change counts independently of security events. One observation is not a meaningful historical baseline.

## 5. SOC assessment

**Observed:** The *fictional* aggregate total is unchanged at 12, yet two unclassified account/logon-type combinations appear. The local test suite verified the program’s interpretation.

**What this means:** A SOC analyst should check whether interactive or RemoteInteractive privileged logons are approved, whether the account category matches an expected identity, and whether the timing and surrounding events fit known activity. The analyst should not assert an attack from a new aggregate group alone.

**Unresolved for the actual PC:** Whether SYSTEM, LOCAL SERVICE, NETWORK SERVICE or another category generated the learner’s previous real Event 4672 counts. No new actual endpoint evidence was supplied.

**Disposition:** Day 66 worked and executed synthetic-data training exercise complete. Genuine Windows logon-category confirmation remains pending.

## Lesson checklist

- [x] Understand why identical totals can conceal meaningful category changes.
- [x] Prepare baseline-vs-current comparison code and two entirely fictional snapshots.
- [x] Execute 14 tests and record observed output.
- [x] Identify two *review leads* without falsely classifying them as attacks.
- [x] Keep public GitHub free of private endpoint identifiers.
- [ ] Run a privacy-safe classification against the learner’s own authorised Windows PC.
- [ ] Build a real comparable baseline and manually validate any previously unknown logon class.

## Sources

- [Microsoft Learn — Windows Event 4624 and LogonType definitions](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
- [Microsoft Learn — Windows Event 4672 sensitive privileges](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [Microsoft Learn — security logon types](https://learn.microsoft.com/en-us/windows-server/identity/securing-privileged-access/reference-tools-logon-types)

[Back to main SOC portfolio](../../README.md)
