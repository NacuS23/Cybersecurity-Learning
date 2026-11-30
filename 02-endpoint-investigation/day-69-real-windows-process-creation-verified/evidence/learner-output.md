# Day 69 — Learner-supplied real Windows observations

All observations below were supplied by the learner after running commands on their own Windows computer. This file contains only aggregate counts.

## Policy enablement output

```text
The command was successfully executed.
System audit policy
Category/Subcategory                      Setting
Detailed Tracking
  Process Creation                        Success
```

## First post-enablement event query

```text
System audit policy
Category/Subcategory                      Setting
Detailed Tracking
  Process Creation                        Success
4688 events found: 8
Events with parent name: 8
Events with child name: 8
```

## Benign Notepad follow-up

```text
4688 events recorded: 19
Notepad events found: 2
Events with parent information: 19
```

**Evidence limits:** The two query totals come from separate bounded windows. The Notepad count does not prove that Notepad was launched twice, and aggregate counts do not prove safety or compromise. Raw XML, account names, process command lines and identifying event details were never provided.
