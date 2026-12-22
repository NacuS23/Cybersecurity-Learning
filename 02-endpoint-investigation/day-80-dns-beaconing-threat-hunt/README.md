# Day 80 - DNS beaconing threat hunt

Today I learned how to hunt for **beaconing**: malware or a remote-access tool on a compromised computer "checking in" with the attacker's command-and-control (C2) server on a timer. On Day 79 I looked at *what* is inside suspicious DNS queries. Today I looked at *when* they happen. The most important lesson was that **regular timing is a lead, not proof**: legitimate updaters beacon too.

This is a **simulated hunt on training data, not activity observed on my own computer.** It was completed later to fill the gap between Day 79 and Day 81.

## What I wanted to find out

- How can I spot a host that contacts the same domain on a timer, even when the attacker adds random delays (jitter)?
- How do I tell a suspicious beacon apart from a normal software updater?
- Which logs would let me prove which process made the queries?

## Hunt hypothesis

> If a workstation is beaconing, it will query one domain at near-constant intervals over several hours.

I tested this against 38 fictional DNS records from four workstations over one morning (`evidence/fictional-dns-log.json`). All domains use the reserved `.example` suffix.

## Practical - Measure how regular the queries are

I used a Python hunt script prepared during an assistant-guided lesson (`beacon_hunt.py`). It groups queries by host and domain, measures the gap in seconds between each query and the next, and calculates:

| Measure | What it tells me |
| --- | --- |
| Mean gap | Roughly how often the host checks in |
| Standard deviation | How much the gaps vary |
| Coefficient of variation (CV) | Standard deviation ÷ mean. A low CV (≤ 0.10 here) means machine-like regularity |

CV is useful because attackers add jitter. Looking for *identical* gaps would miss a beacon, but a low CV still catches it.

To run it:

```powershell
python beacon_hunt.py evidence/fictional-dns-log.json
```

### Results

| Host | Domain | Queries | Mean gap (s) | CV | Hunt flag |
| --- | --- | --- | --- | --- | --- |
| WS-202 | updates.vendor.example | 9 | 3598.0 | 0.006 | Regular, review |
| WS-203 | news.example | 12 | 290.9 | 1.208 | Irregular |
| WS-204 | cdn-sync.example | 14 | 301.5 | 0.020 | Regular, review |
| WS-205 | rare-site.example | 3 | 305.0 | 0.000 | Too few to judge |

The script's five unit tests passed (`evidence/test-output.txt`).

### Interpreting the results

- **WS-204** checks in about every 5 minutes with only ±12 seconds of jitter, all morning. This is my main lead.
- **WS-203** has almost the same mean gap (~291 s), but its CV is very high. The queries come in bursts, which looks like a person browsing. **The mean alone could not separate WS-203 from WS-204; the CV did.**
- **WS-202** is very regular, but hourly checks to an updates domain could be a normal vendor updater. Regular does not mean malicious.
- **WS-205** looks "perfectly" regular, but 3 queries give only 2 gaps. That could be chance, so I marked it inconclusive.

## SOC ticket - Simulated beaconing lead on WS-204

**Title:** Regular 5-minute DNS check-ins from WS-204 to an unfamiliar domain.

**Priority:** Medium, pending enrichment.

**Evidence:**
- 14 queries to `cdn-sync.example` over about 65 minutes.
- Mean gap 301.5 s with a CV of 0.020: near-constant timing with small jitter.
- No other host in the sample queried this domain.

**Assessment:** Possible C2 beaconing. Timing alone **does not** prove the host is compromised. I have not yet identified the process making the queries, the domain's reputation, or any matching network traffic.

**Next steps:**
1. Identify the querying process with **Sysmon Event ID 22 (DNSEvent)**, which records the process image, process ID and query name.
2. Match that process ID to **Sysmon Event ID 3** (network connection) to see where it connected afterwards.
3. Check the process's path, signature and SHA256 hash.
4. Check the domain's age and reputation using permitted sources.
5. Check whether other hosts beacon to the same domain.

**What would escalate it to an incident:** the process is unsigned or runs from Downloads or Temp; the domain is newly registered or has a bad reputation; the beacon is followed by downloads or large outbound transfers; or the host shows other compromise signs, such as new persistence or encoded PowerShell. A confirmed case would go to the Day 81 incident-response process.

### WS-202 - before closing as benign

I would confirm that the querying process is the vendor's signed updater (path and publisher), that the domain belongs to that vendor, and that other hosts with the same software show the same pattern. Then I would record it as a **known-good baseline** so future hunts stop flagging it.

## Link to my own computer

On Day 41 I found that my PC had no Sysmon log and that Windows DNS Client Operational logging was disabled. That means I could not yet run this hunt on my real machine with process context. The Wazuh lab (Days 84-90) adds Sysmon, so Event ID 22 will let me repeat this hunt on real DNS telemetry.

## What I learned

- **Beaconing** is a compromised host checking in with its C2 server on a timer, usually to ask for instructions. Data theft may follow, but it is not required.
- Attackers add **jitter** so that detections looking for identical gaps miss the beacon.
- **CV** measures regularity better than the mean gap, because two hosts can share the same average but behave completely differently.
- Small samples cannot prove regularity.
- Regular timing is a **lead**. Enrich it with the process, domain reputation, network connections and a baseline before calling it malicious.
- **Sysmon Event ID 22** is the key log source for linking DNS queries to the process that made them.

## Evidence and limitations

- All data is fictional; nothing here was observed on my computer.
- The CV threshold (0.10) and minimum of 8 queries are teaching values, not tuned production settings.
- DNS caching can hide check-ins from DNS logs, so real hunts also use proxy, firewall or network flow data.
- No reputation lookups, endpoint inspection or containment were performed.
