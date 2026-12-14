# Day 78 — DNS threat detection

14 December 2026. Assistant-completed lesson and fictional SOC case study requested by learner. No new Windows DNS telemetry was collected and no live malicious domain lookups were performed.

## Objective

Recognise DNS patterns that may indicate command-and-control (C2), DNS tunnelling, domain generation algorithms (DGA) or data exfiltration. Correlate DNS evidence with endpoint and network telemetry before deciding that activity is malicious.

## How DNS works

The Domain Name System (DNS) resolves names such as `example.com` to records such as A/AAAA addresses. DNS also supports TXT, MX, CNAME, NS and other record types. Malware can abuse ordinary DNS queries and responses to communicate with infrastructure or encode data.

## Threat patterns

| Pattern | Potential indicator | Important alternative explanation |
| --- | --- | --- |
| DNS tunnelling | Long/high-entropy subdomains, unusual TXT traffic, high query volume | Legitimate verification, VPN or security products |
| DNS beaconing | Repeated queries at regular intervals | Software updates, monitoring and normal app polling |
| DGA | Many random-looking domains or NXDOMAIN responses | Typographical errors, broken applications, misconfigured clients |
| DNS-based C2 | Repeated lookups to rare or suspicious domains | Newly deployed legitimate service |
| DNS exfiltration | High volume of unusual queries with encoded-looking labels | Tracking, telemetry or specialised applications |

A single long domain, TXT query, NXDOMAIN response or rare domain is not proof of compromise. Use baselines, process attribution, timestamps, destination context and corroborating evidence.

## Fictional SOC dataset

The following dataset is entirely synthetic and exists only for this training exercise.

| Host | Time pattern | DNS observation | Context |
| --- | --- | --- | --- |
| WS-014 | Every 60 seconds for 30 minutes | Same uncommon domain | Unknown script process |
| WS-022 | 3 lookups in 8 hours | One long subdomain | Approved email security verification |
| WS-031 | 420 unique random-looking subdomains in 10 minutes | Many NXDOMAIN responses | Unknown process |
| WS-045 | Normal browsing pattern | Common business domains | Approved browser |

### Worked triage

- **WS-031 — highest priority:** high-volume unique random-looking subdomains plus NXDOMAIN responses and an unknown process. This combination is consistent with possible DGA or tunnelling behaviour. It is not proof; verify process identity, DNS resolver logs, query timing and endpoint events.
- **WS-014 — investigate:** regular 60-second queries can indicate beaconing, but periodic application polling is a common benign alternative. Identify the process and domain ownership, then compare against the host baseline.
- **WS-022 — lower priority:** the approved email-security context gives a plausible explanation. Confirm the domain and expected vendor configuration rather than escalating solely due to label length.
- **WS-045 — routine:** no suspicious pattern in this limited fictional sample.

## Practical Windows commands (read-only)

Inspect the local DNS client cache:

```powershell
Get-DnsClientCache |
Select-Object Entry,RecordName,RecordType,Status,TimeToLive |
Format-Table -AutoSize
```

Resolve a known benign domain:

```powershell
Resolve-DnsName example.com
```

Inspect DNS client operational logging availability:

```powershell
Get-WinEvent -ListLog '*DNS*' |
Select-Object LogName,IsEnabled,RecordCount |
Format-Table -AutoSize
```

The DNS client cache is local and may be incomplete or empty; it is not a full historical query log. DNS event logging varies by Windows version and configuration. Do not enable or change auditing without authorisation.

## Safe analysis notes

- Do not query or visit suspicious domains from a production endpoint.
- Use an approved isolated lab and trusted enrichment tools.
- Do not submit confidential internal domain names, user data or private logs to public services without authorisation.
- Preserve the original timestamps, host identity, resolver, query name, record type, response code and process attribution where available.
- A DNS query alone does not prove a successful connection or data transfer.

## Worked assessment — answers

1. Highest priority: WS-031 because of the high volume of unique random-looking labels, NXDOMAIN responses and unknown process context.
2. Regular 60-second queries on WS-014 may be beaconing, but legitimate software can poll periodically; identify the process and compare the domain and timing with baseline behaviour.
3. WS-022 is lower priority because the supplied context identifies an approved email-security verification, subject to confirming the domain is genuinely expected.
4. Long or random-looking labels and TXT queries are indicators only. They need volume, entropy, timing, process and destination context.
5. Useful evidence includes DNS resolver logs, endpoint process and parent process, command line, DNS query/response details, proxy/firewall logs, network flow and file access.
6. If malicious C2 or exfiltration is substantiated, escalate, preserve evidence, and contain the endpoint/account or block the confirmed indicator under the incident-response plan.

## Evidence and limitations

- Lesson and worked case: assistant-completed.
- Dataset: fictional only.
- Windows commands: supplied but not executed on learner's computer.
- Live domain or threat-intelligence lookups: not performed.
- No real compromise, DNS tunnel, malicious domain or independent learner score is claimed.

## Key takeaway

DNS is valuable security telemetry, but detection depends on patterns and correlation. Investigate the combination of unusual query characteristics, volume, timing, process identity and network context—not a single suspicious-looking domain.
