# Day 79 — Detecting DNS tunnelling

15 December 2026. Assistant-completed lesson and fictional SOC case study requested by learner. No new Windows DNS telemetry or packet captures were collected.

## Objective

Recognise potential DNS tunnelling by combining query length, label structure, frequency, entropy, record type and response patterns. Distinguish suspicious patterns from legitimate DNS activity and document the limitations of each signal.

## How DNS tunnelling can work

DNS tunnelling can encode information in DNS query names or responses. For example, a client may generate many subdomains under one domain, with labels carrying encoded data. The authoritative DNS infrastructure can receive those queries and potentially relay information.

This is a detection topic. Do not generate or operate a DNS tunnel outside an authorised, isolated lab.

## Detection indicators

| Indicator | What to measure | Limitation |
| --- | --- | --- |
| Long query names | Full query length and individual label lengths | Legitimate verification and tracking names can be long |
| High frequency | Queries per host/domain/time window | Updates and monitoring can be periodic |
| High entropy | Randomness of labels, e.g. Shannon entropy | Encoded legitimate identifiers can also look random |
| TXT record volume | TXT query and response counts/bytes | Email security and domain verification use TXT |
| NXDOMAIN ratio | Failed lookups relative to total queries | Typos, broken applications and DGA can all cause failures |
| Repeated subdomain pattern | Many unique labels beneath one parent domain | CDNs and telemetry may use dynamic subdomains |

A common starting point is to flag combinations, such as long high-entropy labels plus high query volume to one parent domain. Thresholds must be tuned to the environment; there is no universal safe length or entropy threshold.

## Fictional SOC dataset

All records below are synthetic and used only for training.

| Host | Example query | Queries / 10 min | TXT queries | NXDOMAIN |
| --- | --- | ---: | ---: | ---: |
| WS-101 | login.microsoftonline.com | 18 | 0 | 0 |
| WS-102 | 32-character random-looking label under tunnel.example | 420 | 180 | 12 |
| WS-103 | _acme-challenge.mail.example | 4 | 4 | 0 |
| WS-104 | 32-character random-looking label under an unfamiliar example domain | 260 | 0 | 190 |

The example domains are placeholders, not real threat indicators. No live lookups were performed.

## Worked triage

- **WS-102 — highest priority:** 420 queries in ten minutes, 180 TXT queries and long random-looking labels. This combination warrants investigation for possible tunnelling. Verify the process, parent process, destination domain, resolver logs and whether the activity is expected.
- **WS-104 — high priority:** 260 queries and 190 NXDOMAIN responses with random-looking labels. This may indicate DGA activity or tunnelling, but could also reflect misconfiguration. Determine whether many unique names share one parent domain and identify the process.
- **WS-103 — likely benign pending validation:** four TXT lookups for an ACME challenge are consistent with certificate/domain validation. Confirm the host is performing an authorised certificate workflow.
- **WS-101 — routine in this sample:** ordinary business login resolution and low volume.

## Reproducible synthetic analysis

The lesson's four sample records were processed with a small JavaScript calculation:
- Query lengths and label lengths were extracted.
- Shannon entropy was calculated for the first label.
- Query, TXT and NXDOMAIN counts were checked.
- Four consistency assertions passed (4/4).

These checks validate the arithmetic and sample interpretation only. They are not a production detector, a packet analysis or evidence from the learner's PC.

## Practical Windows checks (read-only)

Inspect the DNS client cache:

```powershell
Get-DnsClientCache |
Select-Object Entry,RecordName,RecordType,Status,TimeToLive |
Format-Table -AutoSize
```

Check DNS-related event logs available on the machine:

```powershell
Get-WinEvent -ListLog '*DNS*' |
Select-Object LogName,IsEnabled,RecordCount |
Format-Table -AutoSize
```

Resolve a benign test name:

```powershell
Resolve-DnsName example.com
```

The local DNS cache is not a complete query history. DNS client event logs may be disabled, unavailable or contain only limited events. These commands do not establish query volume or prove tunnelling.

## Wireshark investigation

If Wireshark and Npcap are already installed and you have permission to capture on your own lab network, use the display filters below on an authorised capture:

```text
dns
dns.qry.name.len > 50
dns.qry.type == 16
dns.flags.rcode == 3
```

- `dns` displays DNS packets.
- `dns.qry.name.len > 50` narrows to queries with longer names; this is a triage filter, not a maliciousness threshold.
- `dns.qry.type == 16` selects TXT queries.
- `dns.flags.rcode == 3` selects NXDOMAIN responses.

Review the queried name, response, timestamp, client, resolver and frequency. A packet capture may not reveal the originating process without additional endpoint correlation. Encrypted DNS (DoH/DoT) can also limit visibility to traditional DNS packet inspection.

## Worked assessment — answers

1. Highest priority: WS-102 because high query volume, many TXT requests and long random-looking labels occur together.
2. WS-104 is also high priority due to many NXDOMAIN responses and random-looking names; investigate DGA, tunnelling and misconfiguration alternatives.
3. WS-103's four TXT lookups may be normal ACME certificate validation; confirm the workflow and domain ownership.
4. Query length alone is insufficient because legitimate verification and tracking systems can generate long names.
5. Useful corroborating evidence includes DNS resolver logs, packet capture, process and parent process, command line, endpoint events, proxy/firewall records and domain/ASN context.
6. If tunnelling or exfiltration is substantiated, escalate, preserve evidence and contain the endpoint/account or confirmed destination under the incident-response plan.

## Evidence and limitations

- Lesson and worked case: assistant-completed.
- Dataset: fictional; four calculation/consistency checks passed.
- Windows DNS commands: supplied but not run on learner's computer.
- Wireshark capture: not performed.
- Live domain reputation checks: not performed.
- No real DNS tunnel, malicious domain, compromise or independent learner score is claimed.

## Key takeaway

DNS tunnelling detection is strongest when several signals align: query length, label entropy, query rate, TXT usage, response patterns and endpoint/process context. A threshold is a lead for investigation, not proof of compromise.
