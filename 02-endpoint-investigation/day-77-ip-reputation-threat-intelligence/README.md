# Day 77 — IP reputation and network threat intelligence

13 December 2026. Assistant-completed lesson and fictional SOC case study requested by learner. No live IP reputation lookups or new Windows network measurements are claimed.

## Objective

Use threat-intelligence sources to enrich an IP address, interpret reputation carefully, and combine external context with internal telemetry before escalating.

## Core concepts

IP reputation is contextual evidence, not proof of malicious activity. A public IP may belong to a VPN, proxy, cloud host, shared hosting provider, NAT gateway, CDN or a dynamic residential connection. Reputation can be stale, incomplete or based on reports that do not match the current activity.

Useful sources:
- VirusTotal IP address report: https://www.virustotal.com/
- AbuseIPDB: https://www.abuseipdb.com/
- Cisco Talos Intelligence: https://talosintelligence.com/
- IANA IPv4 special-purpose registry: https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml

Use only authorised, non-sensitive indicators when submitting information to third-party services. Do not upload private logs, credentials, customer data or confidential URLs. A public lookup can disclose the queried indicator to the service and potentially its partners.

## Fictional SOC case

A fictional endpoint generated outbound connections to three public-looking IP indicators. The following sample is entirely synthetic; addresses are documentation ranges reserved for examples and are not real threat indicators.

| Source IP | Internal observations | Intelligence context supplied in exercise | Initial disposition |
| --- | --- | --- | --- |
| 203.0.113.45 | Repeated outbound connections from an unfamiliar script process | Several fictional reports; high confidence score in exercise | Prioritise enrichment and endpoint review |
| 198.51.100.82 | One connection from a browser to a cloud-hosted service | One old fictional report; ownership may be shared | Low confidence; investigate context |
| 192.0.2.77 | Repeated connections from an approved update service | No reports in exercise | No reputation hit; still validate destination and process |

The addresses above are reserved for documentation by IANA/RFC 5737. They are deliberately not presented as real malicious IPs, and no live reputation lookup was performed.

## Investigation workflow

1. Preserve the original alert: timestamp, host, process/PID, destination IP, port, protocol and direction.
2. Confirm the address is public and routable; identify private, loopback, link-local and special-purpose ranges.
3. Query approved threat-intelligence sources for the exact IP. Record lookup time, source, report age, category, confidence and supporting context.
4. Check ownership/ASN, hosting provider and whether the IP is shared infrastructure. Ownership alone does not establish intent.
5. Correlate with internal evidence: process path and signature, parent process, command line (handle secrets carefully), DNS history, firewall/proxy logs, connection frequency and bytes sent/received.
6. Compare against approved software, known business services and normal baselines.
7. Assign a confidence level and document alternative explanations.
8. Escalate or contain only under the organisation's incident-response policy and authority. Preserve evidence before making changes where practical.

## Worked interpretation

- 203.0.113.45 is the highest-priority lead in this fictional scenario because multiple independent reports are paired with an unfamiliar script process and repeated outbound connections. It still requires validation: the sample reports are fictional and the IP is reserved for documentation.
- 198.51.100.82 is weak evidence: one old report and a browser connection to potentially shared cloud infrastructure. Do not block solely on this result.
- 192.0.2.77 has no reputation hit in the exercise. Absence of reports does not prove safety; confirm the update service, destination and expected behaviour.

## Practical commands (read-only)

List current established TCP connections with owning process IDs:

```powershell
Get-NetTCPConnection -State Established |
Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,State,OwningProcess |
Sort-Object RemoteAddress |
Format-Table -AutoSize
```

Resolve an IP only when reverse DNS is appropriate; a missing PTR record is not evidence of maliciousness:

```powershell
Resolve-DnsName -Name 203.0.113.45 -Type PTR -ErrorAction SilentlyContinue
```

The example address is reserved and may return no useful result. Do not treat that as a finding.

## Worked assessment — answers

1. Highest priority: 203.0.113.45, based on the combined fictional reports and unusual process behaviour.
2. A reputation score is not proof because reports may be stale, inaccurate, shared-hosting related or lack context.
3. Verify process identity/signature, parent and command line, destination ownership/ASN, DNS and proxy/firewall logs, timing, frequency and bytes transferred.
4. A clean reputation result does not prove an IP is safe; new or unreported infrastructure may have no reputation history.
5. Do not automatically block a cloud IP based on one old report. Correlate with business purpose, process, destination and internal evidence, then follow policy.
6. If malicious activity is substantiated, escalate, preserve evidence, and contain the affected endpoint/account or destination under the incident-response plan.

## Evidence and limitations

- Lesson and worked case: assistant-completed.
- Threat-intelligence lookups: not performed.
- IP indicators: fictional documentation-range examples only.
- Live Windows query: provided for learner execution; not run in this exercise.
- No real malicious IP, compromise, detection alert or independent learner score is claimed.

## Key takeaway

Threat intelligence enriches an investigation; it does not replace one. A strong SOC conclusion combines indicator reputation, process and destination context, internal telemetry, reliable timestamps and corroborating evidence.
