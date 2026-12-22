# Learning journal — archived study notes

This file preserves the detailed chronological notes from the cybersecurity learning programme. It is a working study record rather than an edited portfolio case study.

For reviewed investigations, supporting observations and accurately labelled lab status, see [the portfolio overview](../README.md) and [the practical lab index](../practical-labs/README.md).

---

# Cybersecurity Core Memory

This is my quick recap file. Each section can be opened and closed on GitHub.

<details>
<summary><strong>Day 1 - DNS, IP, ports and traceroute</strong></summary>

- DNS = domain name to IP address
- IPv4 uses dotted decimal
- IPv6 uses hexadecimal numbers separated by colons
- IP = network address/destination
- Port = service/application clue
- 443 = HTTPS
- A hop = one router/network step
- Basic flow: domain -> DNS -> IP -> route -> server

</details>

<details>
<summary><strong>Day 2 - TCP, UDP and connections</strong></summary>

- TCP = reliable, connection-oriented transport
- UDP = connectionless transport with no built-in delivery guarantee
- TCP handshake = SYN -> SYN-ACK -> ACK
- PID = Process ID
- ESTABLISHED = active TCP connection
- Network investigation flow: connection -> PID -> process -> service
- Suspicious-looking does not automatically mean malicious

</details>

<details>
<summary><strong>Day 3 - Private IP, DHCP, NAT and gateway</strong></summary>

- Private IPv4 ranges include 10.x.x.x, 172.16-31.x.x and 192.168.x.x
- Default gateway = route to other networks
- DHCP gives automatic network settings
- NAT allows private devices to communicate using a public-facing address
- Subnet mask decides what is local
- Ping can test reachability, but failure does not always prove the host is down

</details>

<details>
<summary><strong>Day 4 - MAC and ARP</strong></summary>

- MAC address = local network interface identifier
- ARP = IPv4 address -> MAC address
- ARP is used on the local network
- ARP spoofing = false IP-to-MAC mapping
- Media disconnected usually means an adapter exists but is not connected

</details>

<details>
<summary><strong>Day 5 - DNS records and cache</strong></summary>

- A = IPv4
- AAAA = IPv6
- CNAME = alias
- MX = mail server
- NS = name server
- DNS cache stores answers temporarily
- TTL = how long a DNS answer can be cached
- Weird-looking DNS names can still be normal CDN/service infrastructure

</details>

<details>
<summary><strong>Day 6 - Wireshark</strong></summary>

- Wireshark captures network packets
- dns filter = DNS traffic
- icmp filter = ping traffic
- tcp filter = TCP traffic
- SYN = start TCP connection
- SYN-ACK = server response
- ACK = completes handshake
- Retransmission = TCP sends data again
- Suspicious packet != automatically malicious

</details>

<details>
<summary><strong>Day 7 - Ports and listening services</strong></summary>

- LISTENING = waiting for connections
- ESTABLISHED = active TCP connection
- 443 = HTTPS
- 3389 = RDP
- 127.0.0.1 = localhost only
- 0.0.0.0 = all IPv4 interfaces
- [::] = all IPv6 interfaces
- Unknown port = investigate, not automatically malware

</details>

<details>
<summary><strong>Day 8 - Firewalls</strong></summary>

- Firewall = allows or blocks traffic using rules
- Inbound = traffic coming toward the computer
- Outbound = traffic leaving the computer
- Listening port != automatically exposed to the Internet
- 443 != automatically safe
- Companies often allow expected outbound traffic and restrict random inbound traffic

</details>

<details>
<summary><strong>Day 9 - Following a connection</strong></summary>

- Flow: domain -> DNS -> IP -> port -> PID -> process
- PID identifies a running process
- 443 normally means HTTPS
- One browser can have many HTTPS connections at once
- PID alone does not prove which exact website a connection belongs to
- Unknown process + unknown destination = investigate further

</details>

<details>
<summary><strong>Day 10 - HTTPS, TLS and certificates</strong></summary>

- HTTP/HTTPS = web protocols
- IPv4/IPv6 = addressing systems
- TLS = encryption/security layer
- HTTPS = HTTP protected by TLS
- 443 = HTTPS
- Certificate helps validate the server/domain
- HTTPS does not prove the website itself is trustworthy
- Wireshark normally cannot read encrypted HTTPS application data directly

</details>

<details>
<summary><strong>Day 11 - DNS security and NXDOMAIN</strong></summary>

- NXDOMAIN = domain/hostname does not exist
- One failed lookup is normal
- Lots of strange repeated DNS failures can be worth investigating
- DNS logs show which domains a device tried to contact
- Strange domain != automatically malware

</details>

<details>
<summary><strong>Day 12 - Traceroute and latency</strong></summary>

- Hop = one router/network step
- tracert shows the route to a destination
- First hop is usually the local gateway
- * * * = no reply, not automatically failure
- One high latency result does not prove a problem
- Look for patterns across later hops

</details>

<details>
<summary><strong>Day 13 - ARP security and cache</strong></summary>

- ARP = IPv4 address -> MAC address
- ARP does not encrypt traffic
- Dynamic ARP entries can be relearned automatically
- ARP cache can repopulate very quickly
- Gateway MAC change = investigate, not proof of attack
- One latency spike is not enough to diagnose a problem

</details>

<details>
<summary><strong>Day 14 - DHCP</strong></summary>

- DHCP = automatic network configuration
- It can provide IP address, subnet mask, gateway and DNS
- DHCP lease = temporary permission to use assigned configuration
- Lease expiry does not mean the IP must change
- DHCP does not encrypt traffic
- Unexpected DNS/gateway settings from DHCP should be investigated
- Remember: DHCP gives settings, DNS resolves names, HTTPS/TLS encrypts web traffic

</details>

<details>
<summary><strong>Day 15 - Subnets and routing</strong></summary>

- Subnet mask helps decide whether a destination is local or remote
- 255.255.255.0 = /24
- On this network, 192.168.0.x is local
- Local destination -> use ARP for the destination MAC
- Remote destination -> send to the default gateway
- 0.0.0.0/0 = default route
- Route table = which path traffic should use
- Quick memory: Subnet = local? ARP = which MAC? Gateway = where remote traffic goes?

</details>

<details>
<summary><strong>Day 16 - NAT and PAT</strong></summary>

- NAT = translate private/internal addressing to public-facing addressing
- PAT = use port mappings to keep many connections separate
- Many devices can appear to websites as the same public IP
- Source ports, timestamps and NAT logs can help identify the original connection
- 127.0.0.1 = localhost only
- 443 normally means HTTPS
- Quick memory: NAT = addresses, PAT = ports

</details>


<details>
<summary><strong>Day 17 - TCP vs UDP in real traffic</strong></summary>

- TCP = reliable, connection-oriented transport
- UDP = connectionless transport with no built-in delivery guarantee
- TCP retransmission = resend unacknowledged data
- UDP does not use TCP-style ESTABLISHED states
- DNS usually uses UDP port 53 for normal queries
- HTTPS normally uses TCP port 443
- Wireshark can help compare TCP and UDP traffic directly

</details>


<details>
<summary><strong>Day 18 - SOC-style connection investigation</strong></summary>

- Start with the connection, then identify the PID and process
- 443 normally means HTTPS, but not automatically safe
- Check executable path for context
- Check digital signature for authenticity evidence
- Reverse DNS failure does not automatically mean malicious
- Stronger conclusion comes from combining several pieces of evidence
- Useful flow: connection -> PID -> process -> path -> signature -> destination context

</details>


<details>
<summary><strong>Day 19 - Process investigation</strong></summary>

- PID = Process ID
- Parent process = what launched the process
- Executable path helps show whether a process is running from an expected location
- Signature status is supporting evidence, not absolute proof
- NotSigned does not automatically mean malicious
- Microsoft Store apps can be checked with Get-AppxPackage
- SignatureKind: Store + Status: Ok gives useful package-level context
- Temp/AppData executables can deserve more investigation depending on context

</details>


<details>
<summary><strong>Day 20 - Windows services and persistence</strong></summary>

- Service = background program
- Auto = configured to start automatically
- PathName = what executable actually runs
- Persistence = ability to survive/restart after reboot
- Auto-start + strange path = investigate
- LocalSystem = high privilege, not automatically malicious
- Service name, path, startup mode and account should be checked together

</details>


<details>
<summary><strong>Day 21 - Startup programs and persistence</strong></summary>

- Persistence = survives/restarts after reboot or login
- HKLM\...\Run = common startup registry location
- Command = what executable is launched
- Path = where the startup executable is running from
- Valid signature = useful evidence, not absolute proof
- Microsoft Windows Hardware Compatibility Publisher is consistent with properly signed driver software
- Temp/AppData startup executable = investigate further

</details>



<details>
<summary><strong>Day 22 - Scheduled tasks and persistence</strong></summary>

- Scheduled tasks can run on startup, logon, a schedule, or an event
- Scheduled tasks can be used for normal automation or persistence
- Check TaskPath, action, trigger, and run history
- Some tasks use COM handlers rather than an executable path
- Investigated the .NET Framework NGEN task
- Task had a COM handler and a nonzero last result
- A failed task does not automatically mean malicious activity

</details>

<details>
<summary><strong>Day 23 - Triage prioritisation</strong></summary>

- Triage = decide what should be investigated first
- Several suspicious indicators together matter more than one field alone
- Check path, parent, command line, signature, network destination and persistence
- Successful execution does not mean legitimate execution
- Temp/AppData + unsigned + persistence = higher priority
- Word -> PowerShell + encoded command + external connection = very high priority
- Useful questions: Where is it? Who launched it? What is it doing? Where is it connecting? Does it come back?

</details>


<details>
<summary><strong>Day 24 - Windows Security event log investigation</strong></summary>

- 4624 = successful logon
- 4625 = failed logon
- 4688 = process creation
- Logon Type 2 = local / interactive
- Logon Type 3 = network
- Logon Type 10 = RDP / remote interactive
- Main checks: Event ID -> Account -> Logon Type -> Source IP -> Failure reason -> Caller process -> Frequency
- One failed logon with no remote IP and a legitimate local process is usually low priority
- Verified msedgewebview2.exe from the expected Microsoft Edge WebView Program Files path
- Authenticode signature was Valid and signed by Microsoft Corporation
- Filename alone is weak evidence; path + signature + behaviour + event pattern is much stronger

</details>


<details>
<summary><strong>Day 25 - Process creation and parent-child relationships</strong></summary>

- 4688 = a new process has been created
- Check: child process -> parent -> command line -> path -> signature -> network behaviour
- Parent-child relationships help show whether process execution makes sense
- smss.exe -> autochk.exe can be normal Windows startup activity
- smss.exe -> csrss.exe can be normal Windows startup activity
- WINWORD.EXE -> powershell.exe with Bypass + EncodedCommand is high priority
- Legitimate process names can still be abused
- Investigated WUDFHost.exe in System32
- Signature was Valid and signed by Microsoft Windows
- Parent was services.exe
- services.exe -> WUDFHost.exe was consistent with normal Windows behaviour
- Several reassuring signals together can justify low-priority / likely-benign triage

</details>


<details>
<summary><strong>Day 26 - PowerShell logging and command building</strong></summary>

- 4104 = PowerShell Script Block Logging
- 40961/40962 = PowerShell console startup/ready events
- Large 4104 logs can be normal and may be split into several parts
- Filter first instead of reading pages of PowerShell output
- Interesting terms include EncodedCommand, ExecutionPolicy Bypass, Invoke-WebRequest, Invoke-Expression and external URLs
- One keyword alone does not prove malicious activity
- Learn PowerShell by understanding each command part, not memorising full commands
- Core SOC commands: Get-Process, Get-CimInstance, Get-NetTCPConnection, Get-WinEvent, Get-AuthenticodeSignature, Get-FileHash
- Select-Object chooses fields, Where-Object filters, | passes output to the next command
- Get-Help can be used when syntax is forgotten
- From now on, gradually build commands independently instead of only copying them

</details>


<details>
<summary><strong>Day 27 - File hashes and reputation</strong></summary>

- Get-FileHash calculates a file hash
- SHA256 can be used as a fingerprint for an exact file
- Same exact file = same SHA256 hash
- VirusTotal can search a hash without scanning my computer
- 0/70 detections is reassuring, not proof of safety
- Unknown hash does not automatically mean malicious
- Reputation is supporting evidence, not the final decision
- For suspicious files check: path -> parent -> signature -> command line -> behaviour -> network -> persistence -> hash/reputation
- WUDFHost.exe had expected path, valid Microsoft signature, sensible parent and 0/70 detections, so it looked likely benign

</details>

<details>
<summary><strong>Day 28 - PowerShell filtering and connection investigation</strong></summary>

- Where-Object filters records using a condition
- $_ = the current object being examined
- Select-Object chooses fields/columns
- Useful flow: collect -> filter -> select -> display
- ESTABLISHED = active TCP connection, not proof of safety
- Map OwningProcess PID -> process -> path -> signature
- Valid Microsoft path + signature strongly supports executable legitimacy
- Process legitimacy and destination safety are separate questions
- Remote IP/port provide destination context
- 443 normally means HTTPS, not automatically safe
- Reverse DNS failure does not automatically mean malicious
- DNS cache can help correlate a hostname with an IP
- Cloud/CDN infrastructure can serve many different websites
- Final SOC judgement should combine process, path, signature, destination and behaviour

</details>



<details>
<summary><strong>Day 28 - Microsoft Defender investigation</strong></summary>

- Get-MpComputerStatus checks Defender status
- AntivirusEnabled = True and RealTimeProtectionEnabled = True are reassuring
- 1116 = threat detected
- 1117 = Defender took action
- 5007 = Defender configuration changed
- 5007 is not automatically suspicious
- Always inspect the old value and new value
- UX configuration changes are different from protection being disabled
- No 1116/1117 events in the current log is reassuring, but not proof that no detection ever happened
- SOC conclusion should state evidence, assessment, next step and decision
- Current case: low priority, close

</details>


<details>
<summary><strong>Day 29 - Windows service installation investigation</strong></summary>

- 7045 = a service was installed in Windows
- 7045 does not automatically mean malware
- Check: service name -> file path -> start type -> account -> signature -> context
- Auto start = persistence
- LocalSystem = high privilege
- User mode service is not suspicious by itself
- Investigated MSI Center Service
- Path was under the expected MSI Program Files directory
- Signature was Valid and signer matched MICRO-STAR INTERNATIONAL CO., LTD.
- Service was still running and other MSI services were also present
- Final assessment: low priority / likely legitimate -> close
- Suspicious example: Temp path + auto start + LocalSystem + fake Windows-style name = escalate

</details>

<details>
<summary><strong>Day 30 - Service persistence validation</strong></summary>

- Auto-start service = persistence, not automatically malware
- LocalSystem = high privilege, so executable validation matters
- Check service -> startup mode -> account -> path -> signature -> PID -> running process
- Program Files path is generally more reassuring than a user-writable Temp/AppData path
- Privileged auto-start service from Temp/AppData = investigate further
- Investigated Adobe Acrobat Update Service
- Executable path matched the expected Adobe ARM location
- Signature was Valid and signer was Adobe Inc.
- Running armsvc process matched the configured service executable
- Final assessment: low suspicion / likely legitimate persistence -> no escalation

</details>



<details>
<summary><strong>Day 30 - Windows event correlation</strong></summary>

- Event correlation = connecting events by time, account, process, machine and other evidence
- 4624 = successful logon; 4688 = new process; 7045 = service installed
- Logon Type 10 = remote interactive (RDP)
- Close timestamps are a clue, not proof events were caused by the same activity
- Checked four MSI-related services installed within 25 seconds
- All four executables had Valid signatures from Micro-Star International
- Auto start and LocalSystem can be legitimate, but matter when assessing persistence and privilege
- SOC conclusion: likely benign MSI installation activity; low priority; close
- Digital signatures support authenticity but do not prove behaviour is safe

</details>


<details>
<summary><strong>Day 31 - Scheduled task investigation</strong></summary>

- Task Scheduler Operational event IDs: 106 = registered, 140 = updated, 200 = action started, 201 = action completed
- The Operational log was disabled; missing events do not mean tasks were never created or run
- Get-ScheduledTask lists existing tasks
- Task **action** = what executes; **trigger** = when it executes
- Investigated OneDC_Updater: expected MSI updater executable path
- Digital signature was Valid and signer matched Micro-Star International
- Enabled logon and daily triggers were consistent with updater activity
- Ready = waiting for a trigger, not currently running
- An old StartBoundary is not necessarily the task creation date
- SOC conclusion: low priority / likely benign, close based on evidence; historical executions not verified

</details>


<details>
<summary><strong>Day 32 - ATT&CK and analyst triage</strong></summary>

- Tactic = an objective; technique = a way of achieving it
- Persistence means keeping access; privilege escalation means gaining additional permissions
- Checked OneDC_Updater: GroupId Users, LogonType Group, RunLevel Highest
- Highest does not automatically mean Administrator or SYSTEM
- Analysed a fictional sequence of remote sign-in, script execution and scheduled-task creation
- Related timestamps suggest a hypothesis but do not prove causation
- Assessment in the exercise: high priority, escalate for verification

</details>


<details>
<summary><strong>Day 33 - Local accounts and administrator auditing</strong></summary>

- Get-LocalGroupMember -Group "Administrators" shows local administrator group members
- Get-LocalUser shows local accounts, enabled status, and available last-logon information
- My PC showed the expected admin-group accounts; only my normal local account was enabled
- 4720 = user account created
- 4732 = member added to a security-enabled local group; check which group
- 4624 with Logon Type 10 = successful remote interactive (RDP) login
- No matching 4720/4732 records in current logs does not prove no historical changes
- auditpol showed Success for User Account Management and Security Group Management
- Simulated case: unexpected account created, added to Administrators, then used for unfamiliar RDP login
- SOC conclusion for simulation: High priority; verify authorisation, source, account changes and follow-on activity; escalate

</details>


<details>
<summary><strong>Day 34 - Privileged logons and event correlation</strong></summary>

- 4624 = successful logon; 4672 = special privileges assigned at logon; 4688 = process creation
- Logon Type 2 = interactive; 3 = network; 5 = service; 10 = remote interactive (RDP)
- Logon Type tells *how* someone/something logged in; Logon ID helps associate events with the session
- Real logs: SYSTEM (SID S-1-5-18) and Logon ID 0x3E7 appeared repeatedly in 4672 and service-type 4624 events; normal pattern, not proof of compromise
- In 4624, Subject is the requester, New Logon is the account signing in, and Process Name is not a source IP
- Real DWM-22 interactive logons were Windows virtual desktop account activity, including linked elevated/non-elevated tokens
- A limited search for non-DWM/UMFD interactive or RDP records found no matching results; this does not prove no user logons occurred
- 4672 and Elevated Token: Yes are not by themselves evidence of attacker privilege escalation
- Simulated case: unfamiliar RDP logon, same-ID privileged-logon event, then encoded PowerShell; high priority, escalate and verify authorisation and activity
- Key memory: Logon Type 10 = RDP; matching Logon IDs link related events (consider timestamps and host, especially for SYSTEM 0x3E7)

</details>


<details>
<summary><strong>Day 35 - Failed logons and password attack detection</strong></summary>

- Windows Security Event 4625 = failed logon; 4624 = successful logon; 4740 = account locked out; 4720 = account created
- Real practical: queried Event 4625 and found no matching events in retained Security log
- `auditpol /get /subcategory:"Logon"` showed Success and Failure auditing enabled
- No matching recorded failures does not prove there were never any failed logins
- Brute-force guessing: many password attempts targeting one account
- Password spraying: one or a few passwords tried across many accounts
- Credential stuffing: trying username/password pairs exposed in prior breaches
- Simulated case: 20 failed logons, then one successful logon from the same IP, followed by PowerShell; assessed High and escalated for investigation
- Check whether access was authorised, correlate account/source/time/logon type, and inspect subsequent PowerShell activity
- Core distinction: suspicious event sequence is evidence for investigation, not proof of attacker compromise

</details>


<details>
<summary><strong>Day 36 - Account lockouts and Windows policy</strong></summary>

- Event 4740 = user account locked out; 4625 = failed logon; 4624 = successful logon
- Queried Security log for Event 4740; no retained matching records were found locally
- Event 4740 Caller Computer Name can be a clue; domain-account lockouts are often investigated on domain controllers
- Read-only command: `net accounts`
- Actual local workstation policy: lockout threshold 10; lockout duration 10 minutes; observation window 10 minutes
- Other local settings: minimum password length 0; password history None; maximum password age 42 days; not necessarily online Microsoft-account rules
- An attacker could deliberately trigger account lockouts without knowing the correct password
- Simulated scenario: employee's old saved application password likely caused repeated failures and a lockout
- SOC assessment: low priority when contextual evidence supports a routine cause; confirm source, fix saved credentials and verify failures stopped before closing
- Key lesson: a plausible benign explanation needs validation before closing an alert

</details>


<details>
<summary><strong>Day 37 - PowerShell logging, process IDs and audit gaps</strong></summary>

- Event 4104 = PowerShell script-block logging; 4688 = process creation (if audited); 4624 = successful logon
- Used a calculated Select-Object `Preview` property to inspect only the first 200 characters of three 4104 records
- Actual 4104 event process IDs: 18152 (16 Oct), 6412 (15 Oct), 7388 (13 Oct)
- PID identifies a process, not a person; correlate PID with timestamps because Windows can reuse IDs
- Searched for 4688 matching PID 18152 (`0x46e8`) near 16 Oct 20:52; no matching record returned
- `auditpol /get /subcategory:"Process Creation"` returned `No Auditing`; this is consistent with the missing 4688 record but does not establish earlier audit settings
- Nothing in the three short script previews alone proved malicious activity; the third contained familiar file-hash practice code
- Simulated scenario: unfamiliar Administrator RDP login followed by PowerShell download activity with missing process telemetry
- SOC response: High priority, escalate and verify RDP authorisation, script content and available other logs; recommend separate process-auditing review
- Key lesson: missing event telemetry creates uncertainty; lack of a matching log event does not establish safety

</details>


<details>
<summary><strong>Day 38 - Building a Windows incident timeline</strong></summary>

- Combined PowerShell Operational Event 4104 and Security Event 4624 using $start, $end, arrays, +, and Sort-Object TimeCreated
- Actual 16 Oct 2026 sample: six 4624 events around 20:52:45-20:53:07, with one 4104 at 20:52:47 (PowerShell PID 18152)
- Inspected one 4624 at 20:52:46: service logon Type 5, NT AUTHORITY\\SYSTEM, Logon ID 0x3E7, services.exe, no remote source IP
- Filtered the collected six 4624 records for Logon Type 2 or 10; none matched; not proof all were Type 5
- Event metadata ProcessId for 4624 is not necessarily the process belonging to the newly logged-on account
- A service logon one second before a PowerShell script is not evidence that the service launched PowerShell
- Process Creation auditing had been found disabled on Day 37, restricting parent process visibility
- SOC assessment: no malicious behaviour established; PowerShell process origin not identified
- Key lesson: a time-ordered sequence suggests leads but does not demonstrate causation; write confirmed facts separately from hypotheses and unknowns

</details>


<details>
<summary><strong>Day 39 - Parent-child process investigation</strong></summary>

- Investigated my live PowerShell session using `Get-CimInstance Win32_Process -Filter "ProcessId = $PID"`
- Real result: powershell.exe PID 20516, ParentProcessId 24240, started 23 Oct 2026 at 15:28
- Identified parent as explorer.exe PID 24240, parent PID 4736, created at 15:22:35, path C:\\WINDOWS\\Explorer.EXE
- `Get-AuthenticodeSignature` on Explorer showed Status Valid, signer Microsoft Windows
- Real process tree explorer.exe -> powershell.exe was consistent with ordinary desktop activity; low concern based on available evidence
- ParentProcessId identifies the recorded parent, not the person responsible; creation times matter because PIDs can be reused
- Simulated SOC case: unfamiliar email attachment opened in WINWORD.EXE PID 4100 -> encoded PowerShell PID 5200 with ParentProcessId 4100 -> attempted external download
- Assessment in simulation: high priority; investigate encoded script, downloaded files and possible persistence; escalate
- Key distinction: a recorded process relationship gives stronger evidence than events merely occurring at nearby timestamps, but it does not prove malicious intent

</details>


<details>
<summary><strong>Day 40 - Network connections and process attribution</strong></summary>

- Used `Get-NetTCPConnection -State Established` to inspect local/remote IPs, ports and owning PIDs
- Observed eight established connections using remote TCP port 443; port alone does not prove HTTPS or safety
- Local interface address was private (`172.16.0.0/12` range); the meaning of the final IP octet depends on subnet mask
- PID 13108 owned multiple connections in an earlier snapshot; a later `Get-CimInstance` lookup returned nothing, possibly because it exited
- Captured another connection: `162.159.128.232:443` owned by PID 1408
- `Get-CimInstance Win32_Process -Filter "ProcessId = 1408"` identified Discord.exe, ParentProcessId 15508, path under AppData\\Local\\Discord
- `Get-AuthenticodeSignature` reported Status Valid, signer Discord Inc.
- SOC assessment: likely expected application traffic if Discord knowingly installed/running; no malicious behaviour established, destination ownership and contents not independently verified
- Main workflow: connection -> owning PID -> process name/path -> digital signature -> contextual assessment
- Multiple connections from one application are not suspicious by count alone; live process information changes rapidly

</details>


<details>
<summary><strong>Day 41 - DNS investigation and logging</strong></summary>

- Used `Get-DnsClientCache` to inspect ten cached DNS records from Steam, Microsoft cloud services, NVIDIA telemetry and certificate infrastructure
- A record (type 1) maps a domain to IPv4; CNAME (type 5) maps a domain to another domain; SOA gives DNS zone information
- `Resolve-DnsName settings-win.data.microsoft.com` demonstrated a CNAME -> CNAME -> A resolution chain
- The standard Sysmon Operational log was not found with `Get-WinEvent -ListLog`; Sysmon Event 22 can associate DNS queries with processes when configured
- `Microsoft-Windows-DNS-Client/Operational` existed but had IsEnabled False
- No DNS-logging settings were changed
- DNS cache presence does not establish that an application connected, downloaded a file, or executed it
- Simulated case: PowerShell PID 6200 queried a domain, connected externally on 443, and an unsigned executable appeared soon after without approved update
- High priority and escalate; examine DNS/connection/file records, file hash and reputation, execution evidence and persistence
- Key lesson: DNS query != network connection != downloaded file != executed file; each needs its own evidence

</details>


<details>
<summary><strong>Day 42 - File inspection, MZ headers and Prefetch evidence</strong></summary>

- Inspected `Microsoft.Services.Store.winmd` from Downloads: 5,120 bytes, created/modified 27 Aug 2026
- SHA256 via `Get-FileHash`: 45715793B8C8571554B0BFB4ECCC29E2884C16481E1C7DBEE78363BBE4DA3DD9; hash alone is not a malware verdict
- `Format-Hex` showed first bytes 4D 5A (ASCII MZ) and standard DOS-stub message; an MZ/PE container signature does not prove execution
- `Get-AuthenticodeSignature` for the .winmd returned NotSigned; this alone does not prove malware
- Used `Get-Process -Name "*notepad*"` and found Notepad running, PID 12388, started 26 Oct 2026 18:45:59
- Found `NOTEPAD.EXE-0D1583A9.pf` under Windows Prefetch, last modified 26 Oct at 18:46:09
- Windows Prefetch helps application startup but can provide forensic evidence consistent with previous execution; artifact times and names need careful interpretation
- Simulated case: unsigned update.exe in Temp, zero hash reputation detections, no current process, matching Prefetch artifact; escalate and investigate origin, artifact, execution evidence and persistence
- Main distinction: file presence != file format != currently running process != historical execution != proven malware

</details>


<details>
<summary><strong>Day 43 - Prefetch, version verification and revoked code-signing certificate</strong></summary>

- Listed 10 recent `.pf` artifacts using `Get-ChildItem "$env:WINDIR\Prefetch" -Filter "*.pf"`, `Sort-Object LastWriteTime -Descending` and `Select-Object -First 10`
- Found Prefetch files for CONSENT.EXE, DTSHELLHLP.EXE, DISCSOFTBUSSERVICELITE.EXE, RUNDLL32.EXE, MSEDGEWEBVIEW2.EXE, AUDIODG.EXE and SVCHOST.EXE; the two unfamiliar names were associated with DAEMON Tools Lite
- Checked Windows uninstall registry with `Get-ItemProperty`; installed DAEMON Tools Lite reported **12.1.0.2211**, outside the specific reported 2026 supply-chain affected range **12.5.0.2421–12.5.0.2434**
- `Get-Item` and `VersionInfo.FileVersion` for DTShellHlp.exe also reported **12.1.0.2211**, with displayed LastWriteTime **26 Sep 2024**; a version match and file timestamp are supporting evidence, not proof of safety
- `Get-AuthenticodeSignature` reported signer certificate subject **AVB Disc Soft, SIA**, but `Status: UnknownError`; `StatusMessage: A certificate was explicitly revoked by its issuer`. A revoked certificate prevents treating its signature as valid and warrants investigation, but does not alone prove malware
- SHA256 for DTShellHlp.exe: **6396460EE441DD2D083F5B1511A513EC8DE606AF8B66B09D8924B92E4B13285F**. Calculating a hash is **not** a malware scan or a clean verdict; no independent hash match or malware verdict was established in the lesson
- SOC outcome: **malware not confirmed, certificate concern unresolved**. Suggested follow-ups include a full Defender scan, reliable hash comparison and reinstalling or uninstalling old software as appropriate (none of those actions verified performed)
- Remember: Prefetch supports prior execution investigation but isn't proof of malicious behaviour; distinguish signature presence, certificate validity, malware reputation and actual behaviour

</details>


<details>
<summary><strong>Day 44 - Microsoft Defender detection and remediation triage</strong></summary>

- Used `Get-MpComputerStatus` to inspect Defender: `AMServiceEnabled=True`, `AntivirusEnabled=True`, `RealTimeProtectionEnabled=True`; antivirus definitions last updated **29 Oct 2026 08:13:13**
- A quick scan end time was recorded for **26 Oct 2026 19:55:32**; `FullScanEndTime` returned no value (not proof a full scan never ran)
- `Get-MpThreatDetection` returned no records in the lesson; this does not prove malware has never been present
- Queried `Microsoft-Windows-Windows Defender/Operational` for **1116** (detection) and **1117** (remediation action) with `Get-WinEvent`; no results were returned. `-ErrorAction SilentlyContinue` can hide query errors
- Also reviewed **5007**, which records Defender configuration changes
- `ActionSuccess=True` means a recorded remediation action succeeded; `ActionSuccess=False` means it was unsuccessful and requires investigation
- Simulated SOC case (not actual machine activity): `FINANCE-PC-04`, `invoice.exe`, Defender 1116 plus 1117, `ActionSuccess=False`, no currently running process; **High priority** training assessment and further investigation warranted
- Suggested checks: inspect remediation failure, verify file presence, look for historical execution evidence, calculate SHA256 and check relevant reputation information, escalate or isolate per incident procedures when justified
- **Key lesson:** Detection != remediation != successful remediation. No current process and no matching logs do not prove a threat never ran; a SHA256 hash is a fingerprint, not a malware verdict

</details>


<details>
<summary><strong>Day 45 - PowerShell script block investigation (Event 4104)</strong></summary>

- Used `Get-WinEvent -ListLog "Microsoft-Windows-PowerShell/Operational"` to confirm PowerShell Operational channel `IsEnabled=True`, with **613 total event records** (not 613 Event 4104 records)
- Queried Event **4104**, the PowerShell script-block logging event. Most recent five were **Warning** level, all timestamped **29 Oct 2026 15:40:05**
- Expanded a 4104 event's message and found generated-looking PowerShell wrappers for Defender `root\Microsoft\Windows\Defender\MSFT_MpBehavioralNetworkBlockingRules`, including definitions for `Get-MpBehavioralNetworkBlockingRules` and `Remove-MpBehavioralNetworkBlockingRules`, plus `Export-ModuleMember`
- Key conclusion: **Defining/exporting a function is not proof that anyone called it or that Defender rules were removed**. Warning severity doesn't independently prove malicious activity
- Analysed five `ScriptBlockId` values using `$_.Properties[3].Value`; all **five distinct IDs**, timestamped alike, and all message text matched `MSFT_Mp` in `MentionsDefender` check
- SOC case: real logs suggest Defender-related module script blocks; **no observed evidence of rule removal or malicious activity in reviewed material**, low concern on available evidence. Next steps only if needed: correlate surrounding PowerShell events and process telemetry, and Defender configuration changes via Event **5007**
- Prefetch may show historical PowerShell execution but doesn't reveal commands, whereas 4104 can show script-block text. Avoid equating log absence with absence of execution
- Practice demonstrated read-only event triage, comparing timestamps and IDs, and documenting the distinction between observed code and executed action

</details>


<details>
<summary><strong>Day 46 - Microsoft Defender configuration changes (Event 5007)</strong></summary>

- Used read-only `Get-WinEvent` with Defender Operational `Id=5007` to inspect three real configuration-change events on 30–31 Oct 2026
- `ToastOrSsoTrigger` under `HKLM\SOFTWARE\Microsoft\Windows Defender\UX Configuration` changed `0x0 -> 0x1` on **30 Oct 17:32:38** and `0x1 -> 0x0` on **31 Oct 14:50:15**; these values alone do **not** establish antivirus was disabled
- `WdConfigHash` under `...\CoreService` changed `0x390D7929 -> 0xE586D652` on **30 Oct 15:03:58**; specific underlying cause wasn't determined
- Day 45 Defender-related PowerShell Event **4104** warnings occurred on **29 Oct 15:40:05**, while the reviewed 5007 events were on 30–31 Oct; no causal link demonstrated. Close timestamps alone would not establish causation either
- `Get-MpComputerStatus` reported **True** for `AntivirusEnabled`, `RealTimeProtectionEnabled`, `BehaviorMonitorEnabled` and `IsTamperProtected` at time of check
- Current protections being enabled doesn't prove they were **never disabled historically**
- SOC outcome: **Low concern on reviewed evidence**, no proven malicious Defender setting change, exact change cause unverified; look for complementary process logs, 4104 records, 5007 changes and alert context if needed
- Key habit: Separate *configuration change*, *actual security-control disablement*, *historical state*, and *attribution to a process/person* before claiming an attack

</details>


<details>
<summary><strong>Day 47 - Cross-log incident timeline and event correlation</strong></summary>

- Combined most recent **three PowerShell 4104** and **three Defender 5007** events using arrays `@(...)`, array concatenation `+`, and `Sort-Object TimeCreated` to produce one chronological timeline
- Observed 4104 entries on **31 Oct 2026 14:59:52**, followed by Defender 5007 at **15:09:13**, **19:18:43**, and **1 Nov 2026 15:11:00**. First Defender event followed PowerShell by **9 min 21 sec**, but temporal order does not prove causation
- Inspected Event 5007 at 15:09:13: Defender `CoreService\WdConfigHash` changed **0xE586D652 -> 0x9EEDB5AF**. Does **not** prove Defender antivirus was disabled or identify the cause
- Checked all PowerShell 4104 events between 14:59 and 15:01 for `MSFT_Mp|Windows\\Defender` and `Invoke-WebRequest|DownloadFile|Start-BitsTransfer`: multiple script blocks mentioned Defender; **none of the displayed records matched these specific download strings**. Keyword matches are not proof of commands executing, and negative keyword searches don't exclude other techniques
- Searched Defender Operational events **5000** (real-time protection enabled), **5001** (disabled), **5004** (configuration change) on 31 Oct; **no matching output was returned**. Error suppression and log limitations prevent claiming absolute absence of protection changes
- Hypothetical training example: a real 5001 at 15:05 followed by 5000 at 15:10 would indicate an approximately 5-minute protection gap; **this did not occur in observed results**
- SOC conclusion: No evidence in reviewed records proving an attack, download, real-time protection interruption, or causal link between 4104 and 5007; **low concern on available evidence**, with findings bounded by queried records
- **Key lesson:** chronological sequence != causality; event description != security impact; lack of matching telemetry != proof nothing happened

</details>


<details>
<summary><strong>Day 48 - Windows authentication events and logon types</strong></summary>

- Investigated Windows **Security Event 4625** (failed authentication) over a seven-day window using `Get-WinEvent`; returned **NoMatchingEventsFound**. Lack of returned events does not prove authentication failures never occurred
- Inspected most recent ten **Event 4624** (successful logon) records and found all were **Logon Type 5 (service)**, with extracted source IP shown as `-`
- Grouped 200 most recent Event 4624 records with `Group-Object { $_.Properties[8].Value }`:
  - **Type 5 (service): 162**
  - **Type 7 (workstation unlock): 10**
  - **Type 11 (cached interactive): 18**
  - **Type 2 (interactive): 10**
  - No **Type 3** (network) or **Type 10** (Remote Desktop) appeared **among the sampled 200 records**. This doesn't rule out older entries
- Filtered event records for Types **2, 7, 11**; observed recent unlock/cached-interactive events for the user's account **(personal email redacted)** and desktop-related `DWM-14` and `UMFD-14` accounts in Type 2 results
- Reminder: a cluster of same-time events does not mean multiple different human users; 50 Type 3 logons would mean **50 events**, not 50 distinct remote users
- Reviewed hypothetical **15 failed attempts followed by a successful login**: investigate the same account, source address, logon type and other context before concluding compromise
- Also reviewed **Event 4740** (account locked out) as useful for subsequent brute-force investigations
- SOC result: **low concern for the reviewed samples; no suspicious or unauthorised authentication established**, with historical/logging limits clearly stated
- Key habit: authenticate using evidence from account, source, time and logon type; don't equate an empty query with proof nothing happened

</details>


<details>
<summary><strong>Day 49 - Account lockout investigation and local policy</strong></summary>

- Queried Windows Security Event **4740** (account lockout) for last 30 days with `Get-WinEvent`; **no matching records returned**. This doesn't prove no account lockouts ever happened, since auditing and the authentication location matter
- Ran read-only `net accounts` on Windows workstation and observed local lockout threshold **10**, duration **10 minutes**, observation window **10 minutes**; local policy isn't necessarily the policy applied to cloud/domain accounts
- Other reported local policy fields: password max age **42 days**, minimum length **0**, password history **None**; these do not establish actual password strength or requirements for external identity providers
- Key event IDs: **4625** failed logon, **4624** successful logon, **4740** account locked out
- Simulated company case: **20 authentication failures**, **three lockouts in an hour**, employee denies attempting login, source unknown. Analyst plan: check account/source/timing, correlate 4625 with 4740 and 4624, consider stale application/service credentials versus unauthorised attempts
- SOC conclusion: **no actual lockout or attack confirmed** on inspected device; investigate suspicious patterns before attributing them to an attacker. Apply containment under authorised incident response processes if evidence warrants it
- Core distinction: a configured lockout policy is not evidence of an actual lockout; repeated failed attempts are suspicious in context but aren't proof of compromise

- Final simulated follow-up: source `FINANCE-PC-07`, type 3 (network), 20 failures and 3 lockouts. IT found scheduled service using stale password. Classified as **likely configuration issue**, not confirmed intrusion. Recommended updating authorised service credentials and verifying failures cease before closure. **50/120 lessons (41.7%)** completed.

</details>


<details>
<summary><strong>Day 50 - Local administrator account review</strong></summary>

- Queried Security IDs 4720 (account creation) and 4732 (local group membership): no matching results returned for the 30-day sample; missing records are not proof that changes never happened.
- Inspected local Administrators group with Get-LocalGroupMember: two user members, the local Administrator and a Microsoft-linked account (personal identifier redacted).
- Get-LocalUser showed Administrator Enabled=False and LastLogon=23 May 2024, 13:23:58. Membership does not prove an account is enabled or recently created.
- Simulated case: investigate authorisation when a new user is created, added to Administrators, and subsequently signs in.
- Assessment: no unauthorised creation or privilege change confirmed in reviewed evidence; low concern.
- Day 49 account-lockout catch-up was subsequently completed; Day 49 and Day 50 are both finished. Total: **50 of 120 lessons (41.7%)**.

</details>


<details>
<summary><strong>Day 51 - Privileged Windows logons (practical completed)</strong></summary>

- Practical verified on **12 Nov 2026**. Read-only Security log query for last 24 hours returned **three Event 4672** records: **21:27:34 twice**, **21:27:18 once**
- All were **NT AUTHORITY\\SYSTEM**, SID `S-1-5-18`, logon ID `0x3E7`, consistent with Windows SYSTEM activity
- Privilege names included `SeDebugPrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege`, `SeLoadDriverPrivilege`, `SeImpersonatePrivilege`, and others; the two 21:27:34 events also included `SeAuditPrivilege`
- Event **4672** records privileges assigned to a logon session; it **does not prove** use of those privileges or attacker escalation. Multiple 4672 events do not automatically represent different users
- **No 4624 correlation query was actually run** in this practical. For future use correlate 4672 `SubjectLogonId` with 4624 `TargetLogonId` on the same host and period, checking logon type/source
- **4732** means membership added to a security-enabled local group; inspect the actual group and authorisation before classifying it as an Administrators change
- Fictional `backup_admin` / `helpdesk_temp` scenario discussed separately; investigate source, account, privilege type, group member and change authorisation
- Assessment of actual three-event sample: **low concern**, no unauthorised escalation established; cannot rule out events beyond sample
- **Day 51 completed. Progress 51/120 (42.5%)**, 69 remaining. After finishing each future cybersecurity lesson, automatically save verified results and learning notes to GitHub rather than asking for a separate reminder

</details>

<details>
<summary><strong>Day 52 - Npcap scheduled task privilege and ATT&CK triage</strong></summary>

- Investigated the existing `npcapwatchdog` scheduled task
- State was `Ready`; this means waiting for a trigger, not proof it is currently executing
- Action pointed to `C:\\Program Files\\Npcap\\CheckStatus.bat`
- Principal was `SYSTEM` with `LogonType: ServiceAccount`
- SYSTEM is highly privileged, but SYSTEM execution alone does not prove privilege escalation
- Privilege escalation requires evidence that lower privileges were raised to higher privileges
- Program Files\\Npcap is an Npcap location, not a Microsoft path
- Task description says it ensures the Npcap service starts at boot, but the actual trigger was not inspected, so boot execution by the task was not proven
- `CheckStatus.bat` contents were not inspected; do not invent what the script does
- Assessment: low suspicion on available evidence, but investigation incomplete
- Reference next checks: inspect trigger, batch contents, relevant signatures/publishers, and task history
- MITRE ATT&CK mapping: **T1053.005 Scheduled Task**; this mechanism can support Execution, Persistence or Privilege Escalation when abused
- ATT&CK mapping describes a technique/mechanism and does not by itself label a legitimate task as malicious
- Key habit: separate what was observed from what is assumed

</details>



<details>
<summary><strong>Day 52 - Windows service installation Event 7045 practical (completed)</strong></summary>

- Queried Windows **System Event 7045** over last 30 days; obtained five actual service installation records: Google Updater Service and Google Updater Internal Service on **12 Nov 2026**, and MSI Center Service, Sensor dev service and MSI Foundation Service on **4 Nov 2026**
- All five recorded **user-mode**, **auto start**, **LocalSystem** service configurations; automatic startup can allow persistence, but does not itself prove abuse
- Google services pointed to `C:\Program Files (x86)\Google\GoogleUpdater\159.0.8140.0\updater.exe`; MSI services pointed to MSI locations under Program Files (x86)
- Ran read-only `Get-AuthenticodeSignature` on Google `updater.exe` and MSI `MSI_Central_Service.exe`: both **Valid**, signed by **Google LLC** and **MICRO-STAR INTERNATIONAL CO., LTD.** respectively
- Remaining three executable signatures not checked. Valid signatures are useful evidence of authenticity but not guarantees of safety
- Fictional service `WindowsBackupHelper` under `C:\Users\Public\backuphelper.exe` analysed separately; learner correctly explained automatic startup persistence and that an unsigned binary needs investigation, not automatic malware classification
- Assessment of actual reviewed five events: **low concern** with no malicious installation established; limited to sample and two signature checks
- **Day 52 practical completed; progress 52/120 (43.3%)**, 68 lessons remaining
- Earlier separate Day 52 `npcapwatchdog` scheduled-task notes remain preserved above; do not conflate the two investigations

</details>


<details>
<summary><strong>Day 53 - First SIEM investigation with KQL</strong></summary>

- Introduced Microsoft Sentinel as a SIEM and Kusto Query Language (KQL): `SigninLogs`, `where`, `ago(24h)`, `project`, `order by`
- Analysed a **simulated** sign-in dataset: account `alex` had five failures (09:00–09:04) then success (09:05), all from example address `203.0.113.45`; `sam` had one success at 09:06
- SOC prioritisation: investigate `alex` first. Repeated failure followed by success is suspicious but not proof of compromise; could also be a user correcting a password
- Next evidence: user confirmation, source IP and device familiarity, MFA details, Conditional Access, sign-in history, and post-login actions
- Critical KQL lesson: `ResultType != "0"` excludes successes; must query all relevant results to investigate a failure-followed-by-success pattern
- This was a **guided simulated SIEM case**, not a live Sentinel workspace or executed KQL query. Write-up uses natural first-person case-report style without claiming production analysis
- **Day 53 exercise complete. Progress 53/120 (44.2%)**, 67 lessons remaining

</details>



## Day 54 — Password spraying and KQL aggregation (16 November 2026)

- Practised identifying multiple failed logins from one source across many accounts as possible **password spraying**, distinct from many password guesses against a single account.
- Simulated `SigninLogs` dataset: example `198.51.100.25` had 15 failures across approximately 10 accounts; `203.0.113.70` had 28 failures against one account; `192.0.2.40` had 3 failures across 3 accounts.
- KQL: `summarize FailedAttempts=count(), TargetedAccounts=dcount(UserPrincipalName) by IPAddress`; `dcount()` estimates distinct user accounts.
- Correct follow-up query filters for `IPAddress == "198.51.100.25"` and `ResultType == "0"` to search for successful sign-ins, over a one-hour time window.
- A zero-result query only tells us no matching events were returned within available data and scope; it does **not** prove no accounts were compromised.
- This was a **simulated SIEM learning exercise**, not a live Microsoft Sentinel investigation. Real KQL query execution remains a future practical.
- **Progress: Day 54 completed, 54/120 (45%), 66 remaining.**



## Day 55 — Correlating suspicious sign-ins across accounts (17 November 2026)

- **Worked example prepared**, based on simulated Microsoft Entra sign-in data; no live Microsoft Sentinel queries or independently completed endpoint investigation
- Scenario: six invalid-credential events targeting Alex, Sam, and Maria from documentation IP `198.51.100.25` over six minutes, followed by a successful Sam sign-in from the same IP
- Separate source `203.0.113.70` generated three failures against only the Support account, indicating a different pattern
- Reusable KQL examples show `summarize`, `countif(ResultType == "50126")`, `countif(ResultType == "0")`, `dcount(UserPrincipalName)` and `make_set()`; a `datatable` sample is included for future hands-on practice
- Analytical conclusion: possible password spraying and a successful authentication requiring prompt verification; **compromise not established**
- Recommended next checks: source and device history, user confirmation, MFA/Conditional Access outcomes, subsequent account activity and relevant correlated alerts
- **Day 55 case study documented as a worked solution**, independent practical still pending; 55/120 lesson topics covered, 65 remaining in the programme



## Day 56 — KQL five-minute time-window detection (18 November 2026)

- Prepared a **reproducible KQL worked case** with 12 synthetic sign-in records, documentation-only IP addresses, and UTC timestamps. No live Sentinel or Azure Data Explorer query was run
- Introduced `bin(TimeGenerated, 5m)` to group failed sign-ins by source IP and five-minute windows
- Derived expected group counts: `198.51.100.25` had 5 failures across 3 distinct accounts at 10:00–10:04; `203.0.113.7` had 2 failures at 10:05–10:09; two other windows had 1 failure each
- Sample threshold `FailedAttempts >= 5 and TargetedAccounts >= 3` flags the first group only; it is an **illustrative detection concept, not a deployed rule**
- Additional source review shows 7 failed events and one successful sign-in for Sam at 10:05, requiring investigation; compromise not established
- Follow-up remains pending: actually execute the query in Microsoft's public KQL help cluster, compare returned rows to the expected counts, then proceed toward a real SIEM ingestion and detection lab
- **Day 56 worked lesson documented; 56/120 topics covered (46.7%)**, 64 remaining, independent execution pending



## Day 57 — KQL query validation and failure-to-success correlation (19 November 2026)

- Prepared a **worked KQL validation exercise** with two runnable `.kql` files and a self-contained, synthetic 12-event dataset; **not run** in Microsoft's live help-cluster query engine
- Independently checked the expected values using a local JavaScript calculation: 12 total records, 9 invalid-credential events, 3 successes, 6 distinct account names
- Added a second KQL query correlating a `bin(..., 5m)` failure cluster with a subsequent successful sign-in from the same **IP address** via `join kind=inner` and an explicit 10-minute follow-up interval
- Expected correlation: one suspicious cluster for `198.51.100.25` at 10:00 UTC (5 failures, 3 distinct accounts) matched to a successful Sam sign-in at 10:05 UTC
- Explicit caveat: shared IPs (NAT/proxies) can correlate unrelated users; a successful sign-in is not proof of compromise
- **Day 57 worked example documented; live KQL execution and independent verification pending.** 57/120 topics covered (47.5%), 63 left. Next learning priority: actual browser-based KQL run



## Day 58 — KQL detection unit tests and false-positive controls (21 November 2026)

- Prepared a reproducible **worked training lab**, not a live KQL execution, with 24 synthetic authentication events, two standalone `.kql` files, and a documented 10–15 minute browser-based verification procedure
- Independently calculated expected outputs with JavaScript: **24 events, 19 failures, 5 successes, 10 accounts, 2 qualifying failure windows, 1 timely success correlation**
- Positive case: `198.51.100.25` has five failures across three accounts at 10:00–10:04 followed by Sam's successful sign-in at 10:05
- Negative cases: five failures against a single Backup account do not meet multi-account threshold; a separate multi-account failure cluster with a success at 10:41 is too late for the 10:30–10:40 follow-up window
- Introduced `toscalar()`, `materialize()`, `iff()`, `join kind=leftouter`, `countif()` and `make_set_if()` in reusable detection-validation queries
- **Status: Day 58 worked lab documented; real KQL execution still pending.** 58/120 topics covered (48.3%), 62 remaining. Prioritise genuine query output before claiming a hands-on SIEM case



## Day 59 — Executed Windows logon detection prototype (22 November 2026)

- Created a stand-alone Python 3 detector, deterministic fixture generator, 41-event synthetic normalized Windows authentication dataset, and nine unit tests in `02-endpoint-investigation/day-59-windows-logon-detection-prototype/`
- **Executed** `python -m unittest discover -s tests -v` and `python detector.py sample_events.jsonl` locally in the assistant's isolated Python container; preserved observed unittest output and JSON report under `evidence/`
- Unit test result: **9 passed, 0 failed**
- Detector uses Windows Security Event IDs **4625** (failed login) and **4624** (successful login) represented as simulated network LogonType 3 records, with a **rolling five-minute window** and a follow-on login matched to a targeted account within 10 minutes
- Observed from the synthetic fixture: 41 records loaded, 31 in scope, 10 excluded, 4 candidate multi-account failure bursts and 2 bursts with later successes for targeted accounts from the same source IP
- Negative cases verify single-account failures, successes outside the interval, unrelated successes from the same IP, missing IPs and non-network logon types; a burst crossing a fixed five-minute boundary is correctly detected
- No real Windows log was ingested, no Wazuh/Sentinel deployed, and earlier KQL browser execution remains pending. Authoring was AI-assisted and the results are a training prototype rather than an independently performed SOC investigation
- **Day 59 worked lesson documented, 59/120 topics covered (49.2%)**, 61 remaining. Next hands-on step: inspect real Windows logon events on the user's PC with privacy-safe evidence collection



## Day 60 — Windows Security event collection and validation (23 November 2026)

- Prepared a PowerShell 5.1-compatible `collect_signins.ps1` collector for Event IDs `4624` and `4625`, querying a bounded period and event count with `Get-WinEvent` and reading event XML by field name
- Collector is designed to write a local JSONL file with per-run salted, consistently pseudonymised account names, source IPs and computer names; raw Windows logs were **not** accessed or exported in this session
- Prepared `verify_export.py` validator and a nine-record **fictional** JSONL fixture, matching the Day 59 detector's expected fields
- **Executed 11 Python unit tests: all passed** in an isolated Python 3 environment. Synthetic sample summary: 9 records; 7 failures (4625), 2 successes (4624), 8 network (LogonType 3), 1 missing/local source, 4 distinct account pseudonyms
- Tests cover schema, correct counts, stable pseudonym equality, invalid IDs/time zones, and rejection of unredacted hostnames/usernames/IPs. Saved test output under Day 60 `evidence/`
- **Windows PowerShell collector remains untested** on the user's Windows computer; no live SIEM, no real events ingested, and no compromise assessment of the user's computer
- Privacy warning: pseudonyms are not perfect anonymisation; exact timestamps and patterns should remain local, not pushed to public GitHub
- **Day 60 worked lesson documented and Python-tested; 60/120 topics covered (50%)**, 60 remaining. Priority: locally run collector on an authorised Windows PC, inspect private results, or work toward genuine Wazuh SIEM ingestion.



## Day 61 — Real Windows logon-type investigation (24 November 2026)

- Learner ran **read-only commands** against real Windows Security logs; shared only aggregate counts and event IDs/timestamps, with no raw user accounts, hostnames or addresses
- An initial 24-hour `Get-WinEvent` filter for 4624/4625 reported no matches. Follow-up showed Security log enabled with **36,535 records**, and the 10 latest records included **6 Event 5379**, **2 Event 4672** and **2 Event 4624**
- Repeated 24-hour successful/failed logon count returned **65 Event 4624** and no `4625` group. This is a query result, **not** proof of no security threats
- Separate LogonType extraction on 4624s showed **55 Type 5 (Service), 4 Type 7 (Unlock), 6 Type 11 (CachedInteractive), 3 Type 2 (Interactive)**, totalling **68**. No Type 3 or 10 appeared within the displayed aggregation
- The 65-versus-68 discrepancy is unresolved; rolling time windows and elapsed time between queries are plausible causes. Do not report the counts as from the same execution
- Assessment: predominant service-logon activity, compatible with routine Windows operations; no specific compromise indicator from aggregate counts alone. 4672 and 5379 were not separately validated
- **Day 61 real-data aggregate SOC investigation documented, 61/120 topics covered (50.8%)**, 59 remaining. Next practical: privacy-safe `4624`/`4672` session correlation using Logon ID, or investigate service logons further



## Day 62 — Real Windows 4624/4672 privileged logon correlation (25 November 2026)

- Learner executed read-only PowerShell investigation of actual Windows Security event IDs `4624` and `4672` over a rolling 24-hour window; matched by host, same Logon ID and timestamps within ±60 seconds
- User-provided output: **85 4624 events; 77 4672 events; 77 nearby event matches**. The 77 matches are **matching 4672 records, not independently verified unique sessions**
- Matched 4672 records by associated successful-logon type: **68 Type 5 (Service), 3 Type 2 (Interactive), 2 Type 7 (Unlock), 4 Type 11 (CachedInteractive)**. The distribution totals 77; **68/77 (88.3%)** are service-type
- Interpretation: predominance of service logons is compatible with normal Windows activity. Correlation by Logon ID is stronger than merely using matching times, but query does not expose account identity or `PrivilegeList` and cannot prove safe or malicious activity
- Documented the actual learner-supplied aggregate output and drafted a reusable read-only `correlate_privileged_logons.ps1` helper. **The new script was not independently run on the user's Windows system**
- No raw logon identifiers, usernames, source IPs, event XML, or other private event details were committed
- **Day 62 real endpoint aggregate case documented; 62/120 covered (51.7%)**, 58 remaining. Next suggested lesson: privacy-safe Event 4672 `PrivilegeList` counts and assessment



## Day 63 — Windows privilege-list triage (26 November 2026)

- Learner executed read-only PowerShell query for actual **Windows Event 4672** entries in a rolling 24-hour window and grouped XML `PrivilegeList` names; only aggregate names and counts shared (no user IDs, usernames, SIDs, IPs or raw logs)
- Observed **12 Event 4672 records**, with **12 distinct privilege types**. Nine privilege types appeared in all 12 records: `SeRestorePrivilege`, `SeDelegateSessionUserImpersonatePrivilege`, `SeDebugPrivilege`, `SeImpersonatePrivilege`, `SeSystemEnvironmentPrivilege`, `SeSecurityPrivilege`, `SeBackupPrivilege`, `SeLoadDriverPrivilege`, `SeTakeOwnershipPrivilege`
- Three other privilege types appeared in **9 records each**: `SeAssignPrimaryTokenPrivilege`, `SeAuditPrivilege`, and `SeTcbPrivilege`
- Verified arithmetic: `9×12 + 3×9 = 135` privilege appearances. These are not 135 events, distinct sessions, executed actions or incidents. The exact three privilege co-occurrences are not proven by the separate grouped counts
- Privilege assignment at logon is **not evidence of privilege use or malicious escalation**. Pattern is compatible with legitimate privileged/system/service accounts, but those accounts were not verified from the shared data
- Day 62's **77 Event 4672** query matches cannot be compared as the same 24-hour sample: it was executed at another time. The change to **12** is not evidence of abnormal activity ending
- Documented case with an optional read-only PowerShell script for next-step **built-in account category counts only**. This helper has **not been run** by the learner or assistant on Windows
- **Day 63 real endpoint aggregate report documented; 63/120 topics covered (52.5%)**, 57 remaining. Continue with account-category classification and cross-checks only if the new output warrants them



## Day 64 — Event 4672 account-category hypotheses (27 November 2026)

- Continued the Day 63 question: **Which account categories received the 12 observed special-privilege events?** No new actual Windows log output was provided, so **real account categories remain unknown**
- Verified from official Microsoft documentation the built-in SID mapping: `S-1-5-18` = SYSTEM; `S-1-5-19` = LOCAL SERVICE; `S-1-5-20` = NETWORK SERVICE
- Created two **fictional** 12-event 4672 datasets with **identical** privilege-frequency totals matching the *shape* of Day63's aggregate (nine privilege names × 12 plus three privilege names × 9 = **135 appearances**), yet contrasting account ownership:
  - Scenario A: 9 SYSTEM, 2 LOCAL SERVICE, 1 NETWORK SERVICE, 0 OTHER
  - Scenario B: 3 SYSTEM, 9 OTHER/UNCLASSIFIED, 0 other built-in
- Prepared and **executed** a Python classification tool on both datasets, and **12 unit tests passed**. Saved code, fixtures, sample output, and observed test output in `02-endpoint-investigation/day-64-4672-account-category-hypotheses/`
- Authored a Windows PowerShell helper to query actual 4672 records and print only **aggregate account categories and SeDebug/SeTcb presence**, not usernames/SIDs. **The helper has not been executed on the user's PC**
- Analytical conclusion: privilege frequencies cannot identify the account owners; OTHER/UNCLASSIFIED is a prompt for contextual review, **not proof of an attack**, and there is no evidence that a privilege was exploited
- **Day 64 worked lesson complete, 64/120 topics covered (53.3%)**, 56 remaining. Next step: learner-run read-only PowerShell category summary to close the real-data evidence gap



## Day 65 — Privileged Windows logon account correlation (28 November 2026)

- Prepared a **read-only Windows PowerShell 5.1** helper to correlate Security Events **4672** and **4624** within a bounded query by **computer, Logon ID, account SID and ±60-second timestamp proximity**, grouping successful matches by built-in account category and LogonType; it prints only aggregate results
- Built a fictional **14-record** normalized dataset (7 Event 4624, 7 Event 4672) and a standalone Python correlation model testing unique matches and four reasons to withhold attribution
- **Locally executed 12 Python unit tests — 12 passed**. Observed synthetic output: **3 single verified matches**, **1 SID mismatch**, **2 without a nearby 4624**, **1 ambiguous duplicate**, **0 missing identifiers**
- The three verified *fictional* matches were **SYSTEM / Service (5)**, **LOCAL SERVICE / Service (5)**, and **OTHER / UNCLASSIFIED / Interactive (2)**, one event each; OTHER is not automatically malicious
- Explicit technical distinction: the Python validation model and tests ran in an isolated local environment. The Windows PowerShell script was **not executed on the user's computer**, and no new real Windows account-category evidence was received
- Preserved the example, tests, local execution output and code in `02-endpoint-investigation/day-65-privileged-logon-account-correlation/`
- **Day 65 worked lab complete; 65/120 topics covered (54.2%)**, 55 remaining. To validate actual account categories, execute the privacy-safe PowerShell helper locally and review only aggregate output



## Day 66 — Privileged logon baseline comparison (29 November 2026)

- Prepared and **executed** a Python baseline-comparison SOC training lab using two entirely fictional aggregate-only samples of Event 4624/4672 matched logons (no usernames, SIDs, hostnames, IP addresses or raw event details)
- Both snapshots contain **12 events**, yet the second snapshot contains two new `OTHER / UNCLASSIFIED` category groups: LogonType **2 (Interactive)** and **10 (RemoteInteractive)**, each one event
- Python comparator produced **4 changed category/type groups** and **2 flagged groups for context review**, explicitly **not proof of compromise**; simple volume changes in known SYSTEM/Service activity are not inherently suspicious
- **14 Python unit tests passed** in the model's local execution environment; preserved the observed test output and tool-produced JSON under `02-endpoint-investigation/day-66-privileged-logon-baseline-triage/evidence/`
- Validated privacy-safe schema that rejects raw identifiers and unexpected fields, negative counts and duplicates. Reviewed Microsoft Event 4624 LogonType definitions and Event 4672 interpretation
- The original Day65 read-only Windows collector remains available for optional authorised use. **No command was run on the user's actual Windows PC and no new real account-category data was received**
- **Day 66 training lab complete, 66/120 topics covered (55%)**, 54 remaining. Next meaningful practical step: run an authorised Windows category summary and validate it against private Windows Event Viewer context



## Day 67 — Windows process creation (4688) triage (29 November 2026)

- Advanced from repeated 4624/4672 logon counts to **Event 4688**, which describes process creation when the relevant Windows audit policy is enabled
- Authored an executable Python detector of potentially unusual **Office parent → scripting child** process pairs, using normalized executable basenames; rejected unexpected JSON fields and unzoned timestamps; excluded command lines and identifiable real user/event data
- Created **13 fictional 4688 records**: **five flagged** parent-child relationships (Word→PowerShell, Excel→cmd, Outlook→wscript, PowerPoint→mshta, Word→PowerShell 7); **one missing parent name**; seven other records deliberately unflagged
- **Executed 15 Python unittest checks: all passed**. Actually ran detector on the fictional input and saved the observed JSON detection summary and test output in `02-endpoint-investigation/day-67-windows-process-creation-triage/evidence/`
- Documented Event 4688's `NewProcessName` and process-parent field semantics, plus false-positive, spoofed executable and incomplete-audit limitations
- Wrote a **read-only PowerShell 4688 readiness check** for the user's Windows computer; it prints only aggregate event counts and presence of process name fields, without raw process paths or commands. **Not run or verified on the user's Windows computer**
- **No real compromise or live detector alert was claimed**; all five findings came from the synthetic fixture and are classified review-required, not attacks
- **Day 67 worked lab completed; 67/120 topics covered (55.8%)**, 53 remaining. Next priority: user-run privacy-safe 4688 telemetry summary and/or a real SIEM ingestion lab with verified evidence



## Day 68 — Real Windows process-creation audit readiness (30 November 2026)

- Learner personally ran a read-only `auditpol /get /subcategory:"Process Creation"` and a bounded Security `Get-WinEvent` query for ID **4688** over the previous 24 hours, with maximum **1,000** events and no changes to the Windows configuration
- Actual user-provided results: `Detailed Tracking > Process Creation: No Auditing`; **4688 events found: 0**; **events with parent name: 0**; **events with child name: 0**
- SOC interpretation: the process-creation auditing subcategory is disabled in the effective reported policy, explaining the absent Security 4688 telemetry. This is a **visibility gap**, not a finding of malware, no activity, or safety. The query also used `-ErrorAction SilentlyContinue`, so zero count alone is not diagnostic without the policy status
- Documented Microsoft-referenced, optional local **Success auditing enable / new-event test / rollback** steps, with explicit warning about medium-high event volume, Security log retention and sensitive command-line arguments. **No such configuration change was performed** or confirmed
- Preserved user-supplied aggregate output in `02-endpoint-investigation/day-68-real-windows-process-audit-readiness/evidence/learner-output.md`; no usernames, command lines, process paths, SIDs or raw event XML uploaded
- **Day 68 completed as a real endpoint telemetry-readiness assessment: 68/120 topics covered (56.7%)**, 52 remaining. Next priority: opt-in enable and verify Event 4688 creation, or choose another telemetry source if user prefers no audit policy change



## Day 69 — Real Windows 4688 auditing and benign Notepad validation (30 November 2026)

- Learner independently opted to run the administrative audit-policy change `auditpol /set /subcategory:"Process Creation" /success:enable` on their own Windows PC; received command succeeded and `Detailed Tracking > Process Creation: Success`
- First post-change user-provided results: **8 Event 4688 records**, with **8 parent names and 8 child/new-process names**, confirming that real Security-log process creation telemetry was now present
- User then performed the benign **Notepad** follow-up, reporting **19 Event 4688 records**, **2 matching Notepad process events**, and **19 with parent information**. The different totals came from separate bounded queries and are **not** comparable activity-rate measurements
- A Notepad event appearing twice does **not** prove two manual Notepad launches; actual parent executable names, per-event timestamps and process identifiers were not inspected
- SOC disposition: **Process Creation monitoring enabled and real records verified; no malicious process chain or incident established.** Process command-line policy was not reported enabled and no live Python/SIEM detector was run on those records
- Preserved only the learner's aggregate, privacy-safe output in `02-endpoint-investigation/day-69-real-windows-process-creation-verified/evidence/learner-output.md`, with analysis in the Day 69 README
- **Day 69 real Windows telemetry milestone completed; 69/120 topics covered (57.5%)**, 51 remaining. Next practical: private process chain review or aggregate parent/child category counting using the now-available 4688 records



## Day 70 — Privacy-safe 4688 process chain triage (3 December 2026)

- Advanced from Day 69's **actual real-Windows Event 4688 logging proof** (19 later observed events, 2 Notepad matches) to a reproducible model for interpreting **parent→child** relationships
- Prepared a **read-only PowerShell 5.1 helper** `classify_local_4688.ps1` which queries a bounded Security 4688 window, reads named XML fields `ParentProcessName` and `NewProcessName`, normalizes process basenames privately and prints **only aggregate counts**, no user/device/process paths or command lines. **Not executed on the user's actual PC**
- Implemented and **executed** `triage.py` against **20 fictional normalized process events**: **5 Office→scripting review leads**, **3 PowerShell→Notepad controlled examples**, **10 other relationships**, **2 with missing process information**
- **18 of 18 Python unittest tests passed** locally, including positive/negative cases, Windows path and quoting support, refusal of unexpected sensitive fields, malformed JSON and timestamps, incomplete events and summary privacy
- Saved actual local model summary and test output in `02-endpoint-investigation/day-70-4688-process-chain-aggregate-triage/evidence/` and committed synthetic fixture and scripts
- SOC finding: the five flagged cases were **simulated triage leads, not malware detections**, and the catch-all category is not a safety assurance; no actual Office/script process relationships were observed from the user's laptop
- **Day 70 worked lesson complete: 70/120 covered (58.3%)**, 50 remaining. Priority: learner-run aggregate process-relationship query using current real 4688 auditing, then privately investigate any review-required category


## Day 71 — Process and logon context (5 December 2026)

- Seven synthetic correlation cases executed; all matched expectations. Two unique, one ambiguous, three unmatched, one missing. No new real Windows data. Standalone Node file not separately executed.
- Worked lesson 71/120 (59.2%).

## Day 72 — SOC incident timeline (6 December 2026)

- AI-assisted synthetic lab: 12/12 JavaScript assertions passed; six process records, two matched, three unmatched, one missing, one review lead. No live Windows or SIEM data. Standalone Node file not separately run.
- 72/120 topics covered (60%); 48 remaining.

## Day 84 — Wazuh home lab design and host readiness (20 December 2026)

- Started the Days 84–90 real Wazuh lab block. Documented the planned architecture (Wazuh server VM + Windows agent VM with Sysmon), component roles, official sizing (OVA default 4 cores / 8 GB RAM / 50 GB) and security considerations, including changing the shared default credentials.
- Prepared read-only PowerShell host checks (RAM, free disk, CPU, virtualisation). **Not yet run**; hypervisor choice and learner answers to five review questions pending.
- No VM or Wazuh component installed; no SIEM data claimed. Next: Day 85 OVA import, password changes, dashboard access.

## Day 85 — Wazuh server install and first-access hardening (21 December 2026)

- Prepared the server deployment procedure for the current **Wazuh 5.0.0 OVA**: SHA-512 verification, VirtualBox import at 4 cores / 8 GB, VMSVGA graphics, UTC hardware clock, bridged networking, forced `wazuh-user` password change, reading the per-VM generated admin password, rotating it with `wazuh-passwords-tool.sh`, and dashboard access.
- Updated Day 84 sizing and credential notes for Wazuh 5.0 (16 GB default, generated admin password).
- **Not yet executed**; Day 84 host check and learner answers for Days 84–85 pending. No credentials recorded. Next: Day 86 Windows agent enrolment.

## Day 80 — DNS beaconing threat hunt (completed 22 December 2026)

- Filled the missing Day 80 between DNS tunnelling (79) and DNS incident response (81). Hypothesis-driven hunt for beaconing using gap timing and coefficient of variation.
- Executed `beacon_hunt.py` on 38 fictional DNS records: WS-204 flagged (≈301 s, CV 0.020), WS-202 regular but likely benign updater (baseline candidate), WS-203 irregular despite similar mean, WS-205 too few samples. **5/5 unit tests passed.**
- No real telemetry. Learner answers and coaching feedback recorded; covered Sysmon Event 22 as the source for DNS-by-process, which carries into the Wazuh lab.
