# Day 84 — Wazuh home lab design and host readiness

20 December 2026. Planning lesson for the Days 84–90 Wazuh lab. **Nothing has been installed yet.** Host specifications, VM software and learner answers are still pending, and no SIEM ingestion is claimed.

## Objective

Design a small home SOC lab in which a Windows endpoint sends real Windows Event Log and Sysmon data to a Wazuh server, and check whether the host PC can run it.

## 1. Lab architecture (planned)

```text
[ Host PC ]
   ├── VM 1: Wazuh server (manager + indexer + dashboard)
   └── VM 2: Windows 10/11 + Wazuh agent + Sysmon
         └── forwards events ──► Wazuh manager ──► indexer ──► dashboard (investigation)
```

| Component | Role in the SOC workflow |
| --- | --- |
| Wazuh manager | Receives agent events, decodes them and applies detection rules |
| Wazuh indexer | Stores alerts and events so they can be searched |
| Wazuh dashboard | Web interface used to search, filter and investigate alerts |
| Wazuh agent | Runs on the endpoint and collects Windows Event Log data |
| Sysmon | Adds detailed process, network-connection and file events that default Windows logging does not record |

## 2. Sizing

Official Wazuh documentation was checked on 21 December 2026. The current OVA is **Wazuh 5.0.0**, which defaults to **8 cores, 16 GB RAM and 50 GB disk** and can be reduced to **4 cores / 8 GB RAM** for up to 25 agents (earlier 4.14.x OVAs defaulted to 4 cores / 8 GB). A Windows test VM needs roughly a further 4 GB RAM and about 40 GB disk.

| Host RAM | Feasible layout |
| --- | --- |
| 16 GB or more | Full two-VM lab (Wazuh VM + Windows agent VM) |
| About 12 GB | Possible but tight; reduce Windows VM memory and close other applications |
| 8 GB | Wazuh VM only; install the agent on a separate Windows machine |

Hardware virtualisation must be enabled in the host firmware (BIOS/UEFI).

## 3. Security considerations

- The OS account `wazuh-user` / `wazuh` is the same on every copy (Wazuh 5.0 forces a change at first login). Older 4.x OVAs also shared the dashboard `admin` password; 5.0 generates one per VM. Both are rotated on first access (Day 85).
- Keep the lab VMs on a host-only or NAT network. Do not expose the dashboard to the internet.
- Only collect logs from machines and accounts I own or am authorised to monitor.

## 4. Host readiness check (learner task, pending)

Read-only PowerShell commands to run on the host:

```powershell
# Total RAM in GB
(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB
# Free disk space per drive
Get-PSDrive -PSProvider FileSystem | Select Name,@{n='FreeGB';e={[math]::Round($_.Free/1GB,1)}}
# CPU cores and logical processors
Get-CimInstance Win32_Processor | Select Name,NumberOfCores,NumberOfLogicalProcessors
# Is hardware virtualisation enabled in firmware?
(Get-CimInstance Win32_Processor).VirtualizationFirmwareEnabled
```

| Check | Result |
| --- | --- |
| RAM | _pending_ |
| Free disk | _pending_ |
| CPU cores / threads | _pending_ |
| Virtualisation enabled | _pending_ |
| Hypervisor (VirtualBox / VMware / Hyper-V) | _pending_ |
| Chosen layout | _pending, depends on results above_ |

## 5. Review questions (learner answers pending)

1. Which Wazuh component would you open to search for a failed-logon alert?
2. Why add Sysmon when Windows already has Event Viewer?
3. A host has 12 GB RAM. Can it run both VMs comfortably? What would you change?
4. Why is leaving `admin:admin` unchanged a real risk, even in a home lab?
5. An agent shows as "disconnected" in the dashboard. Name two things you would check.

## Key learnings

- A SIEM deployment separates collection (agent), detection (manager), storage (indexer) and investigation (dashboard).
- Sysmon fills telemetry gaps in default Windows logging, which matters for detecting process and network behaviour.
- Capacity planning comes before installation: an undersized SIEM VM produces an unstable lab and missing data.

## Evidence status

Lesson content only. No commands have been run on the learner's PC for this day, no VM exists, and no Wazuh component is installed.

## Next

**Day 85:** [import the Wazuh OVA, rotate credentials and reach the dashboard](../day-85-wazuh-server-install/README.md).
